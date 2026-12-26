//! A stale carrier snapshot can request bytes already handed to the HTTP
//! reader. Verify the handoff on both sides of a BODY boundary (M6-C762).

use tunnel_http_forward::{
    END_RECORD, MAX_BODY_PAYLOAD_LEN, Method, RECORD_HEADER_LEN, ResponseEvent, ResponseHead,
    ResponsePolicy, ResponseReader, encode_body, encode_response_head,
};
use tunnel_protocol::{
    Direction::ConnectorToRelay as RESPONSE, Frame, FrameKind, ReceiveDisposition, SequenceError,
    StreamState,
};

const EPOCH: u64 = 11;
const STREAM: u64 = 29;
const CREDIT: u64 = 512 * 1024;
const WORDS: u32 = 40_000;
const BODY_LEN: usize = WORDS as usize * 4;
// Use the first differing offset of the original diagnostic as a record
// boundary here. The original run did not report its record boundaries.
const CUT: usize = 154_920;

fn response(body: &[u8], policy: &ResponsePolicy) -> Vec<Frame> {
    let head = ResponseHead {
        status: 200,
        headers: vec![],
        body_length: Some(body.len() as u64),
    };
    let mut head_record = Vec::new();
    encode_response_head(&head, policy, Method::Get, &mut head_record).unwrap();
    let mut frames = vec![Frame::data(EPOCH, 3, STREAM, 1, 0, head_record)];
    let mut sequence = 2;
    for part in [&body[..CUT], &body[CUT..]] {
        for chunk in part.chunks(MAX_BODY_PAYLOAD_LEN) {
            let mut record = Vec::new();
            encode_body(chunk, &mut record);
            frames.push(Frame::data(EPOCH, 3, STREAM, sequence, 0, record));
            sequence += 1;
        }
    }
    frames.push(Frame::data(
        EPOCH,
        3,
        STREAM,
        sequence,
        0,
        END_RECORD.to_vec(),
    ));
    frames.push(Frame::fin(EPOCH, 3, STREAM, sequence + 1, 0));
    frames
}

#[test]
fn lost_ack_does_not_repeat_response_bytes_or_skip_a_queued_body() {
    let policy = ResponsePolicy::new(BODY_LEN as u64).unwrap();
    let body: Vec<_> = (0..WORDS).flat_map(u32::to_le_bytes).collect();
    let frames = response(&body, &policy);
    let mut sender = StreamState::new(STREAM, CREDIT).unwrap();
    for frame in &frames {
        sender.send_frame(RESPONSE, frame).unwrap();
    }
    assert_eq!(sender.direction(RESPONSE).peer_acked(), 0);

    // Freeze a peer cursor before receipt, then after each record through
    // the last body. Leave END and FIN to arrive only via recovery.
    let received = frames.len() - 2;
    for snapshot_at in 0..=received {
        let mut receiver = StreamState::new(STREAM, CREDIT).unwrap();
        let mut reader = ResponseReader::new(policy.clone(), Method::Get);
        let mut decoded = Vec::new();
        let (mut heads, mut ends, mut fins) = (0, 0, 0);
        let mut deliver = |frame: Frame| {
            if frame.kind == FrameKind::Fin {
                reader.fin().unwrap();
                fins += 1;
                return;
            }
            let mut input = frame.payload.as_slice();
            while !input.is_empty() {
                match reader.read(&mut input).unwrap().unwrap() {
                    ResponseEvent::Head(head) => {
                        assert_eq!(head.body_length, Some(BODY_LEN as u64));
                        heads += 1;
                    }
                    ResponseEvent::Body(bytes) => decoded.extend_from_slice(bytes),
                    ResponseEvent::BodyZstd(_) => panic!("compression is off"),
                    ResponseEvent::End => ends += 1,
                }
            }
        };
        let mut peer = receiver.snapshot();
        for (i, frame) in frames[..received].iter().enumerate() {
            assert_eq!(
                receiver.receive_frame(RESPONSE, frame),
                Ok(ReceiveDisposition::Accepted)
            );
            if i + 1 == snapshot_at {
                peer = receiver.snapshot();
            }
            if i + 1 < received {
                deliver(receiver.take_next_ready(RESPONSE).unwrap());
            }
        }
        // The last BODY has been received but is still waiting for the
        // adapter. Every earlier record has already reached the reader.
        let replay = sender
            .reconcile_for_carrier(&peer, EPOCH, 4)
            .unwrap()
            .into_replay(RESPONSE);
        assert_eq!(replay.len(), frames.len() - snapshot_at);
        for (i, frame) in replay.into_iter().enumerate() {
            let index = snapshot_at + i;
            assert_eq!(frame.generation, 4);
            assert_eq!(frame.sequence, frames[index].sequence);
            assert!(frame.payload == frames[index].payload);
            let expected = if index < received {
                ReceiveDisposition::Duplicate
            } else {
                ReceiveDisposition::Accepted
            };
            assert_eq!(receiver.receive_owned_frame(RESPONSE, frame), Ok(expected));
        }
        while let Some(frame) = receiver.take_next_ready(RESPONSE) {
            deliver(frame);
        }
        assert_eq!((heads, ends, fins), (1, 1, 1));
        assert!(decoded == body, "body changed at snapshot {snapshot_at}");
        assert!(
            sender
                .reconcile_for_carrier(&receiver.snapshot(), EPOCH, 5)
                .unwrap()
                .replay(RESPONSE)
                .is_empty()
        );
    }
}

#[test]
fn conflicting_duplicate_at_the_cut_is_rejected_before_delivery() {
    let policy = ResponsePolicy::new(BODY_LEN as u64).unwrap();
    let frames = response(&vec![0x7a; BODY_LEN], &policy);
    let mut receiver = StreamState::new(STREAM, CREDIT).unwrap();
    let last = frames.len() - 3;
    for frame in &frames[..=last] {
        assert_eq!(
            receiver.receive_frame(RESPONSE, frame),
            Ok(ReceiveDisposition::Accepted)
        );
    }
    let mut changed = frames[last].clone();
    changed.generation = 4;
    assert_eq!(changed.payload.len(), RECORD_HEADER_LEN + BODY_LEN - CUT);
    changed.payload[RECORD_HEADER_LEN] ^= 1;
    assert_eq!(
        receiver.receive_frame(RESPONSE, &changed),
        Err(SequenceError::DuplicateConflict {
            sequence: changed.sequence
        })
    );
    assert!(receiver.ready_iter(RESPONSE).eq(frames[..=last].iter()));
}
