//! A lost ACK during a 4 MiB HTTP response (M6-C762, M6-C776).
//! The test replaces the active carrier in the fixture. The actor, stream
//! sequence, HTTP handoff and response decoder run their normal paths.

use super::{
    Direction, END_RECORD, EPOCH, Frame, FrameKind, HttpFixture, HttpRead, Method, Phase,
    ResponseEvent, ResponseHead, ResponsePolicy, ResponseReader, encode_body, encode_response_head,
};
use tunnel_http_forward::{MAX_BODY_PAYLOAD_LEN, RECORD_HEADER_LEN};
use tunnel_protocol::MAX_PAYLOAD_LEN;

const BODY_LEN: usize = 4 * 1024 * 1024;
const CUT: usize = 154_920;

fn download_bytes() -> Vec<u8> {
    // Match localPayload(size, 0x7a) in scripts/http-load-origin.cjs.
    let mut bytes = vec![0x7a; BODY_LEN];
    for (index, word) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate().skip(64) {
        let value = (index as u32).wrapping_mul(0x9e37_79b1) ^ 0x7a7a_7a7a;
        *word = value.to_le_bytes();
    }
    bytes
}

fn replace_carrier(fixture: &mut HttpFixture) {
    let session = fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .unwrap();
    let tx = session.data_tx().unwrap().clone();
    fixture.carrier.generation += 1;
    fixture.carrier.connection_id = "replacement".into();
    session.generation = fixture.carrier.generation;
    session
        .connection_id
        .clone_from(&fixture.carrier.connection_id);
    session.attach_data_for_test(tx);
}

async fn retained_response(conflicting: bool) {
    let mut fixture =
        HttpFixture::with_features(1, &[tunnel_protocol::HTTP_WINDOW_SPLIT_FEATURE.to_owned()])
            .await;
    let policy = ResponsePolicy::new(BODY_LEN as u64).unwrap();
    let head = ResponseHead {
        status: 200,
        headers: Vec::new(),
        body_length: Some(BODY_LEN as u64),
    };
    let mut wire = Vec::new();
    encode_response_head(&head, &policy, Method::Get, &mut wire).unwrap();
    let wire_cut = wire.len() + CUT + (1 + CUT / MAX_BODY_PAYLOAD_LEN) * RECORD_HEADER_LEN;
    let body = download_bytes();
    encode_body(&body, &mut wire);
    wire.extend_from_slice(&END_RECORD);
    assert_eq!(wire[wire_cut], body[CUT]);

    let mut reader = ResponseReader::new(policy, Method::Get);
    let (mut heads, mut received, mut ends) = (0, 0, 0);
    let mut sequence = 0;
    let direction = Direction::ConnectorToRelay;
    for (index, payload) in wire.chunks(MAX_PAYLOAD_LEN).enumerate() {
        sequence += 1;
        let repeat = index == wire_cut / MAX_PAYLOAD_LEN;
        let replay = if repeat {
            // Snapshot just before the frame arrives. Lose its ACK, then
            // deliver its bytes to the HTTP reader before replay.
            let snapshot = fixture.stream(1).sequence.snapshot();
            fixture.send_response_chunk(1, sequence, payload).await;
            let lost = fixture.drain_data();
            assert!(matches!(lost.as_slice(), [ack] if ack.kind == FrameKind::Ack));
            let mut frames = fixture.connectors[0]
                .reconcile_for_carrier(&snapshot, EPOCH, fixture.carrier.generation + 1)
                .unwrap()
                .into_replay(direction);
            assert_eq!(frames.len(), 1);
            let frame = frames.pop().unwrap();
            assert_eq!(frame.sequence, sequence);
            Some(frame)
        } else {
            fixture.response_data(1, sequence, payload).await;
            None
        };
        let data = if payload.len() == MAX_PAYLOAD_LEN {
            fixture.read_chunk(1).await
        } else {
            // Room for the last small piece can wait (M6-C955).
            let data = fixture.take_chunk(1).await;
            assert!(fixture.drain_data().is_empty());
            data
        };
        let mut input = data.as_slice();
        while !input.is_empty() {
            match reader.read(&mut input).unwrap() {
                Some(ResponseEvent::Head(actual)) => {
                    assert_eq!(actual.status, 200);
                    assert_eq!(actual.body_length, Some(BODY_LEN as u64));
                    heads += 1;
                }
                Some(ResponseEvent::Body(chunk)) => {
                    let next = received + chunk.len();
                    assert!(
                        body.get(received..next) == Some(chunk),
                        "response at {received}"
                    );
                    received = next;
                }
                Some(ResponseEvent::BodyZstd(_)) => panic!("compression is off"),
                Some(ResponseEvent::End) => ends += 1,
                None => assert!(input.is_empty()),
            }
        }
        if let Some(mut frame) = replay {
            assert!(received > CUT);
            replace_carrier(&mut fixture);
            assert_eq!(frame.generation, fixture.carrier.generation);
            if conflicting {
                frame.payload[wire_cut % MAX_PAYLOAD_LEN] ^= 1;
            }
            fixture.inbound(frame).await;
            if conflicting {
                assert!(!fixture.actor.sessions.contains_key(&fixture.key.scope()));
                assert_eq!(
                    fixture
                        .actor
                        .session_terminal_events
                        .back()
                        .map(|e| e.reason),
                    Some("INVALID_SEQUENCE")
                );
                return;
            }
            assert_eq!(fixture.stream(1).http.as_ref().unwrap().buffered(), 0);
            // The replacement ACK is charged until the writer consumes it.
            let replies = fixture.drain_data();
            assert!(matches!(replies.as_slice(), [ack] if ack.kind == FrameKind::Ack));
            assert_eq!(fixture.session_budget().0, 0);
            fixture.connectors[0]
                .receive_frame(Direction::RelayToConnector, &replies[0])
                .unwrap();
        }
    }
    assert!(!conflicting);
    assert_eq!(fixture.carrier.generation, 2);
    let fin = Frame::fin(EPOCH, 2, 1, sequence + 1, 2);
    fixture.connectors[0].send_frame(direction, &fin).unwrap();
    fixture.inbound(fin).await;
    assert_eq!(fixture.read(1).try_recv(), Ok(HttpRead::Fin));
    reader.fin().unwrap();
    assert_eq!(reader.phase(), Phase::Complete);
    assert_eq!((heads, received, ends), (1, BODY_LEN, 1));
}

#[tokio::test]
async fn stale_snapshot_replay_delivers_a_complete_download_once() {
    retained_response(false).await;
}

#[tokio::test]
async fn conflicting_replay_stops_the_session_before_public_delivery() {
    retained_response(true).await;
}
