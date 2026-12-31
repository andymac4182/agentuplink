use super::*;

#[test]
fn parser_consumes_a_complete_record_in_one_outer_frame() {
    let mut buffer = Vec::new();
    let responses = parse_echo_records(&mut buffer, &mut None, "canary", record(b"abc"))
        .expect("complete record parses");
    assert_eq!(responses.len(), 1);
    assert_eq!(&responses[0][..4], &(9_u32.to_be_bytes()));
    assert_eq!(&responses[0][4..], b"canaryabc");
    assert!(buffer.is_empty());
}

#[test]
fn parser_retains_split_header_and_payload_until_complete() {
    let encoded = record(b"split");
    let mut buffer = Vec::new();
    assert!(
        parse_echo_records(&mut buffer, &mut None, "", encoded[..2].to_vec())
            .expect("header fragment parses")
            .is_empty()
    );
    let responses = parse_echo_records(&mut buffer, &mut None, "", encoded[2..].to_vec())
        .expect("payload fragment parses");
    assert_eq!(responses.len(), 1);
    assert_eq!(&responses[0][..], &record(b"split"));
    assert!(buffer.is_empty());
}

#[test]
fn parser_consumes_coalesced_and_empty_records() {
    let mut payload = record(b"first");
    payload.extend_from_slice(&record(b""));
    payload.extend_from_slice(&record(b"third"));
    let mut buffer = Vec::new();
    let responses =
        parse_echo_records(&mut buffer, &mut None, "x", payload).expect("coalesced records parse");
    assert_eq!(responses.len(), 3);
    assert_eq!(&responses[1][..], &record(b"x"));
    assert!(buffer.is_empty());
}

#[test]
fn parser_compacts_complete_records_and_keeps_only_the_fragmented_suffix() {
    let first = record(b"first");
    let second = record(b"second");
    let mut buffer = Vec::new();

    let mut first_batch = first.clone();
    first_batch.extend_from_slice(&second[..2]);
    let responses = parse_echo_records(&mut buffer, &mut None, "x", first_batch)
        .expect("complete record and split next header parse");
    assert_eq!(responses.as_slice(), [record(b"xfirst")]);
    assert_eq!(buffer, second[..2]);

    let responses = parse_echo_records(&mut buffer, &mut None, "x", second[2..].to_vec())
        .expect("fragmented record completes");
    assert_eq!(responses.as_slice(), [record(b"xsecond")]);
    assert!(buffer.is_empty());
}

#[test]
fn parser_accepts_maximum_record_and_canary() {
    let body = vec![0x5a; M2_MAX_RECORD_BYTES];
    let canary = "c".repeat(M2_MAX_CANARY_BYTES);
    let encoded = record(&body);
    let mut buffer = Vec::new();
    let responses = parse_echo_records(&mut buffer, &mut None, &canary, encoded)
        .expect("maximum bounded record parses");
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0].len(), M2_MAX_STREAM_RESPONSE_BYTES);
    assert!(buffer.is_empty());
}

#[test]
fn echo_parser_moves_the_only_record_and_releases_large_reassembly_storage() {
    let mut buffer = Vec::new();
    let mut data = record(b"one");
    data.reserve_exact(2);
    let storage = data.as_ptr();
    let records = parse_echo_records(&mut buffer, &mut None, "xy", data).unwrap();
    assert!(!records.spilled());
    assert_eq!(records[0].as_ptr(), storage);
    assert_eq!(records[0], record(b"xyone"));
    assert_eq!(buffer.capacity(), 0);

    let data = record(&vec![0xA5; M2_MAX_RECORD_BYTES]);
    for split in [1, 4, MAX_PAYLOAD_LEN - 1, MAX_PAYLOAD_LEN] {
        assert!(
            parse_echo_records(&mut buffer, &mut None, "xy", data[..split].to_vec())
                .unwrap()
                .is_empty()
        );
        let records =
            parse_echo_records(&mut buffer, &mut None, "xy", data[split..].to_vec()).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(&records[0][4..6], b"xy");
        assert_eq!(&records[0][6..], &data[4..]);
        assert_eq!(buffer.capacity(), 0);
    }
}

#[test]
fn tiny_incomplete_suffix_does_not_pin_a_full_echo_frame() {
    let mut input = record(&vec![1; MAX_PAYLOAD_LEN - 5]);
    input.push(0);
    let mut buffer = Vec::new();
    let records = parse_echo_records(&mut buffer, &mut None, "", input).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(buffer, [0]);
    assert!(buffer.capacity() < 1024);
}

#[tokio::test]
async fn unary_echo_reuses_owned_data_for_a_canary_that_fits() {
    for canary in ["", "π!", "a-longer-canary"] {
        let (mut actor, _active_key, _carrier, _control) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = test_stream();
        stream.operation = "echo".to_owned();
        stream.device_canary = Some(canary.into());
        stream.auth.transition(AuthEvent::Confirm).expect("confirm");
        actor.streams.insert(1, stream);

        let body = b"\x00\xffecho";
        let mut input = Vec::with_capacity(body.len() + 3);
        input.extend_from_slice(body);
        let ptr = input.as_ptr();
        actor.dispatch_payload(1, input).await.expect("echo");
        let reply = actor.streams[&1]
            .sequence
            .direction(Direction::ConnectorToRelay)
            .retained_frame(1)
            .expect("valid sequence")
            .expect("unacknowledged reply");
        if canary.len() <= 3 {
            assert_eq!(reply.payload.as_ptr(), ptr);
        }
        assert_eq!(&reply.payload[..canary.len()], canary.as_bytes());
        assert_eq!(&reply.payload[canary.len()..], body);
    }
}

#[tokio::test]
async fn non_stream_echo_maximum_body_with_canary_stays_within_credit() {
    let (mut actor, _active_key, mut carrier_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    stream.operation = "echo".to_owned();
    stream.device_canary = Some("c".repeat(M2_MAX_CANARY_BYTES).into_boxed_str());
    stream.auth.transition(AuthEvent::Confirm).expect("confirm");
    stream.sequence = StreamState::with_credits(
        1,
        (M2_MAX_RECORD_BYTES + M2_MAX_CANARY_BYTES) as u64,
        (M2_MAX_RECORD_BYTES + M2_MAX_CANARY_BYTES) as u64,
    )
    .expect("maximum non-stream echo credit is valid");
    actor.streams.insert(1, stream);

    actor
        .dispatch_payload(1, vec![0x5a; M2_MAX_RECORD_BYTES])
        .await
        .expect("maximum non-stream echo should emit both response frames");

    let mut frames = Vec::new();
    while let Ok(command) = carrier_receiver.try_recv() {
        if let CarrierCommand::Frame(frame) = command {
            frames.push(Frame::decode(&frame.bytes).expect("response frame decodes"));
        }
    }
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].kind, FrameKind::Data);
    assert_eq!(frames[1].kind, FrameKind::Data);
    assert_eq!(frames[0].payload.len(), MAX_PAYLOAD_LEN);
    assert_eq!(frames[1].payload.len(), M2_MAX_CANARY_BYTES);
    assert_eq!(frames[0].sequence, 1);
    assert_eq!(frames[1].sequence, 2);
    assert_eq!(
        frames
            .iter()
            .map(|frame| frame.payload.len())
            .sum::<usize>(),
        M2_MAX_RECORD_BYTES + M2_MAX_CANARY_BYTES
    );
}

#[test]
fn parser_rejects_record_length_above_bound() {
    let mut buffer = Vec::new();
    let invalid = (M2_MAX_RECORD_BYTES as u32 + 1).to_be_bytes();
    assert!(parse_echo_records(&mut buffer, &mut None, "", invalid.to_vec()).is_err());
}

#[tokio::test]
async fn late_oversized_record_discards_earlier_echoes_and_resets_the_stream() {
    let (mut actor, _active_key, mut carrier_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    stream.auth.transition(AuthEvent::Confirm).expect("confirm");
    actor.streams.insert(1, stream);

    let mut payload = record(b"valid-before-error");
    payload.extend_from_slice(&(M2_MAX_RECORD_BYTES as u32 + 1).to_be_bytes());
    actor
        .dispatch_stream_records(1, payload)
        .await
        .expect("malformed record is answered with a stream reset");

    let mut frames = Vec::new();
    while let Ok(command) = carrier_receiver.try_recv() {
        if let CarrierCommand::Frame(frame) = command {
            frames.push(Frame::decode(&frame.bytes).expect("carrier frame decodes"));
        }
    }
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].kind, FrameKind::Reset);
    assert_eq!(
        frames[0].reset_reason().expect("reset reason decodes"),
        Some(M2_RESET_RECORD_LIMIT)
    );
    assert_eq!(actor.unframed_echo_bytes, 0);
    assert!(actor.pending_outputs.is_empty());
}

#[tokio::test]
async fn complete_echo_responses_keep_order_and_release_the_unframed_charge() {
    let (mut actor, _active_key, mut carrier_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    stream.device_canary = Some("x".into());
    stream.auth.transition(AuthEvent::Confirm).expect("confirm");
    actor.streams.insert(1, stream);

    let payload = [record(b"first"), record(b"second")].concat();
    actor
        .dispatch_stream_records(1, payload)
        .await
        .expect("bounded echo batch emits");

    let mut frames = Vec::new();
    while let Ok(command) = carrier_receiver.try_recv() {
        if let CarrierCommand::Frame(frame) = command {
            frames.push(Frame::decode(&frame.bytes).expect("carrier frame decodes"));
        }
    }
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].sequence, 1);
    assert_eq!(frames[1].sequence, 2);
    assert_eq!(
        [frames[0].payload.as_slice(), frames[1].payload.as_slice()].concat(),
        [record(b"xfirst"), record(b"xsecond")].concat()
    );
    assert_eq!(actor.unframed_echo_bytes, 0);
    assert!(actor.pending_outputs.is_empty());
}

#[tokio::test]
async fn frozen_single_frame_echo_moves_its_response_into_the_pending_queue() {
    let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    stream.auth.transition(AuthEvent::Confirm).expect("confirm");
    actor.streams.insert(1, stream);
    actor.admission.apply(AdmissionEvent::Freeze);

    let response = record(b"owned response");
    let response_ptr = response.as_ptr();
    let response_len = response.len();
    actor
        .emit_echo_responses(1, [response])
        .await
        .expect("frozen writer queues the response");

    assert_eq!(actor.pending_outputs.len(), 1);
    assert_eq!(actor.pending_outputs[0].payload.as_ptr(), response_ptr);
    assert_eq!(actor.pending_outputs[0].payload, record(b"owned response"));
    assert_eq!(actor.pending_output_bytes, response_len);
    assert_eq!(actor.unframed_echo_bytes, 0);
}

#[tokio::test]
async fn the_last_fifo_slot_reuses_the_response_before_splitting_it() {
    for extra_record in [false, true] {
        let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = test_stream();
        stream.auth.transition(AuthEvent::Confirm).unwrap();
        actor.streams.insert(1, stream);
        actor.config.limits.max_queue_frames = 1;
        actor.admission.apply(AdmissionEvent::Freeze);

        let mut first = record(&vec![7; MAX_PAYLOAD_LEN]);
        let tail = record(b"last");
        if extra_record {
            first.reserve_exact(tail.len());
        }
        let address = first.as_ptr();
        let mut responses = vec![first];
        if extra_record {
            responses.push(tail);
        }
        let expected = responses.concat();
        actor.emit_echo_responses(1, responses).await.unwrap();
        assert_eq!(actor.pending_outputs.len(), 1);
        assert_eq!(actor.pending_outputs[0].payload.as_ptr(), address);
        assert_eq!(actor.pending_outputs[0].payload, expected);
        assert_eq!(actor.pending_output_bytes, expected.len());
        assert_eq!(actor.unframed_echo_bytes, 0);
    }
}

/// `totals` recounts everything in a debug build and compares, so each
/// question here is a check of its own.
#[test]
fn the_running_totals_follow_every_change_of_every_stream() {
    let mut streams = LiveStreams::default();
    let mut expected = 0;
    for id in 1..=20 {
        let mut stream = test_stream();
        stream.pending_bytes = 100;
        assert!(streams.insert(id, stream).is_none());
        expected += 100;
        assert_eq!(streams.totals().retained_bytes, expected);
    }
    for round in 0..3 {
        for id in (1..=20).rev() {
            // Changed after it was handed out, and asked between changes.
            let stream = streams.get_mut(&id).unwrap();
            stream.pending_bytes += 7;
            assert_eq!(streams.totals().retained_bytes, expected + 7);
            streams.get_mut(&id).unwrap().record_buffer.push(round);
            expected += 8;
            assert_eq!(streams.totals().retained_bytes, expected);
        }
    }
    assert!(streams.get_mut(&99).is_none());
    // A replaced one, a settled one and a loose one leave with their share.
    assert!(streams.insert(9, test_stream()).is_some());
    expected -= 124;
    assert_eq!(streams.totals().retained_bytes, expected);
    assert!(streams.remove(&20).is_some());
    assert!(streams.get_mut(&3).is_some());
    assert!(streams.remove(&3).is_some());
    assert!(streams.remove(&3).is_none());
    expected -= 248;
    assert_eq!(streams.totals().retained_bytes, expected);
    assert_eq!(streams.len(), 18);
}

#[test]
fn stream_totals_survive_missing_lookups_and_replacing_the_last_mutable_stream() {
    let mut streams = LiveStreams::default();
    streams.insert(1, test_stream());
    streams.get_mut(&1).unwrap().pending_bytes = 17;
    assert!(streams.get_mut(&2).is_none());
    assert_eq!(streams.totals().retained_bytes, 17);
    streams.get_mut(&1).unwrap().pending_bytes += 3;
    streams.insert(2, test_stream());
    streams.get_mut(&2).unwrap().pending_bytes = 11;
    assert_eq!(streams.totals().retained_bytes, 31);
    assert_eq!(streams.insert(2, test_stream()).unwrap().pending_bytes, 11);
    assert_eq!(streams.totals().retained_bytes, 20);
    assert_eq!(streams.remove(&2).unwrap().pending_bytes, 0);
    assert_eq!(streams.remove(&1).unwrap().pending_bytes, 20);
    assert_eq!(streams.totals(), StreamTotals::default());
}

#[test]
fn multi_value_test_helper_keeps_stream_totals_exact() {
    let mut streams = LiveStreams::default();
    streams.insert(1, test_stream());
    streams.insert(2, test_stream());
    for stream in streams.values_mut() {
        stream.pending_bytes += 7;
    }
    assert_eq!(streams.totals().retained_bytes, 14);
}

#[test]
fn reset_admission_is_idempotent_before_and_after_flush() {
    let mut stream = test_stream();
    assert!(queue_reset_once(&mut stream));
    assert!(!queue_reset_once(&mut stream));
    assert!(stream.output.reset_queued());

    stream
        .output
        .transition(OutputEvent::ResetSequenced)
        .expect("a queued RESET is sequenced");
    assert!(!queue_reset_once(&mut stream));
}

#[test]
fn stream_forget_accepts_complementary_sender_receiver_state() {
    let stream_id = 7;
    let mut relay = StreamState::new(stream_id, 128).expect("relay sequence");
    let mut connector = StreamState::new(stream_id, 128).expect("connector sequence");

    let request = Frame::data(1, 1, stream_id, 1, 0, b"req".to_vec());
    connector
        .send_frame(Direction::ConnectorToRelay, &request)
        .expect("connector DATA is admitted");
    relay
        .receive_frame(Direction::ConnectorToRelay, &request)
        .expect("relay receives connector DATA");
    let request_fin = Frame::fin(1, 1, stream_id, 2, 0);
    connector
        .send_frame(Direction::ConnectorToRelay, &request_fin)
        .expect("connector FIN is admitted");
    relay
        .receive_frame(Direction::ConnectorToRelay, &request_fin)
        .expect("relay receives connector FIN");
    relay
        .mark_delivered(Direction::ConnectorToRelay, 2)
        .expect("relay delivers connector request");

    let response = Frame::data(1, 1, stream_id, 1, 2, b"resp".to_vec());
    relay
        .send_frame(Direction::RelayToConnector, &response)
        .expect("relay DATA is admitted");
    connector
        .receive_frame(Direction::RelayToConnector, &response)
        .expect("connector receives relay DATA");
    let response_fin = Frame::fin(1, 1, stream_id, 2, 2);
    relay
        .send_frame(Direction::RelayToConnector, &response_fin)
        .expect("relay FIN is admitted");
    connector
        .receive_frame(Direction::RelayToConnector, &response_fin)
        .expect("connector receives relay FIN");
    connector
        .mark_delivered(Direction::RelayToConnector, 2)
        .expect("connector delivers relay response");

    let final_ack = Frame::ack(1, 1, stream_id, 2);
    connector
        .send_frame(Direction::ConnectorToRelay, &final_ack)
        .expect("connector ACK is admitted");
    relay
        .receive_frame(Direction::ConnectorToRelay, &final_ack)
        .expect("relay receives connector ACK");

    let owner_state = ResumeDirectionState::from_sequence_snapshot(
        stream_id,
        relay.snapshot().direction(Direction::RelayToConnector),
    )
    .expect("relay sender snapshot encodes");
    M2Actor::validate_owner_stream_forget_state(
        &connector,
        Direction::RelayToConnector,
        &owner_state,
    )
    .expect("complementary endpoint state is valid");

    let mut byte_mismatch = owner_state.clone();
    byte_mismatch.sent_bytes += 1;
    assert!(
        M2Actor::validate_owner_stream_forget_state(
            &connector,
            Direction::RelayToConnector,
            &byte_mismatch,
        )
        .is_err()
    );

    let mut terminal_mismatch = owner_state.clone();
    terminal_mismatch.send_terminal =
        Some(tunnel_protocol::rotation_control::TerminalState::Reset { reason: 9 });
    assert!(
        M2Actor::validate_owner_stream_forget_state(
            &connector,
            Direction::RelayToConnector,
            &terminal_mismatch,
        )
        .is_err()
    );

    let mut replay_gap = owner_state.clone();
    replay_gap.peer_acked = replay_gap.last_emitted - 1;
    replay_gap.replay_floor = Some(replay_gap.last_emitted);
    assert!(
        M2Actor::validate_owner_stream_forget_state(
            &connector,
            Direction::RelayToConnector,
            &replay_gap,
        )
        .is_err()
    );

    let mut wrong_direction = owner_state;
    assert!(
        M2Actor::validate_owner_stream_forget_state(
            &connector,
            Direction::ConnectorToRelay,
            &wrong_direction,
        )
        .is_err()
    );
    wrong_direction.stream_id = stream_id + 1;
    assert!(
        M2Actor::validate_owner_stream_forget_state(
            &connector,
            Direction::RelayToConnector,
            &wrong_direction,
        )
        .is_err()
    );
}

#[tokio::test]
async fn stream_forget_waits_for_owner_ack_on_independent_data_channel() {
    let stream_id = 41;
    let mut relay = StreamState::new(stream_id, 1_024).expect("relay sequence");
    let mut connector = StreamState::new(stream_id, 1_024).expect("connector sequence");

    // Complete both terminal directions, but deliberately send the relay's
    // terminal frame without an ACK for the connector's C2R FIN. The
    // connector can therefore send its final C2R ACK to the owner while
    // its local C2R sender still has peer_acked < last_emitted. The owner
    // observes that ACK and may publish STREAM_FORGET before its separate
    // data-channel ACK reaches the connector.
    let connector_fin = Frame::fin(1, 1, stream_id, 1, 0);
    connector
        .send_frame(Direction::ConnectorToRelay, &connector_fin)
        .expect("connector FIN is admitted");
    relay
        .receive_frame(Direction::ConnectorToRelay, &connector_fin)
        .expect("relay receives connector FIN");
    relay
        .mark_delivered(Direction::ConnectorToRelay, 1)
        .expect("relay delivers connector FIN");

    let relay_fin = Frame::fin(1, 1, stream_id, 1, 0);
    relay
        .send_frame(Direction::RelayToConnector, &relay_fin)
        .expect("relay FIN is admitted");
    connector
        .receive_frame(Direction::RelayToConnector, &relay_fin)
        .expect("connector receives relay FIN");
    connector
        .mark_delivered(Direction::RelayToConnector, 1)
        .expect("connector delivers relay FIN");

    let connector_ack = Frame::ack(1, 1, stream_id, 1);
    connector
        .send_frame(Direction::ConnectorToRelay, &connector_ack)
        .expect("connector final C2R ACK is admitted");
    relay
        .receive_frame(Direction::ConnectorToRelay, &connector_ack)
        .expect("relay observes the final C2R ACK");

    let relay_snapshot = relay.snapshot();
    assert_eq!(
        relay_snapshot
            .direction(Direction::ConnectorToRelay)
            .receive_terminal,
        Some(tunnel_protocol::sequence::Terminal::Fin)
    );
    assert_eq!(
        relay_snapshot
            .direction(Direction::ConnectorToRelay)
            .delivered_contiguous,
        1
    );
    let owner_state = ResumeDirectionState::from_sequence_snapshot(
        stream_id,
        relay_snapshot.direction(Direction::RelayToConnector),
    )
    .expect("owner terminal snapshot encodes");
    assert_eq!(owner_state.stream_id, stream_id);
    assert_eq!(
        owner_state.send_terminal,
        Some(tunnel_protocol::rotation_control::TerminalState::Fin)
    );
    assert_eq!(owner_state.peer_acked, owner_state.last_emitted);
    assert_eq!(
        connector
            .direction(Direction::ConnectorToRelay)
            .peer_acked(),
        0,
        "the connector has sent its final C2R ACK, but the owner's data ACK has not arrived"
    );
    assert_eq!(
        connector
            .direction(Direction::ConnectorToRelay)
            .send_terminal(),
        Some(tunnel_protocol::sequence::Terminal::Fin)
    );
    assert_eq!(
        connector
            .direction(Direction::RelayToConnector)
            .receive_terminal(),
        Some(tunnel_protocol::sequence::Terminal::Fin)
    );

    assert!(
        M2Actor::validate_owner_stream_forget_state(
            &connector,
            Direction::RelayToConnector,
            &owner_state,
        )
        .is_err(),
        "the owner proof is valid while the connector sender is still awaiting its data ACK"
    );

    let (mut actor, key, mut carrier_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    stream.sequence = connector;
    stream.input.transition(InputEvent::Fin);
    stream
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("an open response direction accepts its FIN");
    actor.streams.insert(stream_id, stream);
    let forget = tunnel_protocol::rotation_control::StreamForget {
        message_id: "forget-before-owner-ack".to_owned(),
        reply_to: String::new(),
        session_id: "session".to_owned(),
        epoch: 1,
        stream_id,
        operation_id: "operation".to_owned(),
        direction: Direction::RelayToConnector,
        final_state: owner_state,
    };
    assert_eq!(forget.session_id, "session");
    assert_eq!(forget.epoch, 1);
    assert_eq!(forget.stream_id, stream_id);
    assert_eq!(forget.operation_id, "operation");
    assert_eq!(
        actor
            .streams
            .get(&stream_id)
            .expect("stream identity is retained")
            .operation_id,
        forget.operation_id
    );

    // This is the independent control-channel overtaking point. The proof
    // is authenticated and terminal, but local C2R peer_acked is still
    // behind; the staged runtime must retain the stream for revalidation.
    actor
        .handle_control(ControlMessage::StreamForget(forget))
        .await
        .expect("overtaking STREAM_FORGET enters bounded proof-pending state");
    assert!(actor.streams.contains_key(&stream_id));
    assert!(
        actor
            .pending_forgets
            .get(&stream_id)
            .is_some_and(|pending| {
                pending.barriers.queued(&key) && pending.barriers.completed_len() == 0
            })
    );
    assert!(matches!(
        carrier_receiver
            .try_recv()
            .expect("proof-pending FORGET queues a carrier barrier"),
        CarrierCommand::Barrier
    ));

    // The owner's final data-channel ACK arrives after STREAM_FORGET. It
    // closes the exact C2R sender proof without changing the terminal
    // identity or either stream cursor.
    actor
        .handle_frame(key.clone(), Frame::ack(1, 1, stream_id, 1))
        .await
        .expect("later owner ACK must converge the local sender proof");
    let local = actor
        .streams
        .get(&stream_id)
        .expect("stream remains until its barrier completes")
        .sequence
        .snapshot();
    assert_eq!(
        local.direction(Direction::ConnectorToRelay).peer_acked,
        local.direction(Direction::ConnectorToRelay).last_emitted
    );
    assert_eq!(
        local.direction(Direction::ConnectorToRelay).send_terminal,
        Some(tunnel_protocol::sequence::Terminal::Fin)
    );
    assert_eq!(
        local
            .direction(Direction::RelayToConnector)
            .receive_terminal,
        Some(tunnel_protocol::sequence::Terminal::Fin)
    );
    assert!(actor.streams.contains_key(&stream_id));
    let pending_proof = actor
        .pending_forgets
        .get(&stream_id)
        .expect("proof remains retained until the barrier completes");
    M2Actor::validate_owner_stream_forget_state(
        &actor
            .streams
            .get(&stream_id)
            .expect("stream remains for final validation")
            .sequence,
        Direction::RelayToConnector,
        &pending_proof.forget.final_state,
    )
    .expect("the later owner ACK completes the exact terminal proof");

    actor
        .handle_barrier_complete(&key)
        .expect("the retained carrier barrier completes after the ACK");
    assert!(
        !actor.streams.contains_key(&stream_id),
        "reclamation must wait for both the later ACK and the carrier barrier"
    );
    assert!(!actor.pending_forgets.contains_key(&stream_id));
    assert_eq!(actor.forgotten_stream_through, stream_id);
}

/// An HTTP stream whose request FIN was received in order.
pub(super) fn http_stream_with_request_fin(stream_id: u64) -> M2Stream {
    http_stream_awaiting_response(stream_id, 1024)
}

pub(super) fn http_stream_awaiting_response(stream_id: u64, window: u64) -> M2Stream {
    let (notifier, _signal) = tunnel_http_bridge::reset_signal_pair();
    let mut stream = test_stream();
    stream.operation = HTTP_FORWARD_OPERATION.to_owned();
    stream.operation_id = format!("http-operation-{stream_id}");
    stream.sequence = StreamState::new(stream_id, window).expect("test sequence");
    stream.http = Some(m2_http::DeviceHttpState::new(
        notifier,
        window,
        tunnel_http_bridge::PauseController::new(false),
        None,
    ));
    stream
        .sequence
        .receive_frame(
            Direction::RelayToConnector,
            &Frame::fin(1, 1, stream_id, 1, 0),
        )
        .expect("request FIN");
    stream
}

/// A live HTTP_FORWARD stream with the complete terminal sequence proof
/// used by STREAM_FORGET tests. The operation ID stays distinct from the
/// operation kind, matching the wire contract.
fn completed_http_stream_for_reclaim(stream_id: u64) -> (M2Stream, ResumeDirectionState) {
    let (mut sequence, final_state) = test_owner_forget_sequence(stream_id);
    // Complete the connector sender's peer-ACK side as well. The helper
    // above stops at the owner's snapshot so other tests can exercise the
    // overtaking case; reclaim requires the full post-barrier proof.
    let owner_ack = Frame::ack(1, 1, stream_id, 1);
    sequence
        .receive_frame(Direction::RelayToConnector, &owner_ack)
        .expect("owner final ACK completes the connector sender proof");
    let mut stream = http_stream_awaiting_response(stream_id, 1_024);
    stream.sequence = sequence;
    assert!(stream.input.transition(InputEvent::Fin));
    stream
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("HTTP response accepts FIN");
    (stream, final_state)
}

pub(super) fn http_forget_for(
    stream_id: u64,
    final_state: ResumeDirectionState,
) -> tunnel_protocol::rotation_control::StreamForget {
    tunnel_protocol::rotation_control::StreamForget {
        message_id: format!("forget-http-{stream_id}"),
        reply_to: String::new(),
        session_id: "session".to_owned(),
        epoch: 1,
        stream_id,
        operation_id: format!("http-operation-{stream_id}"),
        direction: Direction::RelayToConnector,
        final_state,
    }
}

#[tokio::test]
async fn http_reclaim_waits_for_the_real_forget_barrier_and_ignores_non_http() {
    let (mut actor, key, mut carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 8);
    actor.http_reclaim_enabled = true;
    let stream_id = 41;
    let (stream, final_state) = completed_http_stream_for_reclaim(stream_id);
    actor.streams.insert(stream_id, stream);
    actor
        .handle_control(ControlMessage::StreamForget(http_forget_for(
            stream_id,
            final_state,
        )))
        .await
        .expect("HTTP FORGET is queued");
    assert!(actor.streams.contains_key(&stream_id));
    assert!(actor.pending_forgets.contains_key(&stream_id));
    assert!(actor.pending_http_reclaims.is_empty());
    assert!(matches!(
        carrier_receiver.try_recv(),
        Ok(CarrierCommand::Barrier)
    ));
    assert!(control_receiver.try_recv().is_err());

    actor
        .handle_barrier_complete(&key)
        .expect("barrier completes the authenticated FORGET");
    assert!(!actor.streams.contains_key(&stream_id));
    assert!(!actor.pending_forgets.contains_key(&stream_id));
    assert!(actor.pending_http_reclaims.contains(&stream_id));
    assert!(control_receiver.try_recv().is_err());
    actor
        .flush_pending_http_reclaims(true)
        .expect("single reclaim remainder is retryable");
    assert!(matches!(
        drain_control_messages(&mut control_receiver).as_slice(),
        [ControlMessage::StreamReclaimed(notice)] if notice.stream_ids == [stream_id]
    ));

    // A terminal non-HTTP stream follows the same proof/barrier path but
    // cannot consume the HTTP reclaim queue.
    let non_http_id = 43;
    let (mut non_http, final_state) = completed_http_stream_for_reclaim(non_http_id);
    non_http.operation_id = "echo-operation-43".to_owned();
    non_http.operation = "echo_stream".to_owned();
    non_http.http = None;
    actor.streams.insert(non_http_id, non_http);
    let mut forget = http_forget_for(non_http_id, final_state);
    forget.operation_id = "echo-operation-43".to_owned();
    actor
        .handle_control(ControlMessage::StreamForget(forget))
        .await
        .expect("non-HTTP FORGET is queued");
    actor
        .handle_barrier_complete(&key)
        .expect("non-HTTP barrier completes");
    assert!(!actor.pending_http_reclaims.contains(&non_http_id));
    assert!(control_receiver.try_recv().is_err());
}

#[tokio::test]
async fn http_reclaim_retries_after_noncritical_control_queue_pressure() {
    let (mut actor, key, mut carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 1);
    actor.http_reclaim_enabled = true;
    let stream_id = 47;
    let (stream, final_state) = completed_http_stream_for_reclaim(stream_id);
    actor.streams.insert(stream_id, stream);
    actor
        .handle_control(ControlMessage::StreamForget(http_forget_for(
            stream_id,
            final_state,
        )))
        .await
        .expect("HTTP FORGET is queued");
    assert!(matches!(
        carrier_receiver.try_recv(),
        Ok(CarrierCommand::Barrier)
    ));
    actor
        .handle_barrier_complete(&key)
        .expect("barrier completes the authenticated FORGET");

    actor
        .send_control(
            ControlMessage::Ping(Ping::new("fill", "session", 1, 1)),
            None,
        )
        .expect("the noncritical queue has one slot");
    actor
        .flush_pending_http_reclaims(true)
        .expect("QueueLimit retains the reclaim ID");
    assert!(actor.pending_http_reclaims.contains(&stream_id));

    control_receiver
        .try_recv()
        .expect("drain the unrelated noncritical control");
    actor
        .flush_pending_http_reclaims(true)
        .expect("reclaim retries after the queue drains");
    assert!(actor.pending_http_reclaims.is_empty());
    assert!(matches!(
        drain_control_messages(&mut control_receiver).as_slice(),
        [ControlMessage::StreamReclaimed(notice)] if notice.stream_ids == [stream_id]
    ));
}

#[tokio::test]
async fn reclaim_backlog_drains_in_bounded_batches_behind_writer_pressure() {
    let (mut actor, _key, _carrier, mut control) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 2);
    actor.http_reclaim_enabled = true;
    let max = tunnel_protocol::http_open::MAX_RECLAIM_IDS;
    let ids = (1..=M2_PENDING_RECLAIM_IDS as u64).collect::<Vec<_>>();
    actor
        .pending_http_reclaims
        .extend(ids.iter().rev().copied());
    let mut got = Vec::new();
    for _ in 0..ids.len().div_ceil(2 * max) {
        actor.flush_pending_http_reclaims(true).unwrap();
        let messages = drain_control_messages(&mut control);
        assert!((1..=2).contains(&messages.len()));
        for message in messages {
            let ControlMessage::StreamReclaimed(batch) = message else {
                panic!("expected release notice")
            };
            assert_eq!(batch.stream_ids.len(), max);
            got.extend(batch.stream_ids);
        }
    }
    assert!(actor.pending_http_reclaims.is_empty());
    assert_eq!(got, ids);
}

#[tokio::test]
async fn http_reclaim_batches_are_sorted_and_leave_one_tick_remainder() {
    let (mut actor, key, mut carrier_receiver, mut control_receiver) =
        test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 8);
    actor.http_reclaim_enabled = true;
    for stream_id in 1..=17 {
        let (stream, final_state) = completed_http_stream_for_reclaim(stream_id);
        actor.streams.insert(stream_id, stream);
        actor
            .handle_control(ControlMessage::StreamForget(http_forget_for(
                stream_id,
                final_state,
            )))
            .await
            .expect("HTTP FORGET is queued");
        assert!(matches!(
            carrier_receiver.try_recv(),
            Ok(CarrierCommand::Barrier)
        ));
        actor
            .handle_barrier_complete(&key)
            .expect("HTTP FORGET barrier completes");
    }
    let messages = drain_control_messages(&mut control_receiver);
    assert!(matches!(
        messages.as_slice(),
        [ControlMessage::StreamReclaimed(first)]
            if first.stream_ids == (1..=16).collect::<Vec<_>>()
    ));
    assert_eq!(
        actor
            .pending_http_reclaims
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        [17]
    );

    actor
        .flush_pending_http_reclaims(true)
        .expect("the final one is sent on a regular tick");
    assert!(matches!(
        drain_control_messages(&mut control_receiver).as_slice(),
        [ControlMessage::StreamReclaimed(last)] if last.stream_ids == [17]
    ));
}

fn cancel_for(stream_id: u64) -> Cancel {
    Cancel::new(
        format!("cancel-{stream_id}"),
        "session",
        1,
        stream_id,
        format!("http-operation-{stream_id}"),
    )
}

/// The relay's RESET ends the request direction as its FIN does.  With
/// the response FIN sequenced both directions have ended, and the owner
/// may have forgotten the stream before the cancelled exchange, or a
/// CANCEL, asks for a RESET.  Sent, it was never acknowledged: the FORGET
/// proof expired after five seconds and took the whole session with it.
#[tokio::test]
async fn no_reset_follows_a_response_fin_and_the_relays_reset() {
    let (mut actor, _key, mut carrier_receiver, _control) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let stream_id = 11;
    let mut stream = http_stream_with_request_fin(stream_id);
    stream.sequence = StreamState::new(stream_id, 1024).expect("test sequence");
    let reset = Frame::reset(
        1,
        1,
        stream_id,
        1,
        0,
        tunnel_protocol::reset_reason::CANCELLED,
    );
    stream
        .sequence
        .receive_frame(Direction::RelayToConnector, &reset)
        .expect("the relay's RESET");
    stream
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("an open response direction accepts its FIN");
    actor.streams.insert(stream_id, stream);

    actor
        .emit_terminal(PendingOutput {
            stream_id,
            kind: FrameKind::Reset,
            payload: Vec::new(),
            reset_reason: Some(tunnel_protocol::reset_reason::CANCELLED),
        })
        .await
        .expect("nothing is left to reset");
    actor
        .handle_cancel(cancel_for(stream_id))
        .await
        .expect("cancel is accepted");
    let stream = actor.streams.get(&stream_id).expect("stream retained");
    assert!(!stream.output.reset() && !stream.output.reset_queued());
    assert!(carrier_receiver.try_recv().is_err(), "nothing was queued");
}

/// The same for a RESET that already waits for the writer when the
/// relay's FIN or RESET arrives.  The relay is played by a real sequence
/// state, so the FORGET completes only if nothing is left unacknowledged.
#[tokio::test]
async fn a_waiting_reset_is_dropped_when_the_relays_terminal_arrives() {
    for (frozen, relay_resets) in [(false, false), (false, true), (true, false), (true, true)] {
        let case = format!("frozen {frozen}, relay resets {relay_resets}");
        let capacity = if frozen { M2_CARRIER_QUEUE_FRAMES } else { 1 };
        let (mut actor, key, mut carrier_receiver, _control) = test_actor_with_carrier(capacity);
        let stream_id = 11;
        let mut stream = http_stream_awaiting_response(stream_id, 1_024);
        stream.sequence = StreamState::new(stream_id, 1_024).expect("test sequence");
        actor.streams.insert(stream_id, stream);
        let mut relay = StreamState::new(stream_id, 1_024).expect("relay sequence");
        let terminal = |kind| PendingOutput {
            stream_id,
            kind,
            payload: Vec::new(),
            reset_reason: (kind == FrameKind::Reset)
                .then_some(tunnel_protocol::reset_reason::CANCELLED),
        };

        actor
            .emit_terminal(terminal(FrameKind::Fin))
            .await
            .expect("the response FIN");
        if frozen {
            actor.apply_admission(AdmissionEvent::Freeze);
        }
        actor
            .emit_terminal(terminal(FrameKind::Reset))
            .await
            .expect("the RESET waits");
        assert!(actor.streams[&stream_id].output.reset_queued(), "{case}");

        let ending = if relay_resets {
            Frame::reset(
                1,
                1,
                stream_id,
                1,
                0,
                tunnel_protocol::reset_reason::CANCELLED,
            )
        } else {
            Frame::fin(1, 1, stream_id, 1, 0)
        };
        relay
            .send_frame(Direction::RelayToConnector, &ending)
            .expect("the relay's terminal");
        actor
            .handle_frame(key.clone(), ending)
            .await
            .expect("the relay's terminal is accepted");

        if frozen {
            actor.apply_admission(AdmissionEvent::Resume);
        }
        let mut sent = Vec::new();
        for _ in 0..4 {
            sent.extend(drain_carrier_frames(&mut carrier_receiver));
            actor
                .flush_pending_carrier_controls()
                .expect("controls are flushed");
            actor
                .flush_maintenance_outputs()
                .await
                .expect("outputs are flushed");
        }
        sent.extend(drain_carrier_frames(&mut carrier_receiver));
        assert!(
            sent.iter().all(|frame| frame.kind != FrameKind::Reset),
            "{case}: {sent:?}"
        );
        assert!(actor.pending_outputs.is_empty(), "{case}");
        let stream = actor.streams.get(&stream_id).expect("stream retained");
        assert_eq!(stream.output, OutputState::Fin, "{case}");
        assert_eq!(actor.unneeded_resets, 1, "{case}");
        let sender = stream.sequence.direction(Direction::ConnectorToRelay);
        assert_eq!(sender.last_emitted(), 1, "{case}: only the FIN");

        for frame in &sent {
            relay
                .receive_frame(Direction::ConnectorToRelay, frame)
                .expect("the relay receives it");
        }
        actor
            .handle_frame(key.clone(), Frame::ack(1, 1, stream_id, 1))
            .await
            .expect("the relay acknowledges the FIN");
        let final_state = ResumeDirectionState::from_sequence_snapshot(
            stream_id,
            relay.snapshot().direction(Direction::RelayToConnector),
        )
        .expect("the relay's final state");
        actor
            .handle_stream_forget(http_forget_for(stream_id, final_state))
            .expect("the FORGET is accepted");
        assert!(
            !actor.pending_forgets[&stream_id].proof.pending(),
            "{case}: nothing is left to prove"
        );
        actor
            .handle_barrier_complete(&key)
            .expect("the FORGET completes");
        assert!(!actor.streams.contains_key(&stream_id), "{case}");
    }
}

/// Review item 2: an owner CANCEL for an exchange whose response FIN is
/// already sequenced, or already retained behind a writer freeze, must not
/// queue a RESET after that FIN: the owner reclaims the stream on both
/// FINs and never acknowledges the trailing RESET.
#[tokio::test]
async fn owner_cancel_after_a_settled_http_exchange_emits_no_reset() {
    let (mut actor, _key, mut carrier_receiver, _control) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);

    let sequenced = 11;
    let mut stream = http_stream_with_request_fin(sequenced);
    stream
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("an open response direction accepts its FIN");
    actor.streams.insert(sequenced, stream);
    actor
        .handle_cancel(cancel_for(sequenced))
        .await
        .expect("cancel is accepted");
    let stream = actor.streams.get(&sequenced).expect("stream retained");
    assert!(
        !stream.output.reset() && !stream.output.reset_queued(),
        "no RESET after the sequenced FIN"
    );
    assert!(carrier_receiver.try_recv().is_err(), "nothing was queued");
    assert!(
        stream
            .http
            .as_ref()
            .is_some_and(|http| http.cancel_received)
    );

    let deferred = 13;
    actor
        .streams
        .insert(deferred, http_stream_with_request_fin(deferred));
    actor.admission.apply(AdmissionEvent::Freeze);
    actor
        .emit_or_defer(PendingOutput {
            stream_id: deferred,
            kind: FrameKind::Fin,
            payload: Vec::new(),
            reset_reason: None,
        })
        .await
        .expect("FIN deferred behind the freeze");
    actor
        .handle_cancel(cancel_for(deferred))
        .await
        .expect("cancel is accepted");
    let kinds = actor
        .pending_outputs
        .iter()
        .filter(|output| output.stream_id == deferred)
        .map(|output| output.kind)
        .collect::<Vec<_>>();
    assert_eq!(
        kinds,
        vec![FrameKind::Fin],
        "no RESET behind the deferred FIN"
    );
    let stream = actor.streams.get(&deferred).expect("stream retained");
    assert!(!stream.output.reset_queued());

    // Expiry follows the same rule for the deferred FIN.
    actor
        .expire_stream(deferred)
        .await
        .expect("expiry of a settled exchange is a no-op");
    assert_eq!(
        actor
            .pending_outputs
            .iter()
            .filter(|output| output.stream_id == deferred)
            .count(),
        1
    );

    // An unfinished exchange is still reset by the CANCEL.
    let unfinished = 15;
    let mut stream = http_stream_with_request_fin(unfinished);
    stream.sequence = StreamState::new(unfinished, 1024).expect("test sequence");
    actor.streams.insert(unfinished, stream);
    actor
        .handle_cancel(cancel_for(unfinished))
        .await
        .expect("cancel is accepted");
    assert!(
        actor
            .pending_outputs
            .iter()
            .any(|output| output.stream_id == unfinished && output.kind == FrameKind::Reset),
        "an unfinished exchange still gets its RESET"
    );
}

#[tokio::test]
async fn stream_forget_proof_deadline_is_absolute_and_not_reset_by_retry() {
    let stream_id = 42;
    let (sequence, final_state) = test_owner_forget_before_owner_ack(stream_id);
    let (mut actor, key, mut carrier_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    stream.sequence = sequence;
    stream.input.transition(InputEvent::Fin);
    stream
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("an open response direction accepts its FIN");
    actor.streams.insert(stream_id, stream);
    let forget = tunnel_protocol::rotation_control::StreamForget {
        message_id: "forget-deadline-fixed".to_owned(),
        reply_to: String::new(),
        session_id: "session".to_owned(),
        epoch: 1,
        stream_id,
        operation_id: "operation".to_owned(),
        direction: Direction::RelayToConnector,
        final_state,
    };

    actor
        .handle_control(ControlMessage::StreamForget(forget.clone()))
        .await
        .expect("incomplete but convergent proof is retained");
    let initial_deadline = actor
        .pending_forgets
        .get(&stream_id)
        .and_then(|pending| pending.proof.deadline())
        .expect("proof-pending FORGET has an absolute deadline");
    assert!(matches!(
        carrier_receiver
            .try_recv()
            .expect("initial FORGET barrier is queued"),
        CarrierCommand::Barrier
    ));

    actor
        .handle_control(ControlMessage::StreamForget(forget))
        .await
        .expect("same proof is idempotent while it remains pending");
    assert_eq!(
        actor
            .pending_forgets
            .get(&stream_id)
            .and_then(|pending| pending.proof.deadline()),
        Some(initial_deadline),
        "a duplicate control message must not extend the proof window"
    );

    // Completing the physical barrier before the missing ACK only resets
    // the bounded carrier barrier set; it must not renew the proof clock.
    actor
        .handle_barrier_complete(&key)
        .expect("premature barrier completion remains bounded");
    assert!(actor.streams.contains_key(&stream_id));
    assert_eq!(
        actor
            .pending_forgets
            .get(&stream_id)
            .and_then(|pending| pending.proof.deadline()),
        Some(initial_deadline),
        "barrier retry must retain the original absolute deadline"
    );
    assert!(
        actor
            .pending_forgets
            .get(&stream_id)
            .is_some_and(|pending| pending.barriers.queued_len() == 0)
    );

    actor
        .pending_forgets
        .get_mut(&stream_id)
        .expect("pending proof remains retained")
        .proof
        .set_awaited_deadline(Instant::now() - Duration::from_millis(1));
    let error = actor
        .retry_pending_forget_barriers()
        .expect_err("an expired proof must fail closed");
    assert!(
        is_expired_forget_proof(&error),
        "a consistent proof that ran out of time is the retryable expiry: {error:?}"
    );
    assert!(actor.streams.contains_key(&stream_id));
    assert!(actor.pending_forgets.contains_key(&stream_id));
}

#[tokio::test]
/// The owner's final ACK processed after the deadline completes the
/// proof (task row M6-C105, review): validation runs before the clock is
/// consulted, because a proof that is complete when it is examined is
/// complete, and the deadline bounds retention rather than proving
/// anything. Before M6-C105 this ACK could not rescue the proof and the
/// session failed. Reclamation still waits for the carrier barriers.
async fn stream_forget_owner_ack_processed_after_expiry_completes_the_proof() {
    let stream_id = 43;
    let (sequence, final_state) = test_owner_forget_before_owner_ack(stream_id);
    let (mut actor, key, mut carrier_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    stream.sequence = sequence;
    stream.input.transition(InputEvent::Fin);
    stream
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("an open response direction accepts its FIN");
    actor.streams.insert(stream_id, stream);
    actor
        .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
            message_id: "forget-late-ack-after-expiry".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id,
            operation_id: "operation".to_owned(),
            direction: Direction::RelayToConnector,
            final_state,
        })
        .expect("incomplete but convergent proof is retained");
    assert!(matches!(
        carrier_receiver
            .try_recv()
            .expect("initial FORGET barrier is queued"),
        CarrierCommand::Barrier
    ));
    actor
        .pending_forgets
        .get_mut(&stream_id)
        .expect("proof remains retained")
        .proof
        .set_awaited_deadline(Instant::now() - Duration::from_millis(1));

    actor
        .handle_frame(key, Frame::ack(1, 1, stream_id, 1))
        .await
        .expect("an ACK that completes the proof is accepted after the deadline");
    let pending = actor
        .pending_forgets
        .get(&stream_id)
        .expect("the FORGET waits for its carrier barriers");
    assert!(!pending.proof.pending(), "the proof is complete");
    assert!(pending.proof.deadline().is_none());
    assert!(
        actor.streams.contains_key(&stream_id),
        "nothing is reclaimed before the barriers complete"
    );
    assert_eq!(actor.forgotten_stream_through, 0);
}

pub(super) fn is_expired_forget_proof(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::Transport { scope, detail }
            if *scope == crate::STREAM_FORGET_PROOF_SCOPE
                && detail == crate::STREAM_FORGET_PROOF_EXPIRED
    )
}

/// Task row M6-C159: under load the FORGET's barrier usually completes
/// before the owner's final data-channel ACK, so the barrier set is reset
/// and the FORGET waits.  Another FORGET's arrival must not re-queue it
/// (a barrier/reset busy loop), and the ACK that completes the proof must
/// queue the barrier again at once; before this only the 100 ms deadline
/// tick did,
/// so every such FORGET held its OPEN journal entry for a tick and one
/// device's echo rate was capped near 128 entries per tick (measured on
/// hosted Linux: 127 of 128 journal entries held by FORGETs with no
/// barrier queued, `RESOURCE_EXHAUSTED` "OPEN idempotency retention is
/// full" from about 555 echoes per second).
#[tokio::test]
async fn m6c159_the_owner_ack_that_completes_a_forget_proof_queues_its_barrier_at_once() {
    let stream_id = 43;
    let (sequence, final_state) = test_owner_forget_before_owner_ack(stream_id);
    let (mut actor, key, mut carrier_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    stream.sequence = sequence;
    stream.input.transition(InputEvent::Fin);
    stream
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("an open response direction accepts its FIN");
    actor.streams.insert(stream_id, stream);
    actor
        .handle_control(ControlMessage::StreamForget(
            tunnel_protocol::rotation_control::StreamForget {
                message_id: format!("forget-m6c159-{stream_id}"),
                reply_to: String::new(),
                session_id: "session".to_owned(),
                epoch: 1,
                stream_id,
                operation_id: "operation".to_owned(),
                direction: Direction::RelayToConnector,
                final_state,
            },
        ))
        .await
        .expect("a proof awaiting only the owner ACK is retained");
    assert!(matches!(
        carrier_receiver.try_recv(),
        Ok(CarrierCommand::Barrier)
    ));

    // The barrier drains before the owner's ACK: the proof still fails,
    // so the barrier set is reset and nothing is queued.
    actor
        .handle_barrier_complete(&key)
        .expect("a barrier that beats the ACK leaves the FORGET retained");
    assert!(actor.streams.contains_key(&stream_id));
    assert!(
        actor
            .pending_forgets
            .get(&stream_id)
            .is_some_and(|pending| pending.proof.pending()
                && pending.barriers.queued_len() == 0
                && pending.barriers.completed_len() == 0)
    );
    assert!(carrier_receiver.try_recv().is_err());

    // Another stream's FORGET arriving now queues only its own barrier:
    // re-queuing this reset one on every arrival was a barrier/reset
    // busy loop under load.
    let other = stream_id + 2;
    let (other_sequence, other_final) = test_owner_forget_before_owner_ack(other);
    let mut other_stream = test_stream();
    other_stream.sequence = other_sequence;
    other_stream.input.transition(InputEvent::Fin);
    other_stream
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("an open response direction accepts its FIN");
    actor.streams.insert(other, other_stream);
    actor
        .handle_control(ControlMessage::StreamForget(
            tunnel_protocol::rotation_control::StreamForget {
                message_id: format!("forget-m6c159-{other}"),
                reply_to: String::new(),
                session_id: "session".to_owned(),
                epoch: 1,
                stream_id: other,
                operation_id: "operation".to_owned(),
                direction: Direction::RelayToConnector,
                final_state: other_final,
            },
        ))
        .await
        .expect("the other FORGET is retained too");
    assert!(matches!(
        carrier_receiver.try_recv(),
        Ok(CarrierCommand::Barrier)
    ));
    assert!(
        carrier_receiver.try_recv().is_err(),
        "the reset FORGET's barrier is not re-queued by another arrival"
    );
    assert!(
        actor
            .pending_forgets
            .get(&stream_id)
            .is_some_and(|pending| pending.barriers.queued_len() == 0)
    );

    // The owner's ACK completes the proof and queues the barrier now,
    // without waiting for a deadline tick.
    actor
        .handle_frame(key.clone(), Frame::ack(1, 1, stream_id, 1))
        .await
        .expect("the owner ACK converges the proof");
    assert!(
        matches!(carrier_receiver.try_recv(), Ok(CarrierCommand::Barrier)),
        "the converging ACK queues the FORGET barrier at once"
    );
    assert!(
        actor
            .pending_forgets
            .get(&stream_id)
            .is_some_and(|pending| !pending.proof.pending() && pending.barriers.queued(&key))
    );
    actor
        .handle_barrier_complete(&key)
        .expect("the requeued barrier completes the FORGET");
    assert!(!actor.streams.contains_key(&stream_id));
    assert!(!actor.pending_forgets.contains_key(&stream_id));
    assert_eq!(actor.forgotten_stream_through, stream_id);
}

/// An answer can carry the ACK of its request while the same ACK still
/// waits for the tick, so the owner has all it needs and sends its
/// FORGET. That FORGET must not wait for the tick too: a rotation keeps
/// writes frozen until it is done.
#[tokio::test]
async fn a_forget_sends_what_its_own_stream_still_owes() {
    let (stream, final_state) = test_stream_with_owner_forget_proof(1);
    let received = stream
        .sequence
        .direction(Direction::RelayToConnector)
        .recv_contiguous();
    let (mut actor, key, mut carrier, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut forget = http_forget_for(1, final_state);
    forget.operation_id.clone_from(&stream.operation_id);
    actor.streams.insert(1, stream);
    actor.streams.insert(3, test_stream());
    actor.defer_ack(&key, 1, received).unwrap();
    actor.defer_ack(&key, 3, 0).unwrap();

    actor
        .handle_control(ControlMessage::StreamForget(forget))
        .await
        .unwrap();
    let Ok(CarrierCommand::Frame(ack)) = carrier.try_recv() else {
        panic!("the ACK goes out before the barrier");
    };
    assert_eq!(
        Frame::decode(&ack.bytes).unwrap(),
        Frame::ack(1, key.generation, 1, received)
    );
    assert!(matches!(carrier.try_recv(), Ok(CarrierCommand::Barrier)));
    assert!(!actor.pending_forgets[&1].proof.pending());
    assert!(
        actor.active.pending_controls.contains_key(&3),
        "other streams' ACKs still wait to be sent together"
    );
    actor.handle_barrier_complete(&key).unwrap();
    assert!(!actor.has_pre_quiesce_forgets(), "a rotation can go on");
}

/// With a full writer the FORGET can't send that ACK. The next deadline
/// tick does, and the rotation goes on: one tick later, never stuck.
#[tokio::test]
async fn a_forget_behind_a_full_writer_holds_a_rotation_for_one_tick() {
    let (stream, final_state) = test_stream_with_owner_forget_proof(1);
    let received = stream
        .sequence
        .direction(Direction::RelayToConnector)
        .recv_contiguous();
    let (mut actor, key, mut carrier, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let (attempt, _candidate_key, mut candidate) = c274_prepare_rotation(&mut actor, "full").await;
    let mut forget = http_forget_for(1, final_state);
    forget.operation_id.clone_from(&stream.operation_id);
    actor.streams.insert(1, stream);
    actor.defer_ack(&key, 1, received).unwrap();
    while actor.active.tx.try_send(CarrierCommand::Barrier).is_ok() {}
    actor
        .handle_control(ControlMessage::StreamForget(forget))
        .await
        .unwrap();
    assert!(actor.pending_forgets[&1].proof.pending());
    actor
        .handle_control(ControlMessage::RotateQuiesce(RotateQuiesce {
            message_id: "full-quiesce".to_owned(),
            reply_to: "c274-full-prepare".to_owned(),
            attempt,
            roster: tunnel_protocol::rotation_control::StreamRoster::new("full", vec![]),
            remaining_ms: 5_000,
        }))
        .await
        .unwrap();
    while carrier.try_recv().is_ok() {}

    // Room alone moves nothing: writes are frozen by now.
    assert_eq!(
        actor.progress_pending_outputs().await.unwrap(),
        WriterWait::Idle
    );
    assert!(carrier.try_recv().is_err());
    assert!(!actor.quiesce.barrier_queued());

    // What one deadline tick does, in its order.
    actor.flush_pending_carrier_controls().unwrap();
    actor.apply_pending_quiesce().unwrap();
    assert!(!actor.quiesce.barrier_queued());
    actor.retry_pending_forget_barriers().unwrap();
    assert!(matches!(carrier.try_recv(), Ok(CarrierCommand::Frame(_))));
    assert!(matches!(carrier.try_recv(), Ok(CarrierCommand::Barrier)));
    actor.handle_barrier_complete(&key).unwrap();
    if matches!(candidate.try_recv(), Ok(CarrierCommand::Barrier)) {
        let candidate_key = actor.candidate.as_ref().unwrap().key.clone();
        actor.handle_barrier_complete(&candidate_key).unwrap();
    }
    assert!(!actor.has_pre_quiesce_forgets());
    assert!(actor.quiesce.barrier_queued(), "the rotation goes on");
}

/// Retain a proof-pending FORGET for `stream_id`: the owner's control
/// message has arrived, the owner's final data-channel ACK for the
/// connector's FIN has not. Returns the actor, the carrier key and the
/// held ACK.
async fn retained_forget_awaiting_owner_ack(stream_id: u64) -> (M2Actor, CarrierKey, Frame) {
    let (sequence, final_state) = test_owner_forget_before_owner_ack(stream_id);
    let (mut actor, key, mut carrier_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    stream.sequence = sequence;
    stream.input.transition(InputEvent::Fin);
    stream
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("an open response direction accepts its FIN");
    actor.streams.insert(stream_id, stream);
    actor
        .handle_control(ControlMessage::StreamForget(
            tunnel_protocol::rotation_control::StreamForget {
                message_id: format!("forget-m6c105-{stream_id}"),
                reply_to: String::new(),
                session_id: "session".to_owned(),
                epoch: 1,
                stream_id,
                operation_id: "operation".to_owned(),
                direction: Direction::RelayToConnector,
                final_state,
            },
        ))
        .await
        .expect("a consistent proof awaiting only the owner ACK is retained");
    assert!(matches!(
        carrier_receiver
            .try_recv()
            .expect("initial FORGET barrier is queued"),
        CarrierCommand::Barrier
    ));
    assert!(
        actor
            .pending_forgets
            .get(&stream_id)
            .is_some_and(|pending| pending.proof.pending() && pending.proof.deadline().is_some())
    );
    (actor, key, Frame::ack(1, 1, stream_id, 1))
}

/// Task row M6-C105, the live defect: `tunnel-exit-node connect` frozen for
/// 40 s (SIGSTOP) with an echo in flight exited 1 with a non-retryable
/// `PROTOCOL_ERROR` "STREAM_FORGET terminal proof did not converge before
/// its deadline". The owner's FORGET had been retained waiting for the
/// owner's final data-channel ACK; the process was stopped for longer
/// than the 5 s window (`std::time::Instant` keeps running while a
/// process is stopped); on resume the actor's biased select runs the
/// deadline tick before the data reader delivers the ACK -- or the relay
/// has evicted the session and the ACK never comes. Nothing the peer sent
/// was wrong: the expiry must be a retryable transport failure, so the
/// reconnect loop starts a fresh session.
#[tokio::test]
async fn m6c105_a_forget_proof_outlived_by_a_stall_expires_retryable() {
    let stream_id = 44;
    let (mut actor, _key, _held_ack) = retained_forget_awaiting_owner_ack(stream_id).await;

    // The stall: the window passes with the ACK still unread.
    actor
        .pending_forgets
        .get_mut(&stream_id)
        .expect("proof remains retained")
        .proof
        .set_awaited_deadline(Instant::now() - Duration::from_secs(35));

    // What the deadline tick runs first after the resume.
    let error = actor
        .retry_pending_forget_barriers()
        .expect_err("an expired proof still ends the session");
    assert_eq!(error.code(), "TRANSPORT_ERROR", "{error:?}");
    assert!(error.retryable(), "a stall is retryable: {error:?}");
    assert!(is_expired_forget_proof(&error), "{error:?}");
    assert_eq!(
        error.to_string(),
        "STREAM_FORGET terminal proof did not converge before its deadline"
    );
    // Nothing was reclaimed or reported complete by the expiry: the
    // stream, its FORGET and the watermark are untouched, and the session
    // ends with them.
    assert!(actor.streams.contains_key(&stream_id));
    assert!(actor.pending_forgets.contains_key(&stream_id));
    assert_eq!(actor.forgotten_stream_through, 0);

    // The actor loop ends the session on this error, so the held ACK is
    // never read in this session; the successor starts without it.
}

/// M6-C121 review probe: the M6-C105 invalid-owner-snapshot proof (more
/// bytes sent than send credit) with the connector's own C2R FIN never
/// emitted.  The owner publishes STREAM_FORGET only after it has received
/// the connector's C2R terminal, so a FORGET that arrives before this
/// connector emitted one contradicts the connector's state; together
/// with an invalid snapshot it must stay a non-retryable
/// `PROTOCOL_ERROR`, whether refused at once or at expiry, and never be
/// laundered into the retryable expiry.
#[tokio::test]
async fn m6c121_a_forget_before_the_connector_terminal_with_an_invalid_snapshot_stays_a_protocol_error()
 {
    let stream_id = 48;
    let mut relay = StreamState::new(stream_id, 1_024).expect("relay sequence");
    let mut connector = StreamState::new(stream_id, 1_024).expect("connector sequence");
    for frame in [
        Frame::data(1, 1, stream_id, 1, 0, b"synth".to_vec()),
        Frame::fin(1, 1, stream_id, 2, 0),
    ] {
        relay
            .send_frame(Direction::RelayToConnector, &frame)
            .expect("relay frame is admitted");
        connector
            .receive_frame(Direction::RelayToConnector, &frame)
            .expect("connector receives relay frame");
    }
    connector
        .mark_delivered(Direction::RelayToConnector, 2)
        .expect("connector delivers relay DATA and FIN");
    let connector_ack = Frame::ack(1, 1, stream_id, 2);
    connector
        .send_frame(Direction::ConnectorToRelay, &connector_ack)
        .expect("connector ACK is admitted");
    relay
        .receive_frame(Direction::ConnectorToRelay, &connector_ack)
        .expect("relay observes the ACK");
    let mut final_state = ResumeDirectionState::from_sequence_snapshot(
        stream_id,
        relay.snapshot().direction(Direction::RelayToConnector),
    )
    .expect("owner terminal snapshot encodes");
    assert_eq!(final_state.sent_bytes, 5);
    final_state.send_credit = 1;

    let (mut actor, _key, _carrier_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    stream.sequence = connector;
    stream.input.transition(InputEvent::Fin);
    actor.streams.insert(stream_id, stream);
    let forget = tunnel_protocol::rotation_control::StreamForget {
        message_id: "forget-m6c121-probe".to_owned(),
        reply_to: String::new(),
        session_id: "session".to_owned(),
        epoch: 1,
        stream_id,
        operation_id: "operation".to_owned(),
        direction: Direction::RelayToConnector,
        final_state,
    };
    let error = match actor
        .handle_control(ControlMessage::StreamForget(forget))
        .await
    {
        Err(error) => error,
        Ok(()) => {
            actor
                .pending_forgets
                .get_mut(&stream_id)
                .expect("a retained proof")
                .proof
                .set_awaited_deadline(Instant::now() - Duration::from_millis(1));
            actor
                .retry_pending_forget_barriers()
                .expect_err("an expired proof ends the session")
        }
    };
    assert_eq!(error.code(), "PROTOCOL_ERROR", "{error:?}");
    assert!(!error.retryable(), "{error:?}");
    assert!(actor.streams.contains_key(&stream_id));
    assert_eq!(actor.forgotten_stream_through, 0);
}

/// M6-C121, the narrowing clause: deferred output behind an emitted,
/// unacknowledged C2R terminal is held only if the full validation holds
/// with that output and the owner's ACK treated as pending.  Here the
/// shape is the measured one but the owner snapshot is invalid in itself
/// (M6-C105's probe: more bytes sent than send credit), so the FORGET
/// must stay a non-retryable `PROTOCOL_ERROR`, whether refused at once or
/// at expiry, and never become the retryable expiry.  Without this test
/// the clause had no witness: dropping the full validation from
/// `stream_forget_connector_sender_lagging` left every test green
/// (verification of M6-C141, 2026-09-28).
#[tokio::test]
async fn m6c121_deferred_output_behind_an_emitted_terminal_with_an_invalid_snapshot_stays_a_protocol_error()
 {
    let stream_id = 50;
    let mut relay = StreamState::new(stream_id, 1_024).expect("relay sequence");
    let mut connector = StreamState::new(stream_id, 1_024).expect("connector sequence");
    let connector_fin = Frame::fin(1, 1, stream_id, 1, 0);
    connector
        .send_frame(Direction::ConnectorToRelay, &connector_fin)
        .expect("connector FIN is admitted");
    relay
        .receive_frame(Direction::ConnectorToRelay, &connector_fin)
        .expect("relay receives connector FIN");
    relay
        .mark_delivered(Direction::ConnectorToRelay, 1)
        .expect("relay delivers connector FIN");
    for frame in [
        Frame::data(1, 1, stream_id, 1, 0, b"synth".to_vec()),
        Frame::fin(1, 1, stream_id, 2, 0),
    ] {
        relay
            .send_frame(Direction::RelayToConnector, &frame)
            .expect("relay frame is admitted");
        connector
            .receive_frame(Direction::RelayToConnector, &frame)
            .expect("connector receives relay frame");
    }
    connector
        .mark_delivered(Direction::RelayToConnector, 2)
        .expect("connector delivers relay DATA and FIN");
    let connector_ack = Frame::ack(1, 1, stream_id, 2);
    connector
        .send_frame(Direction::ConnectorToRelay, &connector_ack)
        .expect("connector final C2R ACK is admitted");
    relay
        .receive_frame(Direction::ConnectorToRelay, &connector_ack)
        .expect("relay observes final C2R ACK");
    let mut final_state = ResumeDirectionState::from_sequence_snapshot(
        stream_id,
        relay.snapshot().direction(Direction::RelayToConnector),
    )
    .expect("owner terminal snapshot encodes");
    assert_eq!(final_state.sent_bytes, 5);
    final_state.send_credit = 1;

    let (mut actor, _key, _carrier_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    stream.sequence = connector;
    stream.input.transition(InputEvent::Fin);
    stream
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("an open response direction accepts its FIN");
    actor.streams.insert(stream_id, stream);
    actor.pending_outputs.push_back(PendingOutput {
        stream_id,
        kind: FrameKind::Data,
        payload: b"deferred".to_vec(),
        reset_reason: None,
    });
    actor.pending_output_bytes = 8;
    let forget = tunnel_protocol::rotation_control::StreamForget {
        message_id: "forget-m6c121-deferred-invalid".to_owned(),
        reply_to: String::new(),
        session_id: "session".to_owned(),
        epoch: 1,
        stream_id,
        operation_id: "operation".to_owned(),
        direction: Direction::RelayToConnector,
        final_state,
    };
    assert!(
        actor.stream_forget_proof_may_converge_with(&forget, true),
        "the probe has the measured shape: only deferred output and the owner's ACK lag"
    );
    let error = match actor
        .handle_control(ControlMessage::StreamForget(forget))
        .await
    {
        Err(error) => error,
        Ok(()) => {
            actor
                .pending_forgets
                .get_mut(&stream_id)
                .expect("a retained proof")
                .proof
                .set_awaited_deadline(Instant::now() - Duration::from_millis(1));
            actor
                .retry_pending_forget_barriers()
                .expect_err("an expired proof ends the session")
        }
    };
    assert_eq!(error.code(), "PROTOCOL_ERROR", "{error:?}");
    assert!(!error.retryable(), "{error:?}");
    assert!(actor.streams.contains_key(&stream_id));
    assert_eq!(actor.forgotten_stream_through, 0);
}

/// M6-C121, the measured shape: under a consumer flood the owner's
/// STREAM_FORGET arrived while this connector had emitted its C2R
/// terminal (not yet acknowledged) and still held deferred output for
/// the stream in `pending_outputs`.  `stream_forget_proof_may_converge`
/// refused any deferred output outright, so `connect` exited with the
/// terminal "STREAM_FORGET connector sender evidence is incomplete".
/// The full validation holds with that output and the owner's ACK
/// pending, so the FORGET must be held for the bounded window, never
/// reclaim the stream, and expire as the retryable M6-C105 outcome.
#[tokio::test]
async fn m6c121_a_forget_with_deferred_output_behind_an_emitted_terminal_is_held_then_retryable() {
    let stream_id = 47;
    let (sequence, final_state) = test_owner_forget_before_owner_ack(stream_id);
    let (mut actor, _key, _carrier_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    stream.sequence = sequence;
    stream.input.transition(InputEvent::Fin);
    stream
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("an open response direction accepts its FIN");
    actor.streams.insert(stream_id, stream);
    actor.pending_outputs.push_back(PendingOutput {
        stream_id,
        kind: FrameKind::Data,
        payload: b"deferred".to_vec(),
        reset_reason: None,
    });
    actor.pending_output_bytes = 8;
    let forget = tunnel_protocol::rotation_control::StreamForget {
        message_id: "forget-m6c121-deferred".to_owned(),
        reply_to: String::new(),
        session_id: "session".to_owned(),
        epoch: 1,
        stream_id,
        operation_id: "operation".to_owned(),
        direction: Direction::RelayToConnector,
        final_state,
    };
    assert!(
        !actor.stream_forget_proof_may_converge(&forget),
        "the M6-C105 precondition alone refuses deferred output"
    );
    actor
        .handle_control(ControlMessage::StreamForget(forget))
        .await
        .unwrap_or_else(|error| {
            panic!(
                "deferred output behind an emitted terminal must not end connect: {}",
                error.safe_message()
            )
        });
    assert!(
        actor
            .pending_forgets
            .get(&stream_id)
            .is_some_and(|pending| pending.proof.pending() && pending.proof.deadline().is_some())
    );
    actor
        .retry_pending_forget_barriers()
        .expect("within the window the proof stays retained");
    assert!(actor.streams.contains_key(&stream_id));

    actor
        .pending_forgets
        .get_mut(&stream_id)
        .expect("proof remains retained")
        .proof
        .set_awaited_deadline(Instant::now() - Duration::from_millis(1));
    let error = actor
        .retry_pending_forget_barriers()
        .expect_err("an expired proof still ends the session");
    assert!(error.retryable(), "{error:?}");
    assert!(is_expired_forget_proof(&error), "{error:?}");
    assert!(actor.streams.contains_key(&stream_id));
    assert_eq!(actor.forgotten_stream_through, 0);
}

/// M6-C121, review of PR #182: the owner publishes STREAM_FORGET only
/// after it has received this connector's C2R terminal, so a FORGET
/// that arrives before the connector emitted one is a contradiction
/// even when the owner's own R2C proof is consistent.  It must stay a
/// non-retryable `PROTOCOL_ERROR`, never a held or retryable proof.
#[tokio::test]
async fn m6c121_a_forget_before_the_connector_emitted_its_terminal_stays_a_protocol_error() {
    let stream_id = 49;
    let mut relay = StreamState::new(stream_id, 1_024).expect("relay sequence");
    let mut connector = StreamState::new(stream_id, 1_024).expect("connector sequence");
    let relay_fin = Frame::fin(1, 1, stream_id, 1, 0);
    relay
        .send_frame(Direction::RelayToConnector, &relay_fin)
        .expect("relay FIN is admitted");
    connector
        .receive_frame(Direction::RelayToConnector, &relay_fin)
        .expect("connector receives relay FIN");
    connector
        .mark_delivered(Direction::RelayToConnector, 1)
        .expect("connector delivers relay FIN");
    let connector_ack = Frame::ack(1, 1, stream_id, 1);
    connector
        .send_frame(Direction::ConnectorToRelay, &connector_ack)
        .expect("connector ACK is admitted");
    relay
        .receive_frame(Direction::ConnectorToRelay, &connector_ack)
        .expect("relay receives connector ACK");
    let final_state = ResumeDirectionState::from_sequence_snapshot(
        stream_id,
        relay.snapshot().direction(Direction::RelayToConnector),
    )
    .expect("owner terminal snapshot encodes");

    let (mut actor, _key, _carrier_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    stream.sequence = connector;
    stream.input.transition(InputEvent::Fin);
    actor.streams.insert(stream_id, stream);
    let error = actor
        .handle_control(ControlMessage::StreamForget(
            tunnel_protocol::rotation_control::StreamForget {
                message_id: "forget-m6c121-no-terminal".to_owned(),
                reply_to: String::new(),
                session_id: "session".to_owned(),
                epoch: 1,
                stream_id,
                operation_id: "operation".to_owned(),
                direction: Direction::RelayToConnector,
                final_state,
            },
        ))
        .await
        .expect_err("a FORGET before the connector's terminal is refused");
    assert_eq!(error.code(), "PROTOCOL_ERROR", "{error:?}");
    assert!(!error.retryable(), "{error:?}");
    assert!(actor.pending_forgets.is_empty());
    assert!(actor.streams.contains_key(&stream_id));
}

/// The other half of M6-C105: an expired proof that the connector's own
/// evidence now **contradicts** is the peer's protocol violation, and
/// stays the validator's non-retryable error rather than being laundered
/// into a retryable expiry.
#[tokio::test]
async fn m6c105_an_expired_forget_proof_contradicted_by_evidence_stays_a_protocol_error() {
    let stream_id = 45;
    let (mut actor, _key, _held_ack) = retained_forget_awaiting_owner_ack(stream_id).await;
    let pending = actor
        .pending_forgets
        .get_mut(&stream_id)
        .expect("proof remains retained");
    // The owner's R2C sender evidence no longer matches what this
    // connector received.
    pending.forget.final_state.sent_bytes += 1;
    pending
        .proof
        .set_awaited_deadline(Instant::now() - Duration::from_millis(1));

    let error = actor
        .retry_pending_forget_barriers()
        .expect_err("contradicting evidence fails closed");
    assert_eq!(error.code(), "PROTOCOL_ERROR", "{error:?}");
    assert!(!error.retryable(), "{error:?}");
    assert!(
        matches!(
            &error,
            ClientError::Protocol(message)
                if message == "STREAM_FORGET owner and connector receive evidence mismatch"
        ),
        "{error:?}"
    );
    assert!(actor.pending_forgets.contains_key(&stream_id));
    assert_eq!(actor.forgotten_stream_through, 0);
}

/// M6-C105, review: an owner snapshot that is invalid **in itself** --
/// here more bytes sent than send credit -- passes the convergence
/// precondition, which compares it only with the connector's receive
/// side, yet is a protocol violation that the sequence reconciliation's
/// snapshot invariants refuse. An expired proof carrying it must stay a
/// non-retryable `PROTOCOL_ERROR`, not become a retryable expiry.
#[tokio::test]
async fn m6c105_an_expired_forget_proof_with_an_invalid_owner_snapshot_stays_a_protocol_error() {
    let stream_id = 46;
    let mut relay = StreamState::new(stream_id, 1_024).expect("relay sequence");
    let mut connector = StreamState::new(stream_id, 1_024).expect("connector sequence");
    let connector_fin = Frame::fin(1, 1, stream_id, 1, 0);
    connector
        .send_frame(Direction::ConnectorToRelay, &connector_fin)
        .expect("connector FIN is admitted");
    relay
        .receive_frame(Direction::ConnectorToRelay, &connector_fin)
        .expect("relay receives connector FIN");
    relay
        .mark_delivered(Direction::ConnectorToRelay, 1)
        .expect("relay delivers connector FIN");
    for frame in [
        Frame::data(1, 1, stream_id, 1, 0, b"synth".to_vec()),
        Frame::fin(1, 1, stream_id, 2, 0),
    ] {
        relay
            .send_frame(Direction::RelayToConnector, &frame)
            .expect("relay frame is admitted");
        connector
            .receive_frame(Direction::RelayToConnector, &frame)
            .expect("connector receives relay frame");
    }
    connector
        .mark_delivered(Direction::RelayToConnector, 2)
        .expect("connector delivers relay DATA and FIN");
    let connector_ack = Frame::ack(1, 1, stream_id, 2);
    connector
        .send_frame(Direction::ConnectorToRelay, &connector_ack)
        .expect("connector final C2R ACK is admitted");
    relay
        .receive_frame(Direction::ConnectorToRelay, &connector_ack)
        .expect("relay observes final C2R ACK");
    let mut final_state = ResumeDirectionState::from_sequence_snapshot(
        stream_id,
        relay.snapshot().direction(Direction::RelayToConnector),
    )
    .expect("owner terminal snapshot encodes");
    assert_eq!(final_state.sent_bytes, 5);
    final_state.send_credit = 1;

    let (mut actor, _key, mut carrier_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let mut stream = test_stream();
    stream.sequence = connector;
    stream.input.transition(InputEvent::Fin);
    stream
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("an open response direction accepts its FIN");
    actor.streams.insert(stream_id, stream);
    let forget = tunnel_protocol::rotation_control::StreamForget {
        message_id: "forget-m6c105-invalid-snapshot".to_owned(),
        reply_to: String::new(),
        session_id: "session".to_owned(),
        epoch: 1,
        stream_id,
        operation_id: "operation".to_owned(),
        direction: Direction::RelayToConnector,
        final_state,
    };
    assert!(
        actor.stream_forget_proof_may_converge(&forget),
        "the precondition alone does not see the invalid snapshot"
    );
    actor
        .handle_control(ControlMessage::StreamForget(forget))
        .await
        .expect("retained while the owner ACK is pending, as before M6-C105");
    assert!(matches!(
        carrier_receiver
            .try_recv()
            .expect("initial FORGET barrier is queued"),
        CarrierCommand::Barrier
    ));
    actor
        .pending_forgets
        .get_mut(&stream_id)
        .expect("proof remains retained")
        .proof
        .set_awaited_deadline(Instant::now() - Duration::from_millis(1));

    let error = actor
        .retry_pending_forget_barriers()
        .expect_err("an expired proof fails closed");
    assert_eq!(error.code(), "PROTOCOL_ERROR", "{error:?}");
    assert!(!error.retryable(), "{error:?}");
    assert!(!is_expired_forget_proof(&error), "{error:?}");
    assert!(actor.pending_forgets.contains_key(&stream_id));
    assert_eq!(actor.forgotten_stream_through, 0);
}

#[tokio::test]
async fn stream_forget_clears_ack_deadline_but_waits_for_active_roster_and_barriers() {
    verify_forget_across_quiesce(false).await;
}

#[tokio::test]
async fn http_terminal_ack_waits_for_both_carriers_and_the_immutable_roster() {
    verify_forget_across_quiesce(true).await;
}

async fn verify_forget_across_quiesce(with_ack: bool) {
    let (mut actor, active_key, mut active_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let candidate_key = CarrierKey::new(2, "candidate");
    let (candidate_tx, mut candidate_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    actor.candidate = Some(Carrier {
        writer_failure_announced: Default::default(),
        key: candidate_key.clone(),
        local_addr: None,
        tx: candidate_tx,
        pending_controls: BTreeMap::new(),
        reader_cancel: CancellationToken::new(),
        reader: None,
        writer: None,
    });
    let attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "rotation",
        active_key.generation,
        candidate_key.generation,
        active_key.connection_id.clone(),
        candidate_key.connection_id.clone(),
    );
    let now = actor.now_ms();
    actor
        .rotation
        .prepare(attempt.clone(), now)
        .expect("rotation prepares");
    actor
        .rotation
        .candidate_ready(&attempt, now)
        .expect("candidate is ready");
    actor
        .rotation
        .quiesce(
            &attempt,
            tunnel_protocol::rotation_control::StreamRoster::new("snapshot", vec![1]),
            now,
        )
        .expect("rotation enters quiescing");

    let (sequence, final_state) = test_owner_forget_before_owner_ack(1);
    let mut stream = if with_ack {
        actor.http_reclaim_enabled = true;
        actor.http_terminal_ack_enabled = true;
        http_stream_awaiting_response(1, 1_024)
    } else {
        test_stream()
    };
    stream.sequence = sequence;
    stream.input.transition(InputEvent::Fin);
    stream
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("an open response direction accepts its FIN");
    let mut forget = http_forget_for(1, final_state);
    forget.operation_id.clone_from(&stream.operation_id);
    actor.streams.insert(1, stream);
    let message = if with_ack {
        ControlMessage::HttpStreamForget(tunnel_protocol::HttpStreamForget {
            forget,
            ack: tunnel_protocol::HttpTerminalAck {
                generation: active_key.generation,
                sequence: 1,
                received_bytes: 0,
            },
        })
    } else {
        ControlMessage::StreamForget(forget)
    };
    actor
        .handle_control(message)
        .await
        .expect("queue both writer barriers");
    let pending = actor
        .pending_forgets
        .get(&1)
        .expect("proof remains roster-retained");
    assert_eq!(pending.proof.pending(), !with_ack);
    assert_eq!(pending.proof.deadline().is_some(), !with_ack);
    assert!(actor.pending_http_reclaims.is_empty());
    assert!(pending.defer_reclamation);
    assert_eq!(pending.barriers.queued_len(), 2);
    assert!(matches!(
        active_receiver
            .try_recv()
            .expect("active carrier barrier is queued"),
        CarrierCommand::Barrier
    ));
    assert!(matches!(
        candidate_receiver
            .try_recv()
            .expect("candidate carrier barrier is queued"),
        CarrierCommand::Barrier
    ));

    // Even a late duplicate data ACK must respect the rotation’s
    // immutable roster. Refresh must clear only the proof lease; the
    // stream and both original carrier barriers remain retained.
    actor
        .handle_frame(active_key.clone(), Frame::ack(1, 1, 1, 1))
        .await
        .expect("timely owner ACK converges the proof");
    let pending = actor
        .pending_forgets
        .get(&1)
        .expect("proof remains retained after ACK");
    assert!(!pending.proof.pending());
    assert!(pending.proof.deadline().is_none());
    assert!(actor.streams.contains_key(&1));

    actor
        .handle_barrier_complete(&candidate_key)
        .expect("candidate barrier completes while quiescing");
    actor
        .handle_barrier_complete(&active_key)
        .expect("active barrier completes while quiescing");
    assert!(actor.streams.contains_key(&1));
    let pending = actor
        .pending_forgets
        .get(&1)
        .expect("stream remains in immutable roster");
    assert!(pending.defer_reclamation);
    assert!(pending.proof.deadline().is_none());
    assert_eq!(
        pending.barriers.queued_len(),
        pending.barriers.completed_len()
    );
    assert_eq!(actor.rotation.phase(), RotationPhase::Quiescing);
    assert!(actor.pending_http_reclaims.is_empty());

    actor
        .rotation
        .abort(&attempt, actor.now_ms(), RecoveryReason::ControlLost)
        .expect("test rotation aborts before commit");
    let close_time = actor.now_ms();
    actor
        .rotation
        .candidate_closed(
            &attempt,
            RotationSide::Connector,
            ClosureEvidence::closed(candidate_key.connection_id.clone()),
            close_time,
        )
        .expect("connector candidate closure is recorded");
    actor
        .rotation
        .candidate_closed(
            &attempt,
            RotationSide::Owner,
            ClosureEvidence::closed(candidate_key.connection_id.clone()),
            close_time,
        )
        .expect("owner candidate closure activates the old carrier");
    assert_eq!(actor.rotation.phase(), RotationPhase::Active);
    actor
        .complete_ready_stream_forgets()
        .expect("active phase permits completed roster cleanup");
    assert!(!actor.streams.contains_key(&1));
    assert!(!actor.pending_forgets.contains_key(&1));
    assert_eq!(actor.forgotten_stream_through, 1);
    assert_eq!(actor.pending_http_reclaims.contains(&1), with_ack);
}

#[test]
fn stream_forget_rejects_immutable_nonconvergent_terminal_proof() {
    let (mut actor, _key, mut carrier_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let (sequence, mut final_state) = test_owner_forget_before_owner_ack(1);
    let mut stream = test_stream();
    stream.sequence = sequence;
    stream.input.transition(InputEvent::Fin);
    stream
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("an open response direction accepts its FIN");
    final_state.send_terminal =
        Some(tunnel_protocol::rotation_control::TerminalState::Reset { reason: 77 });
    actor.streams.insert(1, stream);
    let error = actor
        .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
            message_id: "forget-immutable-terminal-mismatch".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id: 1,
            operation_id: "operation".to_owned(),
            direction: Direction::RelayToConnector,
            final_state,
        })
        .expect_err("a terminal mismatch cannot converge from later ACK progress");
    assert!(matches!(error, ClientError::Protocol(_)));
    assert!(actor.streams.contains_key(&1));
    assert!(actor.pending_forgets.is_empty());
    assert!(carrier_receiver.try_recv().is_err());
}

#[test]
fn stream_forget_rejects_immutable_credit_mismatch() {
    let (mut actor, _key, mut carrier_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let (sequence, mut final_state) = test_owner_forget_before_owner_ack(1);
    let mut stream = test_stream();
    stream.sequence = sequence;
    stream.input.transition(InputEvent::Fin);
    stream
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("an open response direction accepts its FIN");
    final_state.send_credit = final_state
        .send_credit
        .checked_add(1)
        .expect("test credit remains bounded");
    actor.streams.insert(1, stream);
    let error = actor
        .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
            message_id: "forget-immutable-credit-mismatch".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id: 1,
            operation_id: "operation".to_owned(),
            direction: Direction::RelayToConnector,
            final_state,
        })
        .expect_err("a credit mismatch cannot converge from later ACK progress");
    assert!(matches!(error, ClientError::Protocol(_)));
    assert!(actor.streams.contains_key(&1));
    assert!(actor.pending_forgets.is_empty());
    assert!(carrier_receiver.try_recv().is_err());
}

/// A proven FORGET releases input buffered behind an unanswered
/// challenge (task row E1-31, `tests/e1_31_forget_behind_refresh.rs`).
/// Every other form is state nothing legitimate produces, and still
/// fails closed: input queued on a stream whose grant is confirmed,
/// which dispatches instead of buffering; a byte count with no input
/// behind it; and a partly reassembled record, which every RESET frees
/// when it is queued and a FIN never leaves behind.
#[test]
fn stream_forget_rejects_local_adapter_input_debt() {
    for debt in 0..4 {
        let (mut actor, _key, mut carrier_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let (mut stream, final_state) = test_stream_with_owner_forget_proof(1);
        match debt {
            0 => {
                stream.auth.transition(AuthEvent::Confirm).expect("confirm");
                stream.pending.push_back(BufferedInput::Fin);
                stream.pending_bytes = 1;
            }
            1 => stream.pending_bytes = 1,
            2 => stream.record_buffer.push(0),
            3 => stream.record_expected = Some(1),
            _ => unreachable!(),
        }
        actor.streams.insert(1, stream);
        let error = actor
            .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
                message_id: format!("adapter-debt-{debt}"),
                reply_to: String::new(),
                session_id: "session".to_owned(),
                epoch: 1,
                stream_id: 1,
                operation_id: "operation".to_owned(),
                direction: Direction::RelayToConnector,
                final_state,
            })
            .expect_err("local adapter debt must block physical reclamation");
        assert!(
            matches!(&error, ClientError::Protocol(message)
                if message == "STREAM_FORGET before local adapter input debt drained"),
            "debt {debt}: {error:?}"
        );
        assert!(actor.pending_forgets.is_empty());
        assert!(carrier_receiver.try_recv().is_err());
    }
}

#[tokio::test]
async fn stream_forget_waits_for_carrier_barrier_before_removal() {
    let (mut actor, key, mut receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let (stream, final_state) = test_stream_with_owner_forget_proof(1);
    actor.streams.insert(1, stream);
    let forget = tunnel_protocol::rotation_control::StreamForget {
        message_id: "forget".to_owned(),
        reply_to: String::new(),
        session_id: "session".to_owned(),
        epoch: 1,
        stream_id: 1,
        operation_id: "operation".to_owned(),
        direction: Direction::RelayToConnector,
        final_state,
    };
    actor
        .handle_stream_forget(forget)
        .expect("forget barrier is scheduled");
    assert!(actor.streams.contains_key(&1));
    assert!(matches!(
        receiver.try_recv().expect("barrier queued"),
        CarrierCommand::Barrier
    ));

    actor
        .handle_barrier_complete(&key)
        .expect("completed barrier proves carrier drain");
    assert!(!actor.streams.contains_key(&1));
    actor
        .handle_frame(key, Frame::data(1, 1, 1, 1, 0, vec![0x5a]))
        .await
        .expect("late forgotten frame is ignored");
    assert!(receiver.try_recv().is_err());
}

/// Task row M7-C84: a stop that lands while a STREAM_FORGET barrier is
/// pending.  The stop's cancellation has already stopped the carrier
/// writer, so queuing the barrier fails with exactly the error hosted
/// `verify-m7-membership-hint-drop` cleanup reported; the session must
/// report that as the stop it is, and without a stop still fail.
#[tokio::test]
async fn a_stop_during_a_pending_forget_barrier_ends_the_session_as_stopped() {
    let (mut actor, _key, receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let (stream, final_state) = test_stream_with_owner_forget_proof(1);
    actor.streams.insert(1, stream);
    let forget = tunnel_protocol::rotation_control::StreamForget {
        message_id: "forget".to_owned(),
        reply_to: String::new(),
        session_id: "session".to_owned(),
        epoch: 1,
        stream_id: 1,
        operation_id: "operation".to_owned(),
        direction: Direction::RelayToConnector,
        final_state,
    };
    // The carrier writer exits on the shared token, dropping its receiver.
    drop(receiver);
    let error = actor
        .handle_stream_forget(forget)
        .expect_err("a barrier cannot be queued to a stopped writer");
    assert!(matches!(
        &error,
        ClientError::Transport { scope: "stream forget barrier", detail }
            if detail == "data writer stopped before barrier completion"
    ));
    assert!(
        m2_session_result(true, Err(error)).is_ok(),
        "after a stop, the stop's own teardown error is a stop"
    );
    assert!(matches!(
        m2_session_result(
            false,
            Err(ClientError::Transport {
                scope: "stream forget barrier",
                detail: "data writer stopped before barrier completion".to_owned(),
            })
        ),
        Err(ClientError::Transport { .. })
    ));
    assert!(m2_session_result(false, Ok(())).is_ok());
}

#[test]
fn stream_forget_drains_a_ready_candidate_before_removal() {
    let (mut actor, active_key, mut active_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let candidate_key = CarrierKey::new(2, "candidate");
    let (candidate_tx, mut candidate_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    actor.candidate = Some(Carrier {
        writer_failure_announced: Default::default(),
        key: candidate_key.clone(),
        local_addr: None,
        tx: candidate_tx,
        pending_controls: BTreeMap::new(),
        reader_cancel: CancellationToken::new(),
        reader: None,
        writer: None,
    });

    let (stream, final_state) = test_stream_with_owner_forget_proof(1);
    actor.streams.insert(1, stream);
    let forget = tunnel_protocol::rotation_control::StreamForget {
        message_id: "forget-candidate".to_owned(),
        reply_to: String::new(),
        session_id: "session".to_owned(),
        epoch: 1,
        stream_id: 1,
        operation_id: "operation".to_owned(),
        direction: Direction::RelayToConnector,
        final_state,
    };
    actor
        .handle_stream_forget(forget)
        .expect("forget barriers include candidate");
    assert!(matches!(
        active_receiver.try_recv().expect("active barrier queued"),
        CarrierCommand::Barrier
    ));
    assert!(matches!(
        candidate_receiver
            .try_recv()
            .expect("candidate barrier queued"),
        CarrierCommand::Barrier
    ));

    actor
        .handle_barrier_complete(&candidate_key)
        .expect("candidate barrier proves candidate drain");
    assert!(actor.streams.contains_key(&1));
    actor
        .handle_barrier_complete(&active_key)
        .expect("active barrier completes forget");
    assert!(!actor.streams.contains_key(&1));
}

#[test]
fn stream_forget_after_quiesce_stays_in_immutable_roster() {
    let (mut actor, active_key, mut active_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let candidate_key = CarrierKey::new(2, "candidate");
    let (candidate_tx, mut candidate_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    actor.candidate = Some(Carrier {
        writer_failure_announced: Default::default(),
        key: candidate_key.clone(),
        local_addr: None,
        tx: candidate_tx,
        pending_controls: BTreeMap::new(),
        reader_cancel: CancellationToken::new(),
        reader: None,
        writer: None,
    });

    let attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "rotation",
        active_key.generation,
        candidate_key.generation,
        active_key.connection_id.clone(),
        candidate_key.connection_id.clone(),
    );
    let now = actor.now_ms();
    actor
        .rotation
        .prepare(attempt.clone(), now)
        .expect("rotation prepares");
    actor
        .rotation
        .candidate_ready(&attempt, now)
        .expect("candidate is ready");
    actor
        .rotation
        .quiesce(
            &attempt,
            tunnel_protocol::rotation_control::StreamRoster::new("snapshot", vec![1]),
            now,
        )
        .expect("rotation enters quiescing");

    let (stream, final_state) = test_stream_with_owner_forget_proof(1);
    actor.streams.insert(1, stream);
    let forget = tunnel_protocol::rotation_control::StreamForget {
        message_id: "forget-after-quiesce".to_owned(),
        reply_to: String::new(),
        session_id: "session".to_owned(),
        epoch: 1,
        stream_id: 1,
        operation_id: "operation".to_owned(),
        direction: Direction::RelayToConnector,
        final_state,
    };
    actor
        .handle_stream_forget(forget)
        .expect("post-quiesce forget barriers are scheduled");
    assert!(matches!(
        active_receiver.try_recv().expect("active barrier queued"),
        CarrierCommand::Barrier
    ));
    assert!(matches!(
        candidate_receiver
            .try_recv()
            .expect("candidate barrier queued"),
        CarrierCommand::Barrier
    ));

    actor
        .handle_barrier_complete(&candidate_key)
        .expect("candidate barrier completes");
    actor
        .handle_barrier_complete(&active_key)
        .expect("active barrier completes");
    assert!(actor.streams.contains_key(&1));
    assert!(
        actor
            .pending_forgets
            .get(&1)
            .is_some_and(|pending| pending.defer_reclamation)
    );
}

#[test]
fn receive_credit_is_reissued_after_old_writer_debt() {
    let (mut actor, old_key, _old_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.streams.insert(1, test_stream());
    actor
        .active
        .pending_controls
        .entry(1)
        .or_default()
        .record_window(1_024, 64)
        .expect("test credit remains bounded");

    let new_key = CarrierKey::new(2, "candidate");
    let (new_tx, mut new_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    let new_carrier = Carrier {
        writer_failure_announced: Default::default(),
        key: new_key,
        local_addr: None,
        tx: new_tx,
        pending_controls: BTreeMap::new(),
        reader_cancel: CancellationToken::new(),
        reader: None,
        writer: None,
    };
    let old = std::mem::replace(&mut actor.active, new_carrier);
    assert_eq!(old.key, old_key);
    actor.retiring = Some(old);
    actor
        .reissue_active_receive_controls()
        .expect("new carrier accepts absolute credit replay");

    let CarrierCommand::Frame(frame) = new_receiver
        .try_recv()
        .expect("reissued window update queued")
    else {
        panic!("expected a reissued window update frame");
    };
    let decoded = Frame::decode(&frame.bytes).expect("window update decodes");
    assert_eq!(decoded.kind, FrameKind::WindowUpdate);
    assert!(decoded.window >= 1_088);
    assert!(
        actor
            .retiring
            .as_ref()
            .expect("old carrier retained for retirement")
            .pending_controls
            .is_empty()
    );
}

#[test]
fn single_and_full_feedback_retries_preserve_debt_through_the_last_stream_id() {
    let (mut actor, key, mut rx, _control) = test_actor_with_carrier(1);
    let ids = [1, 11, u64::MAX];
    for &id in &ids {
        let mut stream = test_stream();
        stream.sequence = StreamState::new(id, 1024).unwrap();
        actor.streams.insert(id, stream);
        actor.defer_ack(&key, id, 1).unwrap();
    }
    actor
        .flush_pending_carrier_controls_matching(&key, Some(11))
        .unwrap();
    assert_eq!(actor.active.pending_controls.len(), 2);
    let charged = actor.data_budget.current();
    assert_eq!(charged, tunnel_protocol::HEADER_LEN);
    for expected in [11, 1, u64::MAX] {
        // The occupied writer should keep every remaining entry on its
        // original carrier without spending more of the session budget.
        actor.flush_pending_carrier_controls_for_key(&key).unwrap();
        assert_eq!(actor.data_budget.current(), charged);
        assert!(
            actor
                .active
                .pending_controls
                .values()
                .all(|p| p.retry_on_capacity)
        );
        let CarrierCommand::Frame(item) = rx.try_recv().unwrap() else {
            panic!("expected ACK")
        };
        assert_eq!(Frame::decode(&item.bytes).unwrap().stream_id, expected);
        drop(item);
        assert_eq!(actor.data_budget.current(), 0);
        actor.flush_pending_carrier_controls_for_key(&key).unwrap();
    }
    assert!(actor.active.pending_controls.is_empty());
    assert!(rx.is_empty());
}

#[test]
fn partial_receive_control_migration_clears_only_accepted_stream_debt() {
    let (mut actor, old_key, _old_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.streams.insert(1, test_stream());
    let mut stream_two = test_stream();
    stream_two.sequence = StreamState::new(2, 1_024).expect("second stream sequence");
    actor.streams.insert(2, stream_two);
    for stream_id in [1, 2] {
        let pending = actor.active.pending_controls.entry(stream_id).or_default();
        pending.record_ack(1);
        pending
            .record_window(1_024, 64)
            .expect("test credit remains bounded");
    }

    let new_key = CarrierKey::new(2, "candidate");
    let (new_tx, mut new_receiver) = mpsc::channel(1);
    let new_carrier = Carrier {
        writer_failure_announced: Default::default(),
        key: new_key,
        local_addr: None,
        tx: new_tx,
        pending_controls: BTreeMap::new(),
        reader_cancel: CancellationToken::new(),
        reader: None,
        writer: None,
    };
    let old = std::mem::replace(&mut actor.active, new_carrier);
    assert_eq!(old.key, old_key);
    actor.retiring = Some(old);

    actor
        .reissue_active_receive_controls()
        .expect("partial active queue remains a bounded retry");
    let CarrierCommand::Frame(first) = new_receiver
        .try_recv()
        .expect("first stream ACK is accepted")
    else {
        panic!("expected first cumulative ACK");
    };
    assert_eq!(
        Frame::decode(&first.bytes)
            .expect("first ACK decodes")
            .stream_id,
        1
    );
    let retiring = actor.retiring.as_ref().expect("retiring carrier retained");
    let stream_one = retiring
        .pending_controls
        .get(&1)
        .expect("stream one window remains until accepted");
    assert!(stream_one.acknowledged.is_none());
    assert_eq!(stream_one.window_limit, Some(1_088));
    assert!(
        retiring
            .pending_controls
            .get(&2)
            .is_some_and(|control| control.acknowledged.is_some())
    );

    actor
        .reissue_active_receive_controls()
        .expect("stream one window retries independently");
    let CarrierCommand::Frame(second) = new_receiver
        .try_recv()
        .expect("stream one window is accepted")
    else {
        panic!("expected stream one window update");
    };
    assert_eq!(
        Frame::decode(&second.bytes)
            .expect("stream one window decodes")
            .stream_id,
        1
    );
    assert!(
        !actor
            .retiring
            .as_ref()
            .expect("retiring carrier retained")
            .pending_controls
            .contains_key(&1)
    );
    assert!(
        actor
            .retiring
            .as_ref()
            .expect("retiring carrier retained")
            .pending_controls
            .contains_key(&2)
    );
}

#[tokio::test]
async fn rotate_commit_hands_off_after_closed_old_writer() {
    let (mut actor, old_key, old_receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    drop(old_receiver);
    actor.streams.insert(1, test_stream());
    actor
        .active
        .pending_controls
        .entry(1)
        .or_default()
        .record_ack(1);

    let candidate_key = CarrierKey::new(2, "candidate");
    let (candidate_tx, mut candidate_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    actor.candidate = Some(Carrier {
        writer_failure_announced: Default::default(),
        key: candidate_key.clone(),
        local_addr: None,
        tx: candidate_tx,
        pending_controls: BTreeMap::new(),
        reader_cancel: CancellationToken::new(),
        reader: None,
        writer: None,
    });

    let attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "rotation",
        old_key.generation,
        candidate_key.generation,
        old_key.connection_id.clone(),
        candidate_key.connection_id.clone(),
    );
    let now = actor.now_ms();
    actor
        .rotation
        .prepare(attempt.clone(), now)
        .expect("rotation prepares");
    actor
        .rotation
        .candidate_ready(&attempt, now)
        .expect("candidate is ready");
    actor
        .rotation
        .quiesce(
            &attempt,
            tunnel_protocol::rotation_control::StreamRoster::new("snapshot", vec![1]),
            now,
        )
        .expect("rotation quiesces");
    let local_fence = FenceSnapshot::new(
        "snapshot",
        vec![tunnel_protocol::rotation_control::StreamFence::new(
            1,
            Direction::ConnectorToRelay,
            0,
        )],
    );
    let peer_fence = FenceSnapshot::new(
        "snapshot",
        vec![tunnel_protocol::rotation_control::StreamFence::new(
            1,
            Direction::RelayToConnector,
            0,
        )],
    );
    actor
        .rotation
        .frozen(
            &attempt,
            local_fence.clone(),
            Direction::ConnectorToRelay,
            now,
        )
        .expect("local fence is accepted");
    actor
        .rotation
        .frozen(
            &attempt,
            peer_fence.clone(),
            Direction::RelayToConnector,
            now,
        )
        .expect("peer fence is accepted");
    actor
        .rotation
        .drained(
            &attempt,
            tunnel_protocol::rotation_control::DrainProof::new(
                "snapshot",
                peer_fence.digest().expect("peer fence digest"),
                Direction::RelayToConnector,
                vec![tunnel_protocol::rotation_control::StreamAck::new(1, 0)],
            ),
            now,
        )
        .expect("peer drain proof is accepted");
    actor
        .rotation
        .drained(
            &attempt,
            tunnel_protocol::rotation_control::DrainProof::new(
                "snapshot",
                local_fence.digest().expect("local fence digest"),
                Direction::ConnectorToRelay,
                vec![tunnel_protocol::rotation_control::StreamAck::new(1, 0)],
            ),
            now,
        )
        .expect("local drain proof is accepted");
    actor.local_fence = Some(Arc::new(local_fence.clone()));
    actor.phase_ids.local_drained = Some("drained".to_owned());

    let commit = RotateCommit {
        message_id: "commit".to_owned(),
        reply_to: "drained".to_owned(),
        attempt,
        snapshot_id: "snapshot".to_owned(),
        drain_proofs: vec![
            tunnel_protocol::rotation_control::DrainProofRef {
                snapshot_id: "snapshot".to_owned(),
                fence_digest: local_fence.digest().expect("local fence digest"),
                direction: Direction::ConnectorToRelay,
            },
            tunnel_protocol::rotation_control::DrainProofRef {
                snapshot_id: "snapshot".to_owned(),
                fence_digest: peer_fence.digest().expect("peer fence digest"),
                direction: Direction::RelayToConnector,
            },
        ],
    };
    let scope = actor
        .rotation_journal_scope(&ControlMessage::RotateCommit(commit.clone()))
        .expect("commit belongs to active rotation");
    actor
        .observe_rotation_message(&ControlMessage::RotateCommit(commit.clone()), scope)
        .expect("commit is journaled");
    actor
        .handle_rotate_commit(commit)
        .await
        .expect("closed old writer is handed off to candidate");

    assert_eq!(actor.active.key, candidate_key);
    assert_eq!(
        actor
            .retiring
            .as_ref()
            .expect("old carrier remains owned for joined retirement")
            .key,
        old_key
    );
    assert!(
        actor
            .retiring
            .as_ref()
            .expect("old carrier remains owned for joined retirement")
            .pending_controls
            .is_empty()
    );
    assert!(matches!(
        candidate_receiver
            .try_recv()
            .expect("absolute credit reissued"),
        CarrierCommand::Frame(_)
    ));
}

#[test]
fn retired_physical_writer_events_remain_fenced() {
    let active = CarrierKey::new(3, "active");
    let retired = CarrierKey::new(2, "retired");
    let unknown = CarrierKey::new(9, "unknown");
    let attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "rotation",
        retired.generation,
        active.generation,
        retired.connection_id.clone(),
        active.connection_id.clone(),
    );
    assert!(physical_key_is_tracked(
        &retired,
        Some(&active),
        None,
        Some(&retired),
    ));
    assert!(attempt_key_is_tracked(&retired, &attempt));
    assert!(attempt_key_is_tracked(&active, &attempt));
    assert!(!physical_key_is_tracked(
        &unknown,
        Some(&active),
        None,
        Some(&retired),
    ));
    assert!(!attempt_key_is_tracked(&unknown, &attempt));
}

#[test]
fn recovery_candidate_deadline_is_bounded_by_episode() {
    assert_eq!(
        bounded_candidate_deadline(100, 50, 120).expect("shorter wire cap"),
        120
    );
    assert_eq!(
        bounded_candidate_deadline(100, 5_000, 250).expect("episode cap"),
        250
    );
    assert!(bounded_candidate_deadline(100, 0, 250).is_err());
    assert!(bounded_candidate_deadline(u64::MAX, 1, u64::MAX).is_err());
}

#[test]
fn first_recovery_trigger_is_specific_and_stable() {
    let (mut actor, active_key, _receiver, _control_receiver) =
        test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.remember_recovery_trigger(RecoveryTriggerClass::WriterFailed, &active_key);
    actor.remember_recovery_trigger(RecoveryTriggerClass::ReaderClosed, &active_key);
    assert_eq!(
        actor.first_recovery_trigger,
        Some(RecoveryTrigger {
            class: RecoveryTriggerClass::WriterFailed,
            role: CarrierRole::Active,
            generation: active_key.generation,
        })
    );
    let detail = actor.retained_recovery_detail("recovery episode deadline expired");
    assert_eq!(
        detail,
        format!(
            "recovery episode deadline expired; recovery_trigger=data_writer_failed; recovery_role=active; recovery_generation={}",
            active_key.generation,
        )
    );
    assert_eq!(
        ClientError::Transport {
            scope: "retained recovery",
            detail,
        }
        .to_string(),
        format!(
            "retained recovery failed: recovery episode deadline expired; recovery_trigger=data_writer_failed; recovery_role=active; recovery_generation={}",
            active_key.generation,
        )
    );
}

#[test]
fn reassembly_keeps_the_original_header_through_many_small_fragments() {
    let mut buffer = Vec::new();
    let mut wire = record(b"first");
    wire.extend(record(b"abcdefgh"));
    wire.extend(record(b""));
    let mut output = Vec::new();
    for &byte in &wire {
        output.extend(parse_echo_records(&mut buffer, &mut None, "!", vec![byte]).unwrap());
    }
    assert_eq!(
        output,
        [record(b"!first"), record(b"!abcdefgh"), record(b"!")]
    );
    assert!(buffer.is_empty());
    let over = (M2_MAX_RECORD_BYTES as u32 + 1).to_be_bytes();
    assert!(
        parse_echo_records(&mut buffer, &mut None, "", over[..3].to_vec())
            .unwrap()
            .is_empty()
    );
    assert!(parse_echo_records(&mut buffer, &mut None, "", over[3..].to_vec()).is_err());
}
