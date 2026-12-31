use super::*;
#[cfg(feature = "http3")]
#[path = "shared_forwarding_tests.rs"]
mod shared_forwarding_tests;
use tunnel_cluster::peer_frame::{
    ConnectionBudget, MAX_CONSUMER_CHUNK_BODY, MAX_DEVICE_DATA_BODY, PREFIX_LEN, PeerRecordDecoder,
};
use tunnel_transport::DEFAULT_PEER_BODY_CHUNK_BYTES;

/// The relays' own hint is read once and taken off, so that nothing behind
/// this point can pass it on. Anything odd counts as no hint.
#[test]
fn exit_load_is_taken_off_an_owners_answer() {
    let told = crate::clock::Told {
        unanswered: 3,
        open: 17,
    };
    for (values, expected) in [
        (&["3,17"][..], Some(told)),
        (&[], None),
        (&["3"], None),
        (&["3,17,1"], None),
        (&["-3,17"], None),
        (&["3,17", "3,17"], None),
    ] {
        let mut answer = Response::builder().header("x-kept", "1");
        for value in values {
            answer = answer.header(PEER_EXIT_LOAD_HEADER, *value);
        }
        let mut answer = answer.body(()).unwrap();
        take_exit_load(&mut answer);
        assert_eq!(answer.extensions().get(), expected.as_ref(), "{values:?}");
        assert_eq!(answer.headers().len(), 1);
    }
}

#[test]
fn the_body_zstd_header_counts_only_once_and_only_as_v1() {
    use PeerBodyZstd::{Absent, Unexpected, V1};
    for (values, expected) in [
        (&[][..], Absent),
        (&["v1"], V1),
        (&["v2"], Unexpected),
        (&["V1"], Unexpected),
        (&["v1, v1"], Unexpected),
        (&[""], Unexpected),
        (&["v1", "v1"], Unexpected),
        (&["v1", "v2"], Unexpected),
    ] {
        let mut headers = http::HeaderMap::new();
        for value in values {
            headers.append(PEER_BODY_ZSTD_HEADER, value.parse().unwrap());
        }
        assert_eq!(PeerBodyZstd::read(&headers), expected, "{values:?}");
    }
    let mut headers = http::HeaderMap::new();
    set_body_zstd(&mut headers);
    assert_eq!(PeerBodyZstd::read(&headers), V1);
}

#[test]
fn a_forwarded_opening_counts_only_once_and_only_in_its_one_spelling() {
    use HttpOpening::{BodylessRead, FixedPost, Ordinary, Proxy, WebSocket};
    for (values, expected) in [
        (&[][..], Ordinary),
        (&["read"], BodylessRead),
        (&["websocket"], WebSocket),
        (&["websocket", "read"], Ordinary),
        (&["post=1"], FixedPost(1)),
        (&["post=65536"], FixedPost(65_536)),
        (&["read", "read"], Ordinary),
        (&["read", "post=1"], Ordinary),
        (&["READ"], Ordinary),
        (&["post=0"], Ordinary),
        (&["post=+1"], Ordinary),
        (&["post=01"], Ordinary),
        (&["post="], Ordinary),
        (&["post=18446744073709551616"], Ordinary),
        (&["upload=1"], Ordinary),
    ] {
        let mut headers = http::HeaderMap::new();
        for value in values {
            headers.append(PEER_HTTP_OPENING_HEADER, value.parse().unwrap());
        }
        assert_eq!(ForwardHints::opening(&headers), expected, "{values:?}");
    }
    for (opening, seen) in [
        (Ordinary, Ordinary),
        (Proxy, Ordinary),
        (BodylessRead, BodylessRead),
        (WebSocket, WebSocket),
        (FixedPost(7), FixedPost(7)),
    ] {
        let mut headers = http::HeaderMap::new();
        ForwardHints {
            body_zstd: false,
            opening,
            reopens: false,
        }
        .write(&mut headers);
        assert_eq!(headers.is_empty(), seen == Ordinary);
        assert_eq!(ForwardHints::opening(&headers), seen);
        assert!(!ForwardHints::reopens(&headers));
    }
}

#[test]
fn an_owner_believes_only_the_one_spelling_of_reopens() {
    let mut headers = http::HeaderMap::new();
    ForwardHints {
        reopens: true,
        ..ForwardHints::NONE
    }
    .write(&mut headers);
    assert!(ForwardHints::reopens(&headers));
    headers.append(PEER_HTTP_REOPEN_HEADER, "v1".parse().unwrap());
    assert!(!ForwardHints::reopens(&headers), "said twice");
    headers.insert(PEER_HTTP_REOPEN_HEADER, "v2".parse().unwrap());
    assert!(!ForwardHints::reopens(&headers));
}

#[test]
fn peer_reset_after_admission_deadline_is_attributed_to_membership_expiry() {
    let expired = PeerAdmissionCancellation::from_token_with_deadline(
        tokio_util::sync::CancellationToken::new(),
        std::time::Instant::now() - std::time::Duration::from_millis(1),
    );
    let live = PeerAdmissionCancellation::from_token_with_deadline(
        tokio_util::sync::CancellationToken::new(),
        std::time::Instant::now() + std::time::Duration::from_secs(60),
    );
    let reset = || -> Result<(), PeerRuntimeError> {
        Err(PeerRuntimeError::Transport(PeerTransportError::H3(
            "H3_REQUEST_CANCELLED".to_owned(),
        )))
    };

    // After the signed deadline, the peer-reset family is the observable
    // effect of expiry on the other relay; it is attributed as such even
    // though this edge has not been cancelled by the local dispatcher.
    assert!(!expired.is_cancelled());
    assert!(matches!(
        attribute_admission_failure(reset(), &expired),
        Err(PeerRuntimeError::MembershipExpired)
    ));
    for error in [
        PeerRuntimeError::Transport(PeerTransportError::Quic("closed".to_owned())),
        PeerRuntimeError::Transport(PeerTransportError::Cancelled),
        PeerRuntimeError::Closed,
    ] {
        assert!(matches!(
            attribute_admission_failure(Err::<(), _>(error), &expired),
            Err(PeerRuntimeError::MembershipExpired)
        ));
    }

    // Nothing is reclassified before the deadline.
    assert!(matches!(
        attribute_admission_failure(reset(), &live),
        Err(PeerRuntimeError::Transport(PeerTransportError::H3(_)))
    ));

    // Typed non-reset outcomes keep their own classification after the
    // deadline, and success is untouched.
    assert!(matches!(
        attribute_admission_failure(
            Err::<(), _>(PeerRuntimeError::Transport(PeerTransportError::GoAway)),
            &expired
        ),
        Err(PeerRuntimeError::Transport(PeerTransportError::GoAway))
    ));
    assert!(matches!(
        attribute_admission_failure(
            Err::<(), _>(PeerRuntimeError::Transport(PeerTransportError::Timeout)),
            &expired
        ),
        Err(PeerRuntimeError::Transport(PeerTransportError::Timeout))
    ));
    assert!(matches!(
        attribute_admission_failure(
            Err::<(), _>(PeerRuntimeError::OwnerNotReady {
                retry_after_ms: 250
            }),
            &expired
        ),
        Err(PeerRuntimeError::OwnerNotReady {
            retry_after_ms: 250
        })
    ));
    assert_eq!(
        attribute_admission_failure(Ok::<u8, PeerRuntimeError>(7), &expired).ok(),
        Some(7)
    );

    // The cancellation error follows the same evidence: a passed
    // deadline without a dispatched reason is expiry; a live edge, an
    // unclassified cancellation of it, or no edge is a generic close.
    assert!(matches!(
        admission_cancellation_error(Some(&expired)),
        PeerRuntimeError::MembershipExpired
    ));
    assert!(matches!(
        admission_cancellation_error(Some(&live)),
        PeerRuntimeError::Closed
    ));
    live.token().cancel();
    assert!(matches!(
        admission_cancellation_error(Some(&live)),
        PeerRuntimeError::Closed
    ));
    assert!(matches!(
        admission_cancellation_error(None),
        PeerRuntimeError::Closed
    ));
}

#[test]
fn maximum_device_record_reassembles_across_transport_chunks() {
    let body: Vec<u8> = (0..MAX_DEVICE_DATA_BODY)
        .map(|index| (index % 251) as u8)
        .collect();
    let source_connection = ConnectionBudget::new();
    let source_stream = source_connection.open_stream().expect("source stream");
    let record = source_stream
        .record_from_slice(PeerRecordKind::CompleteDeviceData, &body)
        .expect("maximum device record");
    let encoded = record
        .encode_charged(&source_stream)
        .expect("charged encoded record");
    assert_eq!(encoded.len(), PREFIX_LEN + MAX_DEVICE_DATA_BODY);
    assert_eq!(encoded.charged_bytes(), encoded.len());
    assert_eq!(source_stream.reserved_bytes(), encoded.len() * 2);

    let receiver_connection = ConnectionBudget::new();
    let receiver_stream = receiver_connection.open_stream().expect("receiver stream");
    let mut decoder = PeerRecordDecoder::new(receiver_stream.clone());
    let mut records = Vec::new();
    for chunk in encoded.as_ref().chunks(DEFAULT_PEER_BODY_CHUNK_BYTES) {
        assert!(!chunk.is_empty());
        assert!(chunk.len() <= DEFAULT_PEER_BODY_CHUNK_BYTES);
        records.extend(decoder.push(chunk).expect("fragmented record"));
    }

    assert_eq!(records.len(), 1);
    assert_eq!(records[0].kind(), PeerRecordKind::CompleteDeviceData);
    assert_eq!(records[0].body(), body.as_slice());
    drop(records);
    decoder.finish().expect("complete record");
    assert_eq!(receiver_connection.reserved_bytes(), 0);

    drop(encoded);
    assert_eq!(source_stream.reserved_bytes(), record.encoded_len());
    drop(record);
    assert_eq!(source_connection.reserved_bytes(), 0);
}

#[test]
fn consumer_unary_request_frames_and_splits_at_consumer_chunk_bound() {
    let first_limit = MAX_CONSUMER_CHUNK_BODY - CONSUMER_RECORD_PREFIX_LEN;
    for size in [
        0,
        1,
        first_limit - 1,
        first_limit,
        first_limit + 1,
        MAX_CONSUMER_UNARY_BODY,
    ] {
        let body: Vec<_> = (0..size).map(|n| (n % 251) as u8).collect();
        let framed = frame_consumer_unary_body(&body).expect("bounded request");
        assert_eq!(framed.prefix, (size as u32).to_be_bytes());
        assert_eq!(framed.first.as_ptr(), body.as_ptr());
        assert_eq!(framed.first.len(), size.min(first_limit));
        assert_eq!(framed.tail, &body[framed.first.len()..]);
        assert_eq!(framed.tail.as_ptr(), body[framed.first.len()..].as_ptr());
        let first = [framed.prefix.as_slice(), framed.first].concat();
        let mut encoded = (size as u32).to_be_bytes().to_vec();
        encoded.extend_from_slice(&body);
        assert!(
            std::iter::once(&first[..])
                .chain(framed.tail.chunks(MAX_CONSUMER_CHUNK_BODY))
                .eq(encoded.chunks(MAX_CONSUMER_CHUNK_BODY))
        );
    }
    assert!(matches!(
        frame_consumer_unary_body(&vec![0; MAX_CONSUMER_UNARY_BODY + 1]),
        Err(PeerRuntimeError::Frame(PeerFrameError::BodyTooLarge {
            kind: PeerRecordKind::ConsumerChunk,
            length,
            maximum: MAX_CONSUMER_UNARY_BODY,
        })) if length == MAX_CONSUMER_UNARY_BODY + 1
    ));
}

#[test]
fn consumer_unary_response_accepts_one_split_bounded_record() {
    let body = vec![0x4d; MAX_CONSUMER_RESPONSE_BODY];
    let mut encoded = (MAX_CONSUMER_RESPONSE_BODY as u32).to_be_bytes().to_vec();
    encoded.extend_from_slice(&body);
    let mut response = ConsumerUnaryResponse::default();
    for chunk in encoded.chunks(MAX_CONSUMER_CHUNK_BODY) {
        response.push(chunk).expect("bounded response chunk");
    }
    assert_eq!(response.finish().expect("complete response"), body);
}

#[test]
fn runtime_open_stage_conversion_is_total_and_round_trips() {
    for stage in RuntimeOpenStage::ALL {
        assert_eq!(RuntimeOpenStage::decode(stage.encode()), stage);
    }
    let mut codes: Vec<u8> = RuntimeOpenStage::ALL.map(RuntimeOpenStage::encode).to_vec();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), RuntimeOpenStage::ALL.len());
    assert_eq!(
        RuntimeOpenStage::decode(u8::MAX),
        RuntimeOpenStage::Validation
    );
    // M6-C278 item 4: every reported stage reads back as itself,
    // including the two the transport normally reports.
    for stage in PeerOpenDiagnosticStage::ALL {
        let diagnostic = PeerOpenDiagnostic::new();
        diagnostic.mark(stage);
        assert_eq!(diagnostic.stage(), stage, "{stage}");
    }
}

#[test]
fn consumer_unary_response_handles_every_prefix_and_payload_split() {
    for body in [b"".as_slice(), b"bounded"] {
        let encoded = [&(body.len() as u32).to_be_bytes()[..], body].concat();
        for first in 0..=encoded.len() {
            for second in first..=encoded.len() {
                let mut response = ConsumerUnaryResponse::default();
                response.push(&encoded[..first]).unwrap();
                if first < encoded.len() {
                    response.push(&encoded[first..second]).unwrap();
                }
                if second < encoded.len() {
                    response.push(&encoded[second..]).unwrap();
                }
                assert_eq!(response.finish().unwrap(), body);
            }
        }
    }
}

#[test]
fn consumer_unary_phase_transition_table() {
    use ConsumerUnaryPhase::{Complete, Empty, Partial, Prefix};
    let advance = |phase: ConsumerUnaryPhase, bytes: &[u8]| {
        phase.after_chunk(
            &bytes[..bytes.len().min(CONSUMER_RECORD_PREFIX_LEN)],
            bytes.len(),
        )
    };
    let record = [0, 0, 0, 2, 7, 8];
    // Empty and Prefix: stay short of the prefix, or read the length.
    for phase in [Empty, Prefix] {
        assert_eq!(advance(phase, &[]).expect("empty"), Empty);
        assert_eq!(advance(phase, &record[..3]).expect("prefix"), Prefix);
        assert_eq!(
            advance(phase, &record[..4]).expect("length"),
            Partial { expected_total: 6 }
        );
        assert_eq!(
            advance(phase, &record).expect("whole"),
            Complete { expected_total: 6 }
        );
        assert_eq!(
            advance(phase, &[0, 0, 0, 0]).expect("empty body"),
            Complete { expected_total: 4 }
        );
        assert!(matches!(
            advance(phase, &[0, 0, 0, 1, 7, 8]),
            Err(PeerRuntimeError::Frame(PeerFrameError::MultipleRecords {
                count: 2
            }))
        ));
        assert!(matches!(
            advance(phase, &u32::MAX.to_be_bytes()),
            Err(PeerRuntimeError::Frame(PeerFrameError::BodyTooLarge { .. }))
        ));
        assert!(phase.accepts_chunk().is_ok());
    }
    // Partial: the declared length is not read again.
    let partial = Partial { expected_total: 6 };
    assert!(partial.accepts_chunk().is_ok());
    assert_eq!(advance(partial, &record[..5]).expect("short"), partial);
    assert_eq!(
        advance(partial, &record).expect("exact"),
        Complete { expected_total: 6 }
    );
    assert!(matches!(
        advance(partial, &[0, 0, 0, 2, 7, 8, 9]),
        Err(PeerRuntimeError::Frame(PeerFrameError::MultipleRecords {
            count: 2
        }))
    ));
    // Complete: nothing may follow, not even an empty chunk.
    let complete = Complete { expected_total: 6 };
    assert!(complete.accepts_chunk().is_err());
    assert!(advance(complete, &record).is_err());
    let mut response = ConsumerUnaryResponse::default();
    response.push(&record).expect("record");
    assert!(matches!(
        response.push(&[]),
        Err(PeerRuntimeError::Frame(PeerFrameError::MultipleRecords {
            count: 2
        }))
    ));
    let mut empty_chunk = ConsumerUnaryResponse::default();
    empty_chunk.push(&[]).expect("empty chunk");
    assert!(matches!(
        empty_chunk.finish(),
        Err(PeerRuntimeError::Frame(PeerFrameError::NoRecord))
    ));
}

#[test]
fn response_phase_only_moves_to_body_on_an_accepted_head() {
    assert_eq!(
        ResponsePhase::AwaitingHead.head_accepted(),
        ResponsePhase::Body
    );
    assert_eq!(ResponsePhase::Body.head_accepted(), ResponsePhase::Body);
}

#[test]
fn consumer_unary_response_rejects_missing_truncated_extra_and_oversized_records() {
    assert!(matches!(
        ConsumerUnaryResponse::default().finish(),
        Err(PeerRuntimeError::Frame(PeerFrameError::NoRecord))
    ));

    let mut truncated = ConsumerUnaryResponse::default();
    truncated.push(&[0, 0, 0]).expect("partial prefix");
    assert!(matches!(
        truncated.finish(),
        Err(PeerRuntimeError::Frame(PeerFrameError::Truncated {
            expected: CONSUMER_RECORD_PREFIX_LEN,
            received: 3,
        }))
    ));

    let mut coalesced = ConsumerUnaryResponse::default();
    let mut coalesced_bytes = 1_u32.to_be_bytes().to_vec();
    coalesced_bytes.extend_from_slice(b"x");
    coalesced_bytes.extend_from_slice(&0_u32.to_be_bytes());
    assert!(matches!(
        coalesced.push(&coalesced_bytes),
        Err(PeerRuntimeError::Frame(PeerFrameError::MultipleRecords {
            count: 2,
        }))
    ));

    let mut extra_chunk = ConsumerUnaryResponse::default();
    extra_chunk
        .push(&1_u32.to_be_bytes())
        .expect("response prefix");
    extra_chunk.push(b"x").expect("response body");
    assert!(matches!(
        extra_chunk.push(&[]),
        Err(PeerRuntimeError::Frame(PeerFrameError::MultipleRecords {
            count: 2,
        }))
    ));

    let mut oversized = ConsumerUnaryResponse::default();
    let oversized_length = (MAX_CONSUMER_RESPONSE_BODY as u32 + 1).to_be_bytes();
    assert!(matches!(
        oversized.push(&oversized_length),
        Err(PeerRuntimeError::Frame(PeerFrameError::BodyTooLarge {
            kind: PeerRecordKind::ConsumerChunk,
            length,
            maximum: MAX_CONSUMER_RESPONSE_BODY,
        })) if length == MAX_CONSUMER_RESPONSE_BODY + 1
    ));
}

#[test]
fn rotation_freeze_marker_is_distinct_from_the_owner_not_ready_marker() {
    let marked = |marker: &str| {
        Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header(PEER_ADMISSION_HEADER, marker)
            .header(PEER_ERROR_EXECUTION_HEADER, "not_dispatched")
            .header(PEER_RETRYABLE_HEADER, "true")
            .header(PEER_RETRY_AFTER_MS_HEADER, "250")
            .body(())
            .expect("valid admission marker response")
    };
    let freeze = marked(PEER_ADMISSION_ROTATION_FREEZE);
    assert_eq!(rotation_freeze_retry_after(&freeze), Some(250));
    assert_eq!(owner_not_ready_retry_after(&freeze), None);
    let fault = marked(PEER_ADMISSION_OWNER_NOT_READY);
    assert_eq!(owner_not_ready_retry_after(&fault), Some(250));
    assert_eq!(rotation_freeze_retry_after(&fault), None);
    assert_eq!(PEER_ADMISSION_ROTATION_FREEZE, "rotation_freeze");
    let unknown = Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header(PEER_ADMISSION_HEADER, PEER_ADMISSION_ROTATION_FREEZE)
        .header(PEER_ERROR_EXECUTION_HEADER, "unknown")
        .header(PEER_RETRYABLE_HEADER, "true")
        .header(PEER_RETRY_AFTER_MS_HEADER, "250")
        .body(())
        .expect("valid response");
    assert_eq!(
        rotation_freeze_retry_after(&unknown),
        None,
        "only a not_dispatched marker is a freeze refusal"
    );
}

#[test]
fn owner_not_ready_marker_requires_bounded_pre_admission_metadata() {
    let response = Response::builder()
        .status(StatusCode::SERVICE_UNAVAILABLE)
        .header(PEER_ADMISSION_HEADER, PEER_ADMISSION_OWNER_NOT_READY)
        .header(PEER_ERROR_EXECUTION_HEADER, "not_dispatched")
        .header(PEER_RETRYABLE_HEADER, "true")
        .header(PEER_RETRY_AFTER_MS_HEADER, "250")
        .body(())
        .expect("valid owner readiness response");
    assert_eq!(owner_not_ready_retry_after(&response), Some(250));

    for (status, admission, execution, retryable, retry_after) in [
        (
            StatusCode::OK,
            PEER_ADMISSION_OWNER_NOT_READY,
            "not_dispatched",
            "true",
            "250",
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "other",
            "not_dispatched",
            "true",
            "250",
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            PEER_ADMISSION_OWNER_NOT_READY,
            "unknown",
            "true",
            "250",
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            PEER_ADMISSION_OWNER_NOT_READY,
            "not_dispatched",
            "false",
            "250",
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            PEER_ADMISSION_OWNER_NOT_READY,
            "not_dispatched",
            "true",
            "0",
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            PEER_ADMISSION_OWNER_NOT_READY,
            "not_dispatched",
            "true",
            "5001",
        ),
    ] {
        let response = Response::builder()
            .status(status)
            .header(PEER_ADMISSION_HEADER, admission)
            .header(PEER_ERROR_EXECUTION_HEADER, execution)
            .header(PEER_RETRYABLE_HEADER, retryable)
            .header(PEER_RETRY_AFTER_MS_HEADER, retry_after)
            .body(())
            .expect("valid marker test response");
        assert_eq!(owner_not_ready_retry_after(&response), None);
    }
}

#[test]
fn stream_limit_marker_rejects_untyped_or_post_dispatch_failures() {
    let response = Response::builder()
        .status(StatusCode::TOO_MANY_REQUESTS)
        .header(PEER_ADMISSION_HEADER, PEER_ADMISSION_CAPACITY)
        .header(PEER_ERROR_CODE_HEADER, "STREAM_LIMIT")
        .header(PEER_ERROR_EXECUTION_HEADER, "not_dispatched")
        .header(PEER_RETRYABLE_HEADER, "true")
        .header(PEER_RETRY_AFTER_MS_HEADER, "250")
        .body(())
        .expect("valid stream-limit response");
    assert_eq!(stream_limit_retry_after(&response), Some(250));

    for (status, code, execution, retryable, retry_after) in [
        (
            StatusCode::TOO_MANY_REQUESTS,
            "OTHER",
            "not_dispatched",
            "true",
            "250",
        ),
        (
            StatusCode::TOO_MANY_REQUESTS,
            "STREAM_LIMIT",
            "unknown",
            "true",
            "250",
        ),
        (
            StatusCode::TOO_MANY_REQUESTS,
            "STREAM_LIMIT",
            "not_dispatched",
            "false",
            "250",
        ),
        (
            StatusCode::TOO_MANY_REQUESTS,
            "STREAM_LIMIT",
            "not_dispatched",
            "true",
            "5001",
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "STREAM_LIMIT",
            "not_dispatched",
            "true",
            "250",
        ),
    ] {
        let response = Response::builder()
            .status(status)
            .header(PEER_ADMISSION_HEADER, PEER_ADMISSION_CAPACITY)
            .header(PEER_ERROR_CODE_HEADER, code)
            .header(PEER_ERROR_EXECUTION_HEADER, execution)
            .header(PEER_RETRYABLE_HEADER, retryable)
            .header(PEER_RETRY_AFTER_MS_HEADER, retry_after)
            .body(())
            .expect("valid marker rejection response");
        assert_eq!(stream_limit_retry_after(&response), None);
    }
}
