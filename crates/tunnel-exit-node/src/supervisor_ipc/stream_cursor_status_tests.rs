use super::*;

fn entry(
    stream_id: u64,
    connector_to_relay: crate::StreamDirectionProgress,
    relay_to_connector: crate::StreamDirectionProgress,
) -> crate::StreamCursorEntry {
    crate::StreamCursorEntry {
        stream_id,
        connector_to_relay,
        relay_to_connector,
    }
}

fn progress(
    last_emitted: u64,
    peer_acked: u64,
    recv_contiguous: u64,
    delivered_contiguous: u64,
    immutable_fence: Option<u64>,
    drain_ack: Option<u64>,
) -> crate::StreamDirectionProgress {
    crate::StreamDirectionProgress {
        last_emitted,
        peer_acked,
        recv_contiguous,
        delivered_contiguous,
        immutable_fence,
        drain_ack,
    }
}

fn response(session: SessionStatus) -> IpcResponse {
    IpcResponse {
        schema_version: IPC_SCHEMA_VERSION,
        ok: true,
        result: Some(SupervisorStatus {
            pid: 7,
            state: "ready".to_owned(),
            session: Some(session),
            ..SupervisorStatus::default()
        }),
        error: None,
    }
}

#[test]
fn normal_cursor_status_preserves_aggregate_totals_and_direction_progress() {
    let expected = entry(
        11,
        progress(9, 7, 5, 4, None, None),
        progress(6, 6, 3, 2, None, None),
    );
    let connection = crate::ConnectionStatus {
        streams: 1,
        emitted_sequences: 92,
        received_sequences: 63,
        stream_cursors: crate::StreamCursorReport::from_ordered(1, &[expected])
            .expect("valid entry"),
        ..crate::ConnectionStatus::default()
    };
    let session = SessionStatus::from(&connection);
    assert_eq!(session.streams, 1);
    assert_eq!(session.emitted_sequences, 92);
    assert_eq!(session.received_sequences, 63);
    let report = session
        .stream_cursors
        .expect("current supervisor reports cursors");
    assert_eq!(
        (report.total(), report.reported(), report.omitted()),
        (1, 1, 0)
    );
    assert_eq!(report.iter().copied().collect::<Vec<_>>(), vec![expected]);
}

#[test]
fn drain_cursor_status_carries_immutable_fences_and_proof_acks() {
    let expected = entry(
        23,
        progress(12, 10, 8, 8, Some(12), Some(12)),
        progress(17, 15, 19, 19, Some(19), Some(19)),
    );
    let response = response(SessionStatus {
        stream_cursors: crate::StreamCursorReport::from_ordered(1, &[expected]),
        ..SessionStatus::default()
    });
    let value = serde_json::to_value(response).expect("status json");
    let cursor = &value["result"]["session"]["stream_cursors"];
    assert_eq!(
        cursor["entries"].as_array().map(|entries| entries.len()),
        Some(1)
    );
    assert_eq!(cursor["entries"][0]["stream_id"].as_u64(), Some(23));
    assert_eq!(
        cursor["entries"][0]["connector_to_relay"]["immutable_fence"].as_u64(),
        Some(12)
    );
    assert_eq!(
        cursor["entries"][0]["connector_to_relay"]["drain_ack"].as_u64(),
        Some(12)
    );
    assert_eq!(
        cursor["entries"][0]["relay_to_connector"]["drain_ack"].as_u64(),
        Some(19)
    );
}

#[test]
fn cursor_overflow_is_ordered_and_reports_every_omitted_stream() {
    let total = crate::STREAM_CURSOR_ENTRIES_REPORTED + 3;
    let entries = (1..=u64::try_from(total).expect("small stream count fits u64"))
        .map(|stream_id| {
            entry(
                stream_id,
                progress(stream_id, 0, 0, 0, None, None),
                progress(0, 0, 0, 0, None, None),
            )
        })
        .collect::<Vec<_>>();
    let report =
        crate::StreamCursorReport::from_ordered(entries.len(), &entries).expect("valid overflow");
    assert_eq!(report.total(), entries.len());
    assert_eq!(report.reported(), crate::STREAM_CURSOR_ENTRIES_REPORTED);
    assert_eq!(report.omitted(), 3);
    let ids = report
        .iter()
        .map(|entry| entry.stream_id)
        .collect::<Vec<_>>();
    let reported =
        u64::try_from(crate::STREAM_CURSOR_ENTRIES_REPORTED).expect("small report count fits u64");
    assert_eq!(ids, (1..=reported).collect::<Vec<_>>());
    let decoded: crate::StreamCursorReport =
        serde_json::from_str(&serde_json::to_string(&report).expect("serialize report"))
            .expect("bounded report round trip");
    assert_eq!(decoded, report);
}

#[test]
fn v1_readers_accept_missing_and_additive_cursor_fields() {
    let session = SessionStatus::from(&crate::ConnectionStatus::default());
    let mut value = serde_json::to_value(response(session)).expect("status json");
    let session = value["result"]["session"]
        .as_object_mut()
        .expect("session object");
    session.remove("stream_cursors");

    let read: IpcResponse = serde_json::from_value(value).expect("older v1 status parses");
    let read = serde_json::to_value(read).expect("older v1 status reserializes");
    assert!(read["result"]["session"].get("stream_cursors").is_none());

    #[derive(serde::Deserialize)]
    struct OlderSessionReader {
        phase: String,
        streams: usize,
    }
    let current = response(SessionStatus::from(&crate::ConnectionStatus::default()));
    let current = serde_json::to_value(current).expect("current v1 status");
    let old_reader: OlderSessionReader =
        serde_json::from_value(current["result"]["session"].clone())
            .expect("older reader ignores additive cursor field");
    assert_eq!(old_reader.phase, "connecting");
    assert_eq!(old_reader.streams, 0);
}

#[test]
fn cursor_status_contains_only_numeric_progress_and_fixed_field_names() {
    let response = response(SessionStatus {
        stream_cursors: crate::StreamCursorReport::from_ordered(
            1,
            &[entry(
                31,
                progress(8, 7, 0, 0, Some(8), None),
                progress(0, 0, 8, 8, Some(8), Some(8)),
            )],
        ),
        ..SessionStatus::default()
    });
    let line = serde_json::to_string(&response).expect("status json");
    for forbidden in [
        "payload-canary",
        "filename",
        "credential",
        "token",
        "endpoint",
    ] {
        assert!(
            !line.contains(forbidden),
            "unexpected {forbidden} in {line}"
        );
    }
    let value: serde_json::Value = serde_json::from_str(&line).expect("json");
    let cursor = &value["result"]["session"]["stream_cursors"]["entries"][0];
    assert_eq!(cursor["stream_id"].as_u64(), Some(31));
    assert!(cursor.get("payload").is_none());
    assert!(cursor.get("path").is_none());
    assert!(cursor.get("name").is_none());
}

#[test]
fn maximum_cursor_report_fits_the_existing_ipc_response_bound() {
    let reported =
        u64::try_from(crate::STREAM_CURSOR_ENTRIES_REPORTED).expect("small report count fits u64");
    let entries = (1..=reported)
        .map(|stream_id| {
            entry(
                stream_id,
                progress(
                    u64::MAX,
                    u64::MAX,
                    u64::MAX,
                    u64::MAX,
                    Some(u64::MAX),
                    Some(u64::MAX),
                ),
                progress(
                    u64::MAX,
                    u64::MAX,
                    u64::MAX,
                    u64::MAX,
                    Some(u64::MAX),
                    Some(u64::MAX),
                ),
            )
        })
        .collect::<Vec<_>>();
    let response = response(SessionStatus {
        stream_cursors: crate::StreamCursorReport::from_ordered(entries.len(), &entries),
        ..SessionStatus::default()
    });
    let bytes = serde_json::to_vec(&response).expect("status json");
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("status value");
    assert_eq!(
        value["result"]["session"]["stream_cursors"]["reported"],
        crate::STREAM_CURSOR_ENTRIES_REPORTED
    );
    assert!(
        bytes.len() <= MAX_RESPONSE_BYTES,
        "{} byte response exceeds {} byte IPC bound",
        bytes.len(),
        MAX_RESPONSE_BYTES
    );
}

#[test]
fn cursor_decoder_rejects_false_counts_missing_fields_and_unconfirmed_acks() {
    use serde_json::{Value, json};

    let cursor = entry(
        9,
        progress(3, 3, 0, 0, Some(3), Some(3)),
        Default::default(),
    );
    let report = crate::StreamCursorReport::from_ordered(1, &[cursor]).expect("valid cursor");
    let original = serde_json::to_value(report).expect("serialize report");
    let reject = |input: Value| {
        assert!(serde_json::from_value::<crate::StreamCursorReport>(input).is_err());
    };
    for (field, value) in [
        ("total", 0),
        ("total", 2),
        ("reported", usize::MAX),
        ("omitted", usize::MAX),
    ] {
        let mut bad = original.clone();
        bad[field] = json!(value);
        reject(bad);
    }
    for ack in [0, 2, 4, u64::MAX] {
        let mut bad = original.clone();
        bad["entries"][0]["connector_to_relay"]["drain_ack"] = json!(ack);
        reject(bad);
    }
    let mut missing_fence = original.clone();
    missing_fence["entries"][0]["connector_to_relay"]["immutable_fence"] = Value::Null;
    reject(missing_fence);
    let mut missing_cursor = original.clone();
    missing_cursor["entries"][0]["relay_to_connector"] = json!({});
    reject(missing_cursor);
    for ids in [vec![0], vec![9, 9], vec![9, 2], (1..=9).collect()] {
        let entries = ids
            .iter()
            .map(|id| {
                let mut item = original["entries"][0].clone();
                item["stream_id"] = json!(id);
                item
            })
            .collect::<Vec<_>>();
        reject(
            json!({"total": ids.len(), "reported": ids.len(), "omitted": 0, "entries": entries}),
        );
    }
}

#[test]
fn owner_identity_is_optional_and_only_the_expected_digest_is_reported() {
    let digest = "0a".repeat(32);
    let connection = crate::ConnectionStatus {
        owner_id: Some(digest.clone().into()),
        ..Default::default()
    };
    let session = SessionStatus::from(&connection);
    assert_eq!(session.owner_id.as_deref(), Some(digest.as_str()));
    let mut wire = serde_json::to_value(&session).expect("status");
    assert_eq!(
        serde_json::from_value::<SessionStatus>(wire.clone()).expect("digest"),
        session
    );
    wire["owner_id"] = serde_json::Value::Null;
    assert!(
        serde_json::from_value::<SessionStatus>(wire.clone())
            .expect("absent")
            .owner_id
            .is_none()
    );
    for id in ["owner-canary".to_owned(), "z".repeat(64), "0".repeat(65)] {
        wire["owner_id"] = serde_json::Value::String(id.clone());
        let error = serde_json::from_value::<SessionStatus>(wire.clone())
            .expect_err("malformed owner digest");
        assert!(!error.to_string().contains(&id));
        let connection = crate::ConnectionStatus {
            owner_id: Some(id.into()),
            ..Default::default()
        };
        let value = serde_json::to_value(SessionStatus::from(&connection)).expect("status");
        assert!(value.get("owner_id").is_none());
    }
}
