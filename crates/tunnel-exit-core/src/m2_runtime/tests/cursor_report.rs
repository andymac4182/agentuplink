use super::*;

#[test]
fn status_cursor_report_reads_owner_state_and_bounded_fence_proofs() {
    let (mut actor, _, _, _) = test_actor_with_carrier(16);
    let mut stream = output_progress::confirmed_stream(7);
    for sequence in 1..=3 {
        let frame = Frame::data(1, 1, 7, sequence, 0, vec![1]);
        stream
            .sequence
            .send_frame(Direction::ConnectorToRelay, &frame)
            .expect("connector sequence advances");
    }
    let received = Frame::data(1, 1, 7, 1, 0, vec![9]);
    stream
        .sequence
        .receive_frame(Direction::RelayToConnector, &received)
        .expect("relay sequence is received");
    stream
        .sequence
        .mark_delivered(Direction::RelayToConnector, 1)
        .expect("relay sequence is delivered");
    actor.streams.insert(7, stream);
    actor.local_fence = Some(std::sync::Arc::new(FenceSnapshot::new(
        "local-snapshot",
        vec![StreamFence::new(7, Direction::ConnectorToRelay, 3)],
    )));
    actor.peer_fence = Some(std::sync::Arc::new(FenceSnapshot::new(
        "peer-snapshot",
        vec![StreamFence::new(7, Direction::RelayToConnector, 1)],
    )));
    // A stale actor-side roster must never leak into an ordinary status.
    let plain = actor.connection_status().stream_cursors;
    let active = plain.iter().next().expect("active stream");
    assert_eq!(active.connector_to_relay.immutable_fence, None);
    assert_eq!(active.relay_to_connector.drain_ack, None);
    let half = actor.stream_cursor_report([true, true], [true, false]);
    let first = half.iter().next().expect("frozen stream");
    assert_eq!(first.connector_to_relay.immutable_fence, Some(3));
    assert_eq!(first.connector_to_relay.drain_ack, None);
    assert_eq!(first.relay_to_connector.drain_ack, Some(1));
    let report = actor.stream_cursor_report([true, true], [true, true]);
    assert_eq!(
        (report.total(), report.reported(), report.omitted()),
        (1, 1, 0)
    );
    let stream = report.iter().next().expect("one stream reported");
    assert_eq!(stream.stream_id, 7);
    assert_eq!(stream.connector_to_relay.last_emitted, 3);
    assert_eq!(stream.connector_to_relay.immutable_fence, Some(3));
    assert_eq!(stream.connector_to_relay.drain_ack, Some(3));
    assert_eq!(stream.relay_to_connector.recv_contiguous, 1);
    assert_eq!(stream.relay_to_connector.delivered_contiguous, 1);
    assert_eq!(stream.relay_to_connector.immutable_fence, Some(1));
    assert_eq!(stream.relay_to_connector.drain_ack, Some(1));
}

#[test]
fn status_cursor_report_counts_streams_beyond_its_fixed_capacity() {
    let (mut actor, _, _, _) = test_actor_with_carrier(16);
    let total = crate::STREAM_CURSOR_ENTRIES_REPORTED + 3;
    for stream_id in 1..=total {
        let id = u64::try_from(stream_id).expect("small stream ID fits u64");
        actor
            .streams
            .insert(id, output_progress::confirmed_stream(id));
    }

    let report = actor.connection_status().stream_cursors;
    assert_eq!(report.total(), total);
    assert_eq!(report.reported(), crate::STREAM_CURSOR_ENTRIES_REPORTED);
    assert_eq!(report.omitted(), 3);
    let ids = report
        .iter()
        .map(|stream| stream.stream_id)
        .collect::<Vec<_>>();
    let expected = (1..=crate::STREAM_CURSOR_ENTRIES_REPORTED)
        .map(|stream_id| u64::try_from(stream_id).expect("small stream ID fits u64"))
        .collect::<Vec<_>>();
    assert_eq!(ids, expected);
}

#[test]
fn status_cursor_report_preserves_roster_only_zero_and_hides_aborted_fences() {
    let (mut actor, _, _, _) = test_actor_with_carrier(16);
    actor
        .streams
        .insert(13, output_progress::confirmed_stream(13));
    // The relay can include a refused or deferred OPEN with a zero fence.
    actor.peer_fence = Some(std::sync::Arc::new(FenceSnapshot::new(
        "handover",
        vec![
            StreamFence::new(3, Direction::RelayToConnector, 0),
            StreamFence::new(13, Direction::RelayToConnector, 0),
        ],
    )));
    let frozen = actor.stream_cursor_report([true, false], [false, false]);
    let mut entries = frozen.iter();
    let deferred = entries.next().expect("zero-only fence");
    assert_eq!(deferred.stream_id, 3);
    assert_eq!(deferred.relay_to_connector.immutable_fence, Some(0));
    assert_eq!(deferred.relay_to_connector.drain_ack, None);
    assert_eq!(deferred.connector_to_relay.immutable_fence, None);
    assert_eq!(entries.next().expect("live stream").stream_id, 13);
    assert_eq!(entries.next(), None);
    let drained = actor.stream_cursor_report([true, true], [true, false]);
    let first = drained.iter().next().expect("confirmed zero");
    assert_eq!(first.relay_to_connector.drain_ack, Some(0));

    let resumed = actor.connection_status().stream_cursors;
    assert_eq!(resumed.total(), 1);
    let only = resumed.iter().next().expect("live stream remains");
    assert_eq!(only.stream_id, 13);
    assert_eq!(only.relay_to_connector.immutable_fence, None);
    assert_eq!(only.relay_to_connector.drain_ack, None);
}
