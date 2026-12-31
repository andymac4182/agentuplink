//! Replay more than one candidate writer can accept in a single turn.
use super::*;
use tokio::sync::mpsc;

const TWO_STREAM_IDS: [u64; 2] = [1, 2];

struct RecoveryFixture {
    actor: M2Actor,
    attempt: RotationAttemptIdentity,
    roster: tunnel_protocol::rotation_control::StreamRoster,
    successor: CarrierKey,
    ids: Vec<u64>,
    control: mpsc::Receiver<crate::QueuedMessage>,
}

fn pending(actor: &M2Actor) -> Option<(u64, u64)> {
    actor
        .recovery
        .as_ref()
        .expect("recovery")
        .replay
        .as_ref()
        .expect("cursor")
        .cursor
        .pending()
}

fn snapshot_entries(ids: &[u64], direction: Direction) -> Vec<ResumeDirectionState> {
    ids.iter()
        .map(|stream_id| {
            let empty = StreamState::new(*stream_id, 4096)
                .expect("peer stream")
                .snapshot();
            ResumeDirectionState::from_sequence_snapshot(*stream_id, empty.direction(direction))
                .expect("snapshot entry")
        })
        .collect()
}

fn ready_entries(ids: &[u64], direction: Direction) -> Vec<ResumeDirectionState> {
    ids.iter()
        .map(|stream_id| {
            if direction == Direction::ConnectorToRelay {
                // The owner has received the two retained connector frames;
                // this is the immutable ACK proof used by fresh reconcile.
                ResumeDirectionState::new(
                    *stream_id, 0, 0, 2, 2, 0, 2, 4096, 4096, None, None, None,
                )
            } else {
                let empty = StreamState::new(*stream_id, 4096)
                    .expect("peer stream")
                    .snapshot();
                ResumeDirectionState::from_sequence_snapshot(*stream_id, empty.direction(direction))
                    .expect("snapshot entry")
            }
        })
        .collect()
}

async fn recovery_base(ids: &[u64]) -> RecoveryFixture {
    let (mut actor, old, active, control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    for stream_id in ids {
        let mut stream = test_stream();
        stream.sequence = StreamState::new(*stream_id, 4096).expect("stream");
        for sequence in 1..=2 {
            let frame = Frame::data(1, old.generation, *stream_id, sequence, 0, vec![1]);
            stream
                .sequence
                .send_frame(Direction::ConnectorToRelay, &frame)
                .expect("retain");
        }
        actor.streams.insert(*stream_id, stream);
    }
    drop(active);
    actor
        .mark_carrier_closed(&old, true, true)
        .await
        .expect("lost data socket");
    after_loss(actor, old, control, ids).await
}

async fn after_loss(
    mut actor: M2Actor,
    old: CarrierKey,
    mut control: mpsc::Receiver<crate::QueuedMessage>,
    ids: &[u64],
) -> RecoveryFixture {
    let successor = CarrierKey::new(old.generation + 1, "successor");
    let attempt = RotationAttemptIdentity::new(
        "session",
        1,
        "owner",
        "replay-pressure",
        old.generation,
        successor.generation,
        old.connection_id.clone(),
        successor.connection_id.clone(),
    );
    let roster = tunnel_protocol::rotation_control::StreamRoster::new(
        "replay-pressure-snapshot",
        ids.to_vec(),
    );
    let remaining_ms = actor.rotation.config().recovery_timeout_ms;
    actor
        .handle_recovery_begin(RecoveryBegin {
            message_id: "replay-pressure-begin".to_owned(),
            reply_to: String::new(),
            attempt: attempt.clone(),
            episode_id: "replay-pressure-episode".to_owned(),
            attempt_no: 1,
            roster: roster.clone(),
            remaining_ms,
        })
        .await
        .expect("begin");
    drain_control_messages(&mut control);
    actor.recovery.as_mut().expect("recovery").progress =
        RecoveryProgress::prepared_for_test("replay-pressure-prepare");
    actor
        .rotation
        .reserve_recovery_socket(actor.now_ms())
        .expect("reserve");
    RecoveryFixture {
        actor,
        attempt,
        roster,
        successor,
        ids: ids.to_vec(),
        control,
    }
}

impl RecoveryFixture {
    async fn exchange(
        &mut self,
        stage: ResumeStage,
        peers: &[StreamState],
        replies: &[Resumed],
    ) -> Vec<Resumed> {
        let messages = self.exchange_messages(stage, peers, replies).await;
        let replies = resumed_messages(&messages, stage);
        assert_eq!(replies.len(), 2);
        replies
    }

    async fn exchange_messages(
        &mut self,
        stage: ResumeStage,
        peers: &[StreamState],
        replies: &[Resumed],
    ) -> Vec<ControlMessage> {
        for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
            let mut request = self.snapshot_request(direction);
            request.entries = peers
                .iter()
                .map(|peer| {
                    ResumeDirectionState::from_sequence_snapshot(
                        peer.stream_id(),
                        peer.snapshot().direction(direction),
                    )
                    .expect("peer snapshot")
                })
                .collect();
            if stage == ResumeStage::Ready {
                request.stage = stage;
                request.message_id = format!("ready-{}", direction.index());
                request.reply_to = replies
                    .iter()
                    .find(|r| r.direction == direction)
                    .expect("snapshot reply")
                    .message_id
                    .clone();
            }
            self.actor.handle_resume(request).await.expect("resume");
        }
        drain_control_messages(&mut self.control)
    }

    fn snapshot_request(&self, direction: Direction) -> Resume {
        Resume {
            message_id: format!("snapshot-{}", direction.index()),
            reply_to: "replay-pressure-prepare".to_owned(),
            attempt: self.attempt.clone(),
            snapshot_id: self.roster.snapshot_id.clone(),
            stage: ResumeStage::Snapshot,
            direction,
            reconnect_credential: None,
            entries: snapshot_entries(&self.ids, direction),
            remaining_ms: self.actor.rotation.config().recovery_timeout_ms,
        }
    }
}

#[tokio::test]
async fn completed_recovery_releases_snapshots_and_replays_exact_journaled_replies() {
    let (mut actor, old, old_rx, control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    let ids = [1, 3, 6];
    for &id in &ids {
        let mut stream = test_stream();
        stream.sequence = StreamState::new(id, 4096).unwrap();
        actor.streams.insert(id, stream);
    }
    drop(old_rx);
    actor.mark_carrier_closed(&old, true, true).await.unwrap();
    let mut f = after_loss(actor, old, control, &ids).await;
    let (candidate, _rx) = c274_carrier(&f.successor);
    f.actor.candidate = Some(candidate);
    let mut stored = Vec::new();
    let mut reply_ids: [String; 2] = Default::default();
    for stage in [ResumeStage::Snapshot, ResumeStage::Ready] {
        let mut requests = Vec::new();
        for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
            let mut request = f.snapshot_request(direction);
            if stage == ResumeStage::Ready {
                request.stage = stage;
                request.message_id = format!("ready-{}", direction.index());
                request.reply_to = reply_ids[direction.index()].clone();
            }
            requests.push(request.clone());
            f.actor.handle_resume(request).await.unwrap();
        }
        for request in requests {
            let encoded = f.control.try_recv().expect("one reply per direction");
            let Message::Text(text) = &encoded.message else {
                panic!("expected text")
            };
            let ControlMessage::Resumed(reply) = decode_control(text.as_bytes()).unwrap() else {
                panic!("expected RESUMED")
            };
            assert_eq!(reply.reply_to, request.message_id);
            reply_ids[reply.direction.index()] = reply.message_id;
            stored.push((request, encoded.message.clone()));
        }
        assert!(f.control.is_empty());
        if stage == ResumeStage::Snapshot {
            f.actor.handle_resume(stored[0].0.clone()).await.unwrap();
            assert_eq!(f.control.try_recv().unwrap().message, stored[0].1);
        }
    }
    let completed = f
        .actor
        .completed_recovery
        .as_ref()
        .expect("retained attestation");
    for snapshots in [
        &completed.local_snapshots,
        &completed.remote_snapshots,
        &completed.remote_ready_snapshots,
    ] {
        assert!(snapshots.iter().all(|entries| entries.capacity() == 0));
    }
    assert!(completed.replay.is_none());
    assert!(completed.readiness.is_none() && completed.replay.is_none());
    let size = f.actor.control_journal.as_ref().unwrap().used_bytes();
    for (request, encoded) in &stored {
        f.actor
            .handle_resume(request.clone())
            .await
            .expect("completed duplicate");
        let duplicate = f.control.try_recv().unwrap().message.clone();
        assert_eq!(duplicate, *encoded);
        assert_eq!(
            duplicate.into_data().as_ptr(),
            encoded.clone().into_data().as_ptr()
        );
    }
    let mut changed = stored[0].0.clone();
    changed.entries[0].receive_credit += 1;
    assert!(f.actor.handle_resume(changed).await.is_err());
    assert!(f.control.is_empty());
    assert_eq!(f.actor.control_journal.as_ref().unwrap().used_bytes(), size);
    assert_eq!(f.actor.active.key, f.successor);
}

/// The old writer did not accept either the ACK or the credit update.
/// Exercise SNAPSHOT and READY with the same live stream on both sides.
pub(super) async fn recover_refused_feedback(
    actor: M2Actor,
    old: CarrierKey,
    control: mpsc::Receiver<crate::QueuedMessage>,
    peer: &StreamState,
    expected: u64,
) {
    let mut f = after_loss(actor, old, control, &[1]).await;
    let (candidate, mut data) = c274_carrier(&f.successor);
    f.actor.candidate = Some(candidate);
    let input = Direction::RelayToConnector;
    let initial = f.actor.streams[&1]
        .sequence
        .direction(input)
        .receive_credit();
    let snapshot = peer.snapshot();
    let mut replies: Vec<Resumed> = Vec::new();
    for stage in [ResumeStage::Snapshot, ResumeStage::Ready] {
        for direction in [input, Direction::ConnectorToRelay] {
            let mut request = f.snapshot_request(direction);
            request.entries = vec![
                ResumeDirectionState::from_sequence_snapshot(1, snapshot.direction(direction))
                    .expect("owner cursor"),
            ];
            if stage == ResumeStage::Ready {
                request.stage = stage;
                request.message_id = format!("ready-{}", direction.index());
                request.reply_to = replies
                    .iter()
                    .find(|reply| reply.direction == direction)
                    .expect("paired SNAPSHOT reply")
                    .message_id
                    .clone();
            }
            f.actor.handle_resume(request).await.expect("resume");
        }
        replies = resumed_messages(&drain_control_messages(&mut f.control), stage);
        assert_eq!(replies.len(), 2);
        let received = &replies
            .iter()
            .find(|reply| reply.direction == input)
            .expect("input reply")
            .entries;
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].recv_contiguous, 2);
        if stage == ResumeStage::Snapshot {
            assert!(data.is_empty());
            assert!(f.actor.last_recovery_reset_reason.is_none());
            assert_eq!(received[0].receive_credit, initial);
        } else {
            assert_eq!(received[0].receive_credit, expected);
        }
    }
    assert_eq!(f.actor.active.key, f.successor);
    assert!(f.actor.recovery.is_none());
    assert_eq!(
        f.actor.last_recovery_reset_reason,
        Some(M2_RECOVERY_RESET_FENCED_SUCCESSOR)
    );
    let expected_frames = [
        Frame::ack(1, f.successor.generation, 1, 2),
        Frame::window_update(1, f.successor.generation, 1, expected),
    ];
    for reissue in [false, true] {
        if reissue {
            f.actor
                .reissue_active_receive_controls()
                .expect("repeat snapshot");
        }
        assert_eq!(
            super::output_progress::drain_frames(&mut data),
            expected_frames
        );
        assert_eq!(
            f.actor.streams[&1]
                .sequence
                .direction(input)
                .receive_credit(),
            expected
        );
        assert!(f.actor.active.pending_controls.is_empty());
    }
}

async fn two_stream_recovery() -> RecoveryFixture {
    let mut fixture = recovery_base(&TWO_STREAM_IDS).await;
    for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
        let request = fixture.snapshot_request(direction);
        fixture
            .actor
            .handle_resume(request)
            .await
            .expect("snapshot request");
    }
    assert!(drain_control_messages(&mut fixture.control).is_empty());
    assert!(
        fixture
            .actor
            .recovery
            .as_ref()
            .expect("recovery")
            .replay
            .is_none()
    );
    fixture
}

fn fill_spill_except_one(actor: &mut M2Actor) {
    assert!(actor.pending_critical_controls.is_empty());
    let deadline = actor
        .critical_control_deadline()
        .expect("critical deadline");
    let target = actor
        .pending_critical_control_frame_limit()
        .saturating_sub(1);
    for index in 0..target {
        let message = M2Actor::encode_control_message(&ControlMessage::Ping(Ping::new(
            format!("spill-{index}"),
            "session",
            1,
            index as u64 + 1,
        )))
        .expect("spill control");
        actor
            .defer_critical_control(message, deadline)
            .expect("bounded spill capacity");
    }
    assert_eq!(actor.pending_critical_controls.len(), target);
}

fn drain_spill(
    actor: &mut M2Actor,
    control: &mut mpsc::Receiver<crate::QueuedMessage>,
) -> Vec<ControlMessage> {
    let mut messages = Vec::new();
    for _ in 0..(actor.pending_critical_control_frame_limit() + 8) {
        actor
            .flush_pending_critical_controls()
            .expect("critical spill drains");
        messages.extend(drain_control_messages(control));
        if actor.pending_critical_controls.is_empty() {
            break;
        }
    }
    assert!(actor.pending_critical_controls.is_empty());
    messages
}

fn expected_replay(generation: u64) -> [(u64, u64, u64); 4] {
    [
        (1, generation, 1),
        (2, generation, 1),
        (1, generation, 2),
        (2, generation, 2),
    ]
}

fn replay_frames(receiver: &mut mpsc::Receiver<CarrierCommand>) -> Vec<(u64, u64, u64)> {
    let mut frames = Vec::new();
    while let Ok(command) = receiver.try_recv() {
        let CarrierCommand::Frame(item) = command else {
            panic!("unexpected candidate command");
        };
        let frame = Frame::decode(&item.bytes).expect("valid frame");
        assert_eq!(frame.kind, FrameKind::Data);
        frames.push((frame.stream_id, frame.generation, frame.sequence));
    }
    frames
}

fn resumed_messages(messages: &[ControlMessage], stage: ResumeStage) -> Vec<Resumed> {
    messages
        .iter()
        .filter_map(|message| match message {
            ControlMessage::Resumed(resumed) if resumed.stage == stage => Some(resumed.clone()),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn retained_replay_redrives_after_candidate_pressure_without_duplication() {
    let mut fixture = two_stream_recovery().await;
    let (candidate, mut rx) = c274_carrier(&fixture.successor);
    let held: Vec<_> = (0..M2_CARRIER_QUEUE_FRAMES - M2_CARRIER_RESERVED_FRAMES - 1)
        .map(|_| candidate.tx.clone().try_reserve_owned().expect("hold slot"))
        .collect();
    fixture.actor.candidate = Some(candidate);
    for _ in 0..2 {
        fixture
            .actor
            .maybe_prepare_recovery_plans(true)
            .await
            .expect("partial replay");
        assert_eq!(pending(&fixture.actor), Some((2, 1)));
        assert_eq!(rx.len(), 1);
    }
    let replies = drain_control_messages(&mut fixture.control);
    assert_eq!(replies.len(), 2);
    for message in replies {
        let ControlMessage::Resumed(reply) = message else {
            panic!("expected RESUMED")
        };
        assert_eq!(reply.attempt, fixture.attempt);
        assert_eq!(reply.stage, ResumeStage::Snapshot);
        if reply.direction == Direction::ConnectorToRelay {
            let ranges: Vec<_> = reply
                .replay
                .iter()
                .map(|r| (r.stream_id, r.from, r.through))
                .collect();
            assert_eq!(ranges, [(1, 1, 2), (2, 1, 2)]);
        } else {
            assert!(reply.replay.is_empty());
        }
    }
    drop(held);
    fixture
        .actor
        .maybe_finish_recovery()
        .await
        .expect("continue after pressure");
    fixture
        .actor
        .drive_recovery_replay()
        .expect("idempotent retry");
    assert_eq!(pending(&fixture.actor), None);
    assert_eq!(
        replay_frames(&mut rx),
        expected_replay(fixture.successor.generation)
    );
    assert!(drain_control_messages(&mut fixture.control).is_empty());
    assert_eq!(fixture.actor.rotation.phase(), RotationPhase::Recovering);
}

const MIN_QUEUE: usize = 256 * 1024;

async fn fill_sibling(actor: &mut M2Actor, replay_payload: usize) -> Vec<Vec<u8>> {
    let bulk = MIN_QUEUE
        - (MIN_QUEUE / 4).max(replay_payload + tunnel_protocol::HEADER_LEN + M2_FEEDBACK_BYTES);
    let mut room = bulk - actor.aggregate_retained_bytes();
    let mut pending = Vec::new();
    while room > 0 {
        let len = room.min(MAX_PAYLOAD_LEN);
        let record = record(&vec![1; len - M2_RECORD_HEADER_BYTES]);
        actor
            .emit_or_defer(PendingOutput {
                stream_id: 2,
                kind: FrameKind::Data,
                payload: record.clone(),
                reset_reason: None,
            })
            .await
            .expect("defer sibling");
        pending.push(record);
        room -= len;
    }
    assert_eq!(actor.aggregate_retained_bytes(), bulk);
    assert_eq!(
        actor.pending_output_bytes,
        pending.iter().map(Vec::len).sum::<usize>()
    );
    assert!(actor.ensure_bulk_retained_capacity(1).is_err());
    pending
}

/// Frozen application outputs leave only the terminal reserve. They wait
/// for recovery, so the replay needed to finish it cannot wait for them.
#[tokio::test]
async fn terminal_replay_uses_the_reserve_behind_a_full_frozen_backlog() {
    let limit = MIN_QUEUE;
    for kind in [FrameKind::Fin, FrameKind::Reset] {
        let (mut actor, old, mut active, control) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        actor.config.limits.max_queue_bytes = limit;
        actor.config.limits.grant_timeout_ms = 5_000;
        actor.config.validate().expect("minimum queue profile");
        actor.data_budget = Arc::new(QueueBudget::new(limit));
        for id in TWO_STREAM_IDS {
            let mut stream = test_stream();
            stream.sequence = StreamState::new(id, 4096).expect("stream");
            actor.streams.insert(id, stream);
        }
        actor
            .emit_terminal(PendingOutput {
                stream_id: 1,
                kind,
                payload: Vec::new(),
                reset_reason: (kind == FrameKind::Reset).then_some(M2_RESET_PROTOCOL),
            })
            .await
            .expect("first transmission");
        let mut original = match active.try_recv().expect("old writer") {
            CarrierCommand::Frame(item) => Frame::decode(&item.bytes).expect("terminal"),
            _ => panic!("expected terminal frame"),
        };
        drop(active);
        actor
            .mark_carrier_closed(&old, true, true)
            .await
            .expect("lost before ACK");
        let mut fixture = after_loss(actor, old, control, &TWO_STREAM_IDS).await;
        let _ = fill_sibling(&mut fixture.actor, original.payload.len()).await;
        let bulk = fixture.actor.aggregate_retained_bytes();
        let (candidate, mut rx) = c274_carrier(&fixture.successor);
        let mut held: Vec<_> = (0..candidate.tx.capacity())
            .map(|_| candidate.tx.clone().try_reserve_owned().expect("hold slot"))
            .collect();
        fixture.actor.candidate = Some(candidate);
        for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
            let request = fixture.snapshot_request(direction);
            fixture
                .actor
                .handle_resume(request)
                .await
                .expect("snapshot");
        }
        assert_eq!(pending(&fixture.actor), Some((1, 1)));
        assert!(rx.is_empty());
        drop(held.pop().expect("one terminal slot"));
        fixture
            .actor
            .drive_recovery_replay()
            .expect("replay terminal");
        assert_eq!(pending(&fixture.actor), None);
        assert_eq!(
            fixture.actor.aggregate_retained_bytes(),
            bulk + original.encoded_len()
        );
        assert!(fixture.actor.aggregate_retained_bytes() <= limit);
        original.generation = fixture.successor.generation;
        let CarrierCommand::Frame(item) = rx.try_recv().expect("replayed terminal") else {
            panic!("expected terminal frame")
        };
        assert_eq!(Frame::decode(&item.bytes).expect("valid replay"), original);
        drop(item);
        drop(held);
        fixture.actor.drive_recovery_replay().expect("idempotent");
        assert!(rx.is_empty());
        assert_eq!(fixture.actor.aggregate_retained_bytes(), bulk);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FsWrite {
    BeforeReplay,
    DuringReplay,
}

// A 9P Tversion packet with NOTAG, msize 8192 and version 9P2000.L.
// The original send consumed the entire request credit before carrier loss.
const FS_REQUEST: &[u8] = b"\x15\0\0\0\x64\xff\xff\0\x20\0\0\x08\0\x39P2000.L";

async fn replay_abandoned_fs_request(f: &mut RecoveryFixture, peer: &StreamState) {
    let key = &f.successor;
    let input = Direction::RelayToConnector;
    let mut frame = peer
        .direction(input)
        .retained_frame(1)
        .unwrap()
        .unwrap()
        .clone();
    frame.generation = key.generation;
    let before = f.actor.aggregate_retained_bytes();
    assert!(
        f.actor
            .ensure_bulk_retained_capacity(frame.payload.len())
            .is_err()
    );
    for _ in 0..2 {
        f.actor
            .handle_carrier_message(key.clone(), Message::Binary(frame.encode().unwrap().into()))
            .await
            .expect("validated discard, including identical replay");
    }
    let state = f.actor.streams[&3].sequence.direction(input);
    assert!(state.discarding_data());
    assert_eq!(
        (state.recv_contiguous(), state.delivered_contiguous()),
        (1, 1)
    );
    assert_eq!(state.received_bytes(), FS_REQUEST.len() as u64);
    assert_eq!(state.receive_credit(), state.received_bytes());
    let snapshot = state.snapshot();
    frame.payload[0] ^= 1;
    assert!(matches!(f.actor.handle_frame(key.clone(), frame).await,
        Err(ClientError::Protocol(detail)) if detail.contains("duplicate sequence")));
    let excess = Frame::data(1, key.generation, 3, 2, 0, vec![0]);
    assert!(matches!(f.actor.handle_frame(key.clone(), excess).await,
        Err(ClientError::Protocol(detail)) if detail.contains("credit exceeded")));
    assert_eq!(
        f.actor.streams[&3].sequence.direction(input).snapshot(),
        snapshot
    );
    assert_eq!(f.actor.aggregate_retained_bytes(), before);
    let feedback = &f.actor.candidate.as_ref().unwrap().pending_controls[&3];
    assert_eq!(feedback.acknowledged, Some(1));
    assert_eq!(feedback.window_limit, None);
    assert!(f.control.is_empty(), "no second unknown outcome");
}

async fn refuse_frozen_adapter_write(f: &mut RecoveryFixture) {
    assert!(f.actor.admission.writes_frozen());
    let before = f.actor.aggregate_retained_bytes();
    let (reply, mut result) = oneshot::channel();
    f.actor
        .handle_http_request(HttpActorRequest::Write {
            stream_id: 3,
            data: vec![7; 1024],
            fin: false,
            reply,
        })
        .await
        .expect("only the refused exchange ends");
    assert_eq!(result.try_recv(), Ok(false));
    let stream = &f.actor.streams[&3];
    assert!(stream.auth.invalidated());
    assert!(stream.output.reset_queued());
    assert_eq!(stream.http.as_ref().unwrap().retained_bytes(), 0);
    assert_eq!(f.actor.aggregate_retained_bytes(), before);
    let messages = drain_control_messages(&mut f.control);
    let [ControlMessage::ResultStatus(status)] = messages.as_slice() else {
        panic!("one status for the refused adapter write")
    };
    assert_eq!(status.stream_id, 3);
    assert_eq!(status.outcome, "outcome_unknown");
    assert_eq!(status.detail.as_ref().unwrap().execution, "unknown");
}

#[tokio::test]
async fn full_frozen_sibling_allows_data_fin_replay_activation_and_delivery() {
    for len in [1024, MAX_PAYLOAD_LEN] {
        replay_with_full_sibling(len, FrameKind::Fin, None).await;
    }
}

#[tokio::test]
async fn a_retained_reset_reason_cannot_strand_the_preceding_data_replay() {
    replay_with_full_sibling(MAX_PAYLOAD_LEN, FrameKind::Reset, None).await;
}

#[tokio::test]
async fn further_reset_reasons_wait_without_consuming_the_last_replay_space() {
    let (mut actor, key, mut writer, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.config.limits.max_queue_bytes = MIN_QUEUE;
    actor.data_budget = Arc::new(QueueBudget::new(MIN_QUEUE));
    let last = 3 + M2_CARRIER_RESERVED_FRAMES as u64;
    for id in 1..=last {
        let mut stream = super::output_progress::confirmed_stream(id);
        stream.sequence = StreamState::new(id, MIN_QUEUE as u64).unwrap();
        actor.streams.insert(id, stream);
    }
    actor
        .emit_or_defer(PendingOutput {
            stream_id: 1,
            kind: FrameKind::Data,
            payload: vec![3; MAX_PAYLOAD_LEN],
            reset_reason: None,
        })
        .await
        .unwrap();
    assert_eq!(super::output_progress::drain_frames(&mut writer).len(), 1);
    let sibling = fill_sibling(&mut actor, MAX_PAYLOAD_LEN).await;
    for id in 3..=last {
        actor
            .emit_terminal(PendingOutput {
                stream_id: id,
                kind: FrameKind::Reset,
                payload: Vec::new(),
                reset_reason: Some(M2_RESET_PROTOCOL),
            })
            .await
            .unwrap();
        let frames = super::output_progress::drain_frames(&mut writer);
        if id == last {
            assert!(frames.is_empty());
            assert!(actor.streams[&id].output.reset_queued());
            assert_eq!(actor.pending_outputs.len(), sibling.len() + 1);
        } else {
            assert_eq!(frames.len(), 1);
            assert_eq!(
                (frames[0].stream_id, frames[0].kind),
                (id, FrameKind::Reset)
            );
        }
    }
    assert_eq!(
        actor.aggregate_retained_bytes() + MAX_FRAME_LEN + M2_FEEDBACK_HEADERS,
        MIN_QUEUE
    );
    actor
        .handle_frame(key.clone(), Frame::ack(1, 1, 1, 1))
        .await
        .unwrap();
    let mut resets = 0;
    // First sequencing can split a sibling DATA record, so drain until the
    // deferred RESET and every remaining prefix have left the queue.
    for _ in 0..=sibling.len() + actor.pending_outputs.len() + MAX_PAYLOAD_LEN {
        actor.progress_pending_outputs().await.unwrap();
        for frame in super::output_progress::drain_frames(&mut writer) {
            if frame.kind == FrameKind::Reset {
                assert_eq!((frame.stream_id, frame.sequence), (last, 1));
                resets += 1;
            }
            actor
                .handle_frame(
                    key.clone(),
                    Frame::ack(1, 1, frame.stream_id, frame.sequence),
                )
                .await
                .unwrap();
        }
        if actor.pending_outputs.is_empty() {
            break;
        }
    }
    assert_eq!(resets, 1);
    assert!(actor.pending_outputs.is_empty());
    assert_eq!(
        actor.aggregate_retained_bytes(),
        M2_CARRIER_RESERVED_FRAMES * size_of::<u16>()
    );
}

#[tokio::test]
async fn frozen_fs_responses_cannot_spend_replay_space_or_exceed_the_ceiling() {
    for timing in [FsWrite::BeforeReplay, FsWrite::DuringReplay] {
        replay_with_full_sibling(MAX_PAYLOAD_LEN, FrameKind::Fin, Some(timing)).await;
    }
}

#[tokio::test]
async fn candidate_writer_only_holds_back_copies_that_would_crowd_out_peer_replay() {
    for full in [false, true] {
        let (mut actor, old, mut active, control) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        actor.config.limits.max_queue_bytes = MIN_QUEUE;
        actor.config.limits.grant_timeout_ms = 5_000;
        actor.config.validate().unwrap();
        actor.data_budget = Arc::new(QueueBudget::new(MIN_QUEUE));
        let mut peers = Vec::new();
        for id in TWO_STREAM_IDS {
            let mut stream = super::output_progress::confirmed_stream(id);
            stream.sequence = StreamState::new(id, MIN_QUEUE as u64).unwrap();
            actor.streams.insert(id, stream);
            peers.push(StreamState::new(id, MIN_QUEUE as u64).unwrap());
        }
        for marker in [1, 2] {
            actor
                .emit_or_defer(PendingOutput {
                    stream_id: 1,
                    kind: FrameKind::Data,
                    payload: record(&vec![marker; MAX_PAYLOAD_LEN / 2 - M2_RECORD_HEADER_BYTES]),
                    reset_reason: None,
                })
                .await
                .unwrap();
            assert_eq!(super::output_progress::drain_frames(&mut active).len(), 1);
        }
        let lengths: &[usize] = if full { &[65_536, 65_208] } else { &[32] };
        for (index, &len) in lengths.iter().enumerate() {
            let payload = record(&vec![3; len - M2_RECORD_HEADER_BYTES]);
            peers[1]
                .send_frame(
                    Direction::RelayToConnector,
                    &Frame::data(1, old.generation, 2, index as u64 + 1, 0, payload),
                )
                .unwrap();
        }
        drop(active);
        actor.mark_carrier_closed(&old, true, true).await.unwrap();
        let mut f = after_loss(actor, old, control, &TWO_STREAM_IDS).await;
        let (candidate, mut writer) = c274_carrier(&f.successor);
        f.actor.candidate = Some(candidate);
        let _ = f.exchange(ResumeStage::Snapshot, &peers, &[]).await;
        // Both encoded copies would leave only 200 bytes for ACKs beside
        // the large peer backlog. A short peer replay needs no such delay.
        assert_eq!(pending(&f.actor), full.then_some((1, 2)));
        let mut sent = replay_frames(&mut writer);
        assert_eq!(sent.len(), if full { 1 } else { 2 });
        f.actor.drive_recovery_replay().unwrap();
        sent.extend(replay_frames(&mut writer));
        assert_eq!(pending(&f.actor), None);
        let generation = f.successor.generation;
        assert_eq!(sent, [(1, generation, 1), (1, generation, 2)]);
        assert_eq!(f.actor.aggregate_retained_bytes(), MAX_PAYLOAD_LEN);
    }
}

/// Both sides are entitled to replay after the snapshots. Retaining the
/// outgoing copy until the incoming frame is processed must not reduce the
/// input allowance. Conversely, a blocked sender must still replay after
/// the peer has used the last byte of that allowance.
#[tokio::test]
async fn simultaneous_candidate_replay_fits_both_orders_and_drains_after_ready() {
    for peer_first in [false, true] {
        let (mut actor, old, mut active, control) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        actor.config.limits.max_queue_bytes = MIN_QUEUE;
        actor.config.limits.grant_timeout_ms = 5_000;
        actor.config.validate().unwrap();
        actor.data_budget = Arc::new(QueueBudget::new(MIN_QUEUE));
        let ids = [1, 2, 3];
        let mut peers = Vec::new();
        for id in ids {
            let mut stream = super::output_progress::confirmed_stream(id);
            stream.sequence = StreamState::new(id, MIN_QUEUE as u64).unwrap();
            actor.streams.insert(id, stream);
            peers.push(StreamState::new(id, MIN_QUEUE as u64).unwrap());
        }
        let input = Direction::RelayToConnector;
        let output = Direction::ConnectorToRelay;
        let outbound = record(&vec![1; MAX_PAYLOAD_LEN - M2_RECORD_HEADER_BYTES]);
        let sibling = record(&vec![2; MAX_PAYLOAD_LEN - M2_RECORD_HEADER_BYTES]);
        let incoming = record(&vec![3; 65_208 - M2_RECORD_HEADER_BYTES]);
        actor
            .emit_or_defer(PendingOutput {
                stream_id: 1,
                kind: FrameKind::Data,
                payload: outbound.clone(),
                reset_reason: None,
            })
            .await
            .unwrap();
        assert_eq!(super::output_progress::drain_frames(&mut active).len(), 1);
        let mut replay = Frame::data(1, old.generation, 3, 1, 0, incoming.clone());
        peers[2].send_frame(input, &replay).unwrap();
        drop(active);
        actor.mark_carrier_closed(&old, true, true).await.unwrap();
        let mut f = after_loss(actor, old, control, &ids).await;
        f.actor
            .emit_or_defer(PendingOutput {
                stream_id: 2,
                kind: FrameKind::Data,
                payload: sibling.clone(),
                reset_reason: None,
            })
            .await
            .unwrap();
        assert_eq!(f.actor.aggregate_retained_bytes(), 131_072);
        let (candidate, mut writer) = c274_carrier(&f.successor);
        let tx = candidate.tx.clone();
        let held = peer_first.then(|| tx.try_reserve_many(tx.max_capacity()).unwrap());
        f.actor.candidate = Some(candidate);
        let replies = f.exchange(ResumeStage::Snapshot, &peers, &[]).await;
        let generation = f.successor.generation;
        replay.generation = generation;
        assert_eq!(pending(&f.actor), peer_first.then_some((1, 1)));
        if !peer_first {
            assert_eq!(f.actor.aggregate_retained_bytes(), 196_672);
            assert!(
                f.actor
                    .ensure_bulk_retained_capacity(incoming.len())
                    .is_err()
            );
        }
        f.actor
            .handle_carrier_message(
                f.successor.clone(),
                Message::Binary(replay.encode().unwrap().into()),
            )
            .await
            .expect("simultaneous incoming replay");
        assert!(f.actor.admission.writes_frozen());
        assert_eq!(f.actor.retained_without_writer(), 196_280);
        assert!(!f.actor.inbound_frame_fits(&f.successor, &replay));
        assert_eq!(f.actor.pending_outputs.len(), 2);
        drop(held);
        f.actor.drive_recovery_replay().unwrap();
        assert_eq!(pending(&f.actor), None);
        assert_eq!(f.actor.aggregate_retained_bytes(), 196_280 + MAX_FRAME_LEN);
        f.actor
            .flush_pending_carrier_controls_for_key(&f.successor)
            .unwrap();
        assert!(f.actor.aggregate_retained_bytes() <= MIN_QUEUE);
        let sent = super::output_progress::drain_frames(&mut writer);
        assert_eq!(
            sent,
            [
                Frame::data(1, generation, 1, 1, 0, outbound),
                Frame::ack(1, generation, 3, 1),
                Frame::window_update(1, generation, 3, (MIN_QUEUE + incoming.len()) as u64),
            ]
        );
        for frame in &sent {
            let peer = &mut peers[frame.stream_id as usize - 1];
            peer.receive_frame(output, frame).unwrap();
            if frame.kind == FrameKind::Data {
                peer.mark_delivered(output, frame.sequence).unwrap();
            }
        }
        f.actor
            .handle_frame(f.successor.clone(), Frame::ack(1, generation, 1, 1))
            .await
            .unwrap();
        let _ = f.exchange(ResumeStage::Ready, &peers, &replies).await;
        assert!(f.actor.recovery.is_none());
        assert_eq!(f.actor.active.key, f.successor);
        let mut delivered = Vec::new();
        for _ in 0..4 {
            assert!(f.actor.aggregate_retained_bytes() <= MIN_QUEUE);
            for frame in super::output_progress::drain_frames(&mut writer) {
                if matches!(frame.kind, FrameKind::WindowUpdate | FrameKind::Ack) {
                    continue;
                }
                assert_eq!(
                    (frame.kind, frame.generation, frame.sequence),
                    (FrameKind::Data, generation, 1)
                );
                f.actor
                    .handle_frame(
                        f.successor.clone(),
                        Frame::ack(1, generation, frame.stream_id, frame.sequence),
                    )
                    .await
                    .unwrap();
                delivered.push((frame.stream_id, frame.payload));
            }
            f.actor.progress_pending_outputs().await.unwrap();
        }
        assert_eq!(delivered, [(2, sibling), (3, incoming)]);
        assert!(f.actor.pending_outputs.is_empty());
        assert_eq!(f.actor.aggregate_retained_bytes(), 0);
    }
}

/// No older replay exists. A credit-stalled sibling holds the bytes
/// instead, so the first echo may borrow space for its encoded copy.
/// Neither that prefix nor its suffix may crowd out one peer replay.
#[tokio::test]
async fn first_echo_prefix_preserves_peer_replay_before_and_after_writer_release() {
    let low = critical_reserved_bytes(MIN_QUEUE) - tunnel_protocol::HEADER_LEN - M2_FEEDBACK_BYTES;
    for (sibling_len, release) in [low, low + 1, MAX_PAYLOAD_LEN - 1]
        .into_iter()
        .flat_map(|len| [(len, false), (len, true)])
    {
        let (mut actor, old, mut active, control) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        actor.config.limits.max_queue_bytes = MIN_QUEUE;
        actor.config.limits.grant_timeout_ms = 5_000;
        actor.config.validate().unwrap();
        actor.data_budget = Arc::new(QueueBudget::new(MIN_QUEUE));
        let ids = [1, 2, 3];
        let mut peers = Vec::new();
        for id in ids {
            let mut stream = super::output_progress::confirmed_stream(id);
            let credit = if id == 1 { 0 } else { MIN_QUEUE as u64 };
            stream.sequence = StreamState::with_credits(id, credit, MIN_QUEUE as u64).unwrap();
            if id == 2 {
                stream.device_canary = Some("!".into());
            }
            actor.streams.insert(id, stream);
            peers.push(StreamState::with_credits(id, MIN_QUEUE as u64, credit).unwrap());
        }
        let input = Direction::RelayToConnector;
        let output = Direction::ConnectorToRelay;
        let sibling = record(&vec![1; sibling_len - M2_RECORD_HEADER_BYTES]);
        actor
            .emit_or_defer(PendingOutput {
                stream_id: 1,
                kind: FrameKind::Data,
                payload: sibling.clone(),
                reset_reason: None,
            })
            .await
            .unwrap();
        assert_eq!(actor.streams.totals().replay_bytes, 0);
        let body = vec![2; MAX_PAYLOAD_LEN - M2_RECORD_HEADER_BYTES];
        let expected = record(&[b"!".as_slice(), &body].concat());
        let first = Frame::data(1, old.generation, 2, 1, 0, record(&body));
        let mut missing = Frame::data(
            1,
            old.generation,
            3,
            1,
            0,
            record(&vec![3; MAX_PAYLOAD_LEN - M2_RECORD_HEADER_BYTES]),
        );
        peers[1].send_frame(input, &first).unwrap();
        peers[2].send_frame(input, &missing).unwrap();
        actor.handle_frame(old.clone(), first).await.unwrap();
        actor.progress_pending_outputs().await.unwrap();
        let retained = sibling_len + expected.len();
        let prefix = MIN_QUEUE
            - retained
            - MAX_PAYLOAD_LEN
            - tunnel_protocol::HEADER_LEN
            - M2_FEEDBACK_BYTES;
        assert_eq!(actor.retained_without_writer(), retained);
        assert_eq!(actor.streams.totals().replay_bytes, prefix);
        assert_eq!(
            retained + MAX_PAYLOAD_LEN + actor.bulk_headroom(),
            MIN_QUEUE
        );
        if release {
            // The writer dropped its copy but no peer received the DATA.
            // A newly writable slot must not let a tiny suffix raise the
            // immutable reserve above the remaining peer allowance.
            let lost = super::output_progress::drain_frames(&mut active);
            assert_eq!(
                lost,
                [Frame::data(
                    1,
                    old.generation,
                    2,
                    1,
                    1,
                    expected[..prefix].to_vec()
                )]
            );
            assert_eq!(
                actor.progress_pending_outputs().await.unwrap(),
                WriterWait::Idle
            );
            assert!(active.is_empty());
            assert_eq!(actor.streams.totals().replay_bytes, prefix);
        }
        drop(active);
        actor.mark_carrier_closed(&old, true, true).await.unwrap();
        let mut f = after_loss(actor, old, control, &ids).await;
        let (candidate, mut writer) = c274_carrier(&f.successor);
        f.actor.candidate = Some(candidate);
        let snapshots = f.exchange(ResumeStage::Snapshot, &peers, &[]).await;
        let generation = f.successor.generation;
        missing.generation = generation;
        assert_eq!(f.actor.missing_peer_replay_bytes(), MAX_PAYLOAD_LEN);
        f.actor
            .handle_frame(f.successor.clone(), missing.clone())
            .await
            .expect("peer replay fits beside the first immutable DATA");
        f.actor
            .flush_pending_carrier_controls_for_key(&f.successor)
            .unwrap();
        assert!(f.actor.aggregate_retained_bytes() <= MIN_QUEUE);
        let mut delivered = [Vec::new(), Vec::new(), Vec::new()];
        for frame in super::output_progress::drain_frames(&mut writer) {
            let idx = frame.stream_id as usize - 1;
            peers[idx].receive_frame(output, &frame).unwrap();
            if frame.kind == FrameKind::Data {
                assert_eq!((frame.stream_id, frame.sequence), (2, 1));
                peers[idx].mark_delivered(output, frame.sequence).unwrap();
                delivered[idx].extend_from_slice(&frame.payload);
            }
        }
        assert_eq!(delivered[1], expected[..prefix]);
        f.actor
            .handle_frame(f.successor.clone(), Frame::ack(1, generation, 2, 1))
            .await
            .unwrap();
        let _ = f.exchange(ResumeStage::Ready, &peers, &snapshots).await;
        assert!(f.actor.recovery.is_none());
        assert_eq!(f.actor.active.key, f.successor);
        for turn in 0..16 {
            if turn == 8 {
                assert!(delivered[0].is_empty());
                assert_eq!(delivered[1].len(), expected.len());
                assert_eq!(delivered[2].len(), MAX_PAYLOAD_LEN);
                assert_eq!(f.actor.aggregate_retained_bytes(), sibling_len);
                let grant = Frame::window_update(1, generation, 1, sibling_len as u64);
                peers[0].send_frame(input, &grant).unwrap();
                f.actor
                    .handle_frame(f.successor.clone(), grant)
                    .await
                    .unwrap();
            }
            f.actor.progress_pending_outputs().await.unwrap();
            assert!(f.actor.aggregate_retained_bytes() <= MIN_QUEUE);
            for frame in super::output_progress::drain_frames(&mut writer) {
                let idx = frame.stream_id as usize - 1;
                peers[idx].receive_frame(output, &frame).unwrap();
                if frame.kind == FrameKind::Data {
                    peers[idx].mark_delivered(output, frame.sequence).unwrap();
                    delivered[idx].extend_from_slice(&frame.payload);
                    f.actor
                        .handle_frame(
                            f.successor.clone(),
                            Frame::ack(1, generation, frame.stream_id, frame.sequence),
                        )
                        .await
                        .unwrap();
                }
            }
        }
        assert_eq!(delivered, [sibling, expected, missing.payload]);
        assert!(f.actor.pending_outputs.is_empty());
        assert_eq!(f.actor.aggregate_retained_bytes(), 0);
    }
}

/// A confirmation and an adapter response can cross the owner's loss
/// notice. Keep the input unchanged until the peer snapshot is known.
/// A parked response that fits beside the actual replay must survive.
#[tokio::test]
async fn pre_snapshot_confirmation_waits_and_a_fitting_write_survives() {
    let (mut actor, old, active, control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.config.limits.max_queue_bytes = MIN_QUEUE;
    actor.config.limits.grant_timeout_ms = 5_000;
    actor.config.validate().unwrap();
    actor.data_budget = Arc::new(QueueBudget::new(MIN_QUEUE));
    let mut echo = test_stream();
    echo.device_canary = Some("!".into());
    echo.sequence = StreamState::new(1, MIN_QUEUE as u64).unwrap();
    actor.streams.insert(1, echo);
    let mut adapter = super::output_progress::confirmed_stream(2);
    adapter.sequence = StreamState::new(2, MIN_QUEUE as u64).unwrap();
    adapter.operation = FS_STREAM_OPERATION.to_owned();
    adapter.http = Some(DeviceHttpState::new(
        tunnel_http_bridge::reset_signal_pair().0,
        MIN_QUEUE as u64,
        tunnel_http_bridge::PauseController::new(false),
        None,
    ));
    actor.streams.insert(2, adapter);
    let mut peers = [
        StreamState::new(1, MIN_QUEUE as u64).unwrap(),
        StreamState::new(2, MIN_QUEUE as u64).unwrap(),
    ];
    let input = Direction::RelayToConnector;
    let first = Frame::data(1, old.generation, 1, 1, 0, record(b"first"));
    let mut later = Frame::data(1, old.generation, 1, 2, 0, record(b"later"));
    peers[0].send_frame(input, &first).unwrap();
    peers[0].send_frame(input, &later).unwrap();
    actor
        .handle_frame(old.clone(), first.clone())
        .await
        .unwrap();
    drop(active);
    actor.mark_carrier_closed(&old, true, true).await.unwrap();
    actor
        .streams
        .get_mut(&1)
        .unwrap()
        .auth
        .transition(AuthEvent::Confirm)
        .unwrap();
    actor.dispatch_buffered_inputs(1, false).await.unwrap();
    assert_eq!(actor.streams[&1].pending_bytes, first.payload.len());
    assert_eq!(actor.pending_echo_growth, Some(1));
    assert_eq!(
        actor.progress_pending_outputs().await.unwrap(),
        WriterWait::Idle
    );
    let mut f = after_loss(actor, old, control, &[1, 2]).await;
    let (reply, mut result) = oneshot::channel();
    f.actor
        .handle_http_request(HttpActorRequest::Write {
            stream_id: 2,
            data: vec![7; 1024],
            fin: false,
            reply,
        })
        .await
        .unwrap();
    assert_eq!(
        f.actor.progress_pending_outputs().await.unwrap(),
        WriterWait::Idle
    );
    assert!(f.actor.pending_outputs.is_empty());
    assert_eq!(
        f.actor.retained_without_writer(),
        first.payload.len() + 1024
    );
    let (candidate, mut writer) = c274_carrier(&f.successor);
    f.actor.candidate = Some(candidate);
    let snapshots = f.exchange(ResumeStage::Snapshot, &peers, &[]).await;
    assert_eq!(f.actor.missing_peer_replay_bytes(), later.payload.len());
    assert!(matches!(
        result.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    later.generation = f.successor.generation;
    f.actor
        .handle_frame(f.successor.clone(), later)
        .await
        .unwrap();
    let _ = f.exchange(ResumeStage::Ready, &peers, &snapshots).await;
    assert!(f.actor.recovery.is_none());
    assert_eq!(result.try_recv(), Ok(true));
    let mut response = Vec::new();
    let mut writes = 0;
    for frame in super::output_progress::drain_frames(&mut writer) {
        if frame.kind != FrameKind::Data {
            continue;
        }
        match frame.stream_id {
            1 => response.extend_from_slice(&frame.payload),
            2 => {
                assert_eq!(frame.payload, vec![7; 1024]);
                writes += 1;
            }
            _ => panic!("unknown stream"),
        }
        f.actor
            .handle_frame(
                f.successor.clone(),
                Frame::ack(1, f.successor.generation, frame.stream_id, frame.sequence),
            )
            .await
            .unwrap();
    }
    assert_eq!(response, [record(b"!first"), record(b"!later")].concat());
    assert_eq!(writes, 1);
    assert_eq!(f.actor.aggregate_retained_bytes(), 0);
}

/// Sweep every single-byte split of the 328-byte transition from the
/// 64 KiB floor to the full replay reserve. Include the exact admission
/// edge for each canary size, and verify both sides of the floor.
#[test]
fn projected_replay_headroom_covers_every_boundary_split() {
    let (mut actor, _, _active, _control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.config.limits.max_queue_bytes = MIN_QUEUE;
    actor.config.limits.grant_timeout_ms = 5_000;
    actor.config.validate().unwrap();
    actor.data_budget = Arc::new(QueueBudget::new(MIN_QUEUE));
    let floor = critical_reserved_bytes(MIN_QUEUE);
    let overhead = tunnel_protocol::HEADER_LEN + M2_FEEDBACK_BYTES;
    let max_copy = MAX_PAYLOAD_LEN + overhead;
    let first_limit = MIN_QUEUE - max_copy - MAX_FRAME_LEN - MAX_PAYLOAD_LEN;
    let low = floor - overhead;
    let mut splits = 0;
    for prior in (first_limit - M2_MAX_CANARY_BYTES - 1)..=MAX_PAYLOAD_LEN {
        let mut stream = super::output_progress::confirmed_stream(1);
        let frame = Frame::data(1, 1, 1, 1, 0, vec![7; prior]);
        stream
            .sequence
            .send_owned_frame(Direction::ConnectorToRelay, frame)
            .unwrap();
        actor.streams.insert(1, stream);
        assert_eq!(actor.retained_without_writer(), prior);
        assert_eq!(actor.bulk_headroom(), floor.max(prior + overhead));
        let to_floor = low.saturating_sub(prior);
        let to_max = MAX_PAYLOAD_LEN - prior;
        for added in [
            0,
            1,
            2,
            to_floor.saturating_sub(1),
            to_floor,
            to_floor + 1,
            to_max.saturating_sub(1),
            to_max,
            to_max + 1,
            MAX_PAYLOAD_LEN,
        ] {
            let expected = (prior + added + overhead).clamp(floor, max_copy);
            assert_eq!(
                actor.bulk_headroom_after(added),
                expected,
                "prior={prior} added={added}"
            );
        }
        for growth in [1, 2, M2_MAX_CANARY_BYTES] {
            let fits = actor
                .ensure_retained_capacity_leaving(
                    MAX_PAYLOAD_LEN + growth,
                    actor.echo_growth_reserve(),
                )
                .is_ok();
            assert_eq!(
                fits,
                prior + growth <= first_limit,
                "prior={prior} growth={growth}"
            );
            if fits {
                // Even if the full writer copy is lost, one maximum
                // peer replay must still fit beside the new local replay.
                let after = prior + MAX_PAYLOAD_LEN + growth;
                assert!(after + MAX_PAYLOAD_LEN + max_copy <= MIN_QUEUE);
            }
        }
        if prior >= low {
            let peer_len = MIN_QUEUE - max_copy - MAX_PAYLOAD_LEN - prior;
            assert!((low..=MAX_PAYLOAD_LEN).contains(&peer_len));
            assert_eq!(
                actor.retained_without_writer() + MAX_PAYLOAD_LEN + peer_len + max_copy,
                MIN_QUEUE
            );
            splits += 1;
        }
    }
    assert_eq!(splits, overhead + 1);
}

/// The writer cannot run yet. A canary and a late adapter response
/// each appear to fit if the ledger ignores the second peer replay.
#[tokio::test]
async fn missing_candidate_replay_precedes_canary_growth_and_adapter_parking() {
    #[derive(Clone, Copy)]
    enum Arrival {
        DuringReplay,
        BeforeSnapshot,
        ConfirmationFirst,
        HealthyAck,
        FailureAnnounced,
        WriterClosed,
    }
    let arrivals = [
        (None, Arrival::DuringReplay),
        (None, Arrival::ConfirmationFirst),
        (None, Arrival::HealthyAck),
        (None, Arrival::FailureAnnounced),
        (None, Arrival::WriterClosed),
        (Some(HTTP_FORWARD_OPERATION), Arrival::DuringReplay),
        (Some(FS_STREAM_OPERATION), Arrival::DuringReplay),
        (Some(HTTP_FORWARD_OPERATION), Arrival::BeforeSnapshot),
        (Some(FS_STREAM_OPERATION), Arrival::BeforeSnapshot),
    ];
    // Swapping the two payloads preserves their sum but changes the
    // headroom a later maximum-sized response would take. Exercise both
    // endpoints, their immediate neighbours and the symmetric split.
    let pair = MIN_QUEUE - MAX_FRAME_LEN - M2_FEEDBACK_BYTES - MAX_PAYLOAD_LEN;
    let low = pair - MAX_PAYLOAD_LEN;
    let sizes = [low, low + 1, pair / 2, MAX_PAYLOAD_LEN - 1, MAX_PAYLOAD_LEN];
    for (operation, arrival, outbound_len) in arrivals
        .into_iter()
        .flat_map(|(operation, arrival)| sizes.map(|len| (operation, arrival, len)))
    {
        let peer_len = pair - outbound_len;
        let early = matches!(arrival, Arrival::BeforeSnapshot);
        let failure_first = matches!(arrival, Arrival::FailureAnnounced | Arrival::WriterClosed);
        let crossing =
            failure_first || matches!(arrival, Arrival::ConfirmationFirst | Arrival::HealthyAck);
        let (mut actor, old, mut active, control) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        actor.config.limits.max_queue_bytes = MIN_QUEUE;
        actor.config.limits.grant_timeout_ms = 5_000;
        actor.config.validate().unwrap();
        actor.data_budget = Arc::new(QueueBudget::new(MIN_QUEUE));
        let ids: &[u64] = if operation.is_some() {
            &[1, 2, 3, 4]
        } else {
            &[1, 2, 3]
        };
        let last = *ids.last().unwrap();
        let input = Direction::RelayToConnector;
        let output = Direction::ConnectorToRelay;
        let mut peers = Vec::new();
        for &id in ids {
            let mut stream = if crossing && id == 2 {
                test_stream()
            } else {
                super::output_progress::confirmed_stream(id)
            };
            stream.sequence = StreamState::new(id, MIN_QUEUE as u64).unwrap();
            if id == 2 {
                stream.device_canary = Some("!".into());
            }
            if id == 3
                && let Some(adapter) = operation
            {
                stream.operation = adapter.to_owned();
                stream.http = Some(DeviceHttpState::new(
                    tunnel_http_bridge::reset_signal_pair().0,
                    MIN_QUEUE as u64,
                    tunnel_http_bridge::PauseController::new(false),
                    None,
                ));
            }
            actor.streams.insert(id, stream);
            peers.push(StreamState::new(id, MIN_QUEUE as u64).unwrap());
        }
        let outbound = record(&vec![1; outbound_len - M2_RECORD_HEADER_BYTES]);
        actor
            .emit_or_defer(PendingOutput {
                stream_id: 1,
                kind: FrameKind::Data,
                payload: outbound.clone(),
                reset_reason: None,
            })
            .await
            .unwrap();
        assert_eq!(super::output_progress::drain_frames(&mut active).len(), 1);
        let body = vec![2; MAX_PAYLOAD_LEN - M2_RECORD_HEADER_BYTES];
        let mut first = Frame::data(1, old.generation, 2, 1, 0, record(&body));
        let mut second = Frame::data(
            1,
            old.generation,
            last,
            1,
            0,
            record(&vec![3; peer_len - M2_RECORD_HEADER_BYTES]),
        );
        peers[1].send_frame(input, &first).unwrap();
        peers[last as usize - 1].send_frame(input, &second).unwrap();
        let mut active = Some(active);
        if crossing {
            // DATA arrived under the original grant challenge. Confirmation
            // and the writer's failure announcement can arrive in either
            // order before the actor processes the ordered failure event.
            actor
                .handle_frame(old.clone(), first.clone())
                .await
                .unwrap();
            assert_eq!(actor.streams[&2].pending_bytes, MAX_PAYLOAD_LEN);
            if failure_first {
                actor
                    .active
                    .writer_failure_announced
                    .store(true, Ordering::Release);
            }
            if matches!(arrival, Arrival::WriterClosed) {
                drop(active.take());
            }
            actor
                .handle_authorization_confirmed(AuthorizationConfirmed::new(
                    "confirm-crossing-writer-loss",
                    "challenge",
                    "session",
                    1,
                    2,
                    "challenge",
                    "nonce",
                    "permission",
                    1,
                    5000,
                ))
                .await
                .unwrap();
            assert!(actor.streams[&2].auth.is_current());
            assert_eq!(
                actor.progress_pending_outputs().await.unwrap(),
                WriterWait::Idle
            );
            assert!(actor.pending_outputs.is_empty());
            assert_eq!(actor.pending_echo_growth, Some(1));
            assert_eq!(
                actor.retained_without_writer(),
                outbound_len + MAX_PAYLOAD_LEN
            );
            assert_eq!(actor.streams[&2].pending_bytes, MAX_PAYLOAD_LEN);
            if matches!(arrival, Arrival::HealthyAck) {
                // A healthy carrier needs only the older ACK. No extra
                // window update or maintenance tick should be required.
                actor
                    .handle_frame(old.clone(), Frame::ack(1, old.generation, 1, 1))
                    .await
                    .unwrap();
                actor.progress_pending_outputs().await.unwrap();
                let mut reflected = Vec::new();
                for frame in super::output_progress::drain_frames(active.as_mut().unwrap()) {
                    if frame.kind != FrameKind::Data {
                        continue;
                    }
                    assert_eq!(frame.stream_id, 2);
                    peers[1].receive_frame(output, &frame).unwrap();
                    peers[1].mark_delivered(output, frame.sequence).unwrap();
                    reflected.extend_from_slice(&frame.payload);
                    actor
                        .handle_frame(
                            old.clone(),
                            Frame::ack(1, old.generation, 2, frame.sequence),
                        )
                        .await
                        .unwrap();
                }
                assert_eq!(reflected.len(), first.payload.len() + 1);
                assert_eq!(reflected, record(&[b"!".as_slice(), &body].concat()));
                assert_eq!(actor.pending_echo_growth, None);
                assert_eq!(actor.aggregate_retained_bytes(), 0);
                continue;
            }
            if matches!(arrival, Arrival::ConfirmationFirst) {
                actor
                    .active
                    .writer_failure_announced
                    .store(true, Ordering::Release);
            }
        }
        drop(active);
        actor.mark_carrier_closed(&old, true, true).await.unwrap();
        let mut f = after_loss(actor, old, control, ids).await;
        let (candidate, mut writer) = c274_carrier(&f.successor);
        let tx = candidate.tx.clone();
        let held = tx.try_reserve_many(tx.max_capacity()).unwrap();
        f.actor.candidate = Some(candidate);
        // A late adapter write can park before either peer snapshot
        // arrives. Its reply and any following FIN are still outstanding.
        let mut waiting = Vec::new();
        if early {
            let (write, written) = oneshot::channel();
            let (finish, finished) = oneshot::channel();
            for request in [
                HttpActorRequest::Write {
                    stream_id: 3,
                    data: vec![7; 1024],
                    fin: false,
                    reply: write,
                },
                HttpActorRequest::Finish {
                    stream_id: 3,
                    reply: finish,
                },
            ] {
                f.actor.handle_http_request(request).await.unwrap();
            }
            waiting = vec![written, finished];
            assert!(
                waiting
                    .iter_mut()
                    .all(|rx| matches!(rx.try_recv(), Err(oneshot::error::TryRecvError::Empty)))
            );
            assert_eq!(f.actor.retained_without_writer(), outbound_len + 1024);
        }
        let messages = f
            .exchange_messages(ResumeStage::Snapshot, &peers, &[])
            .await;
        let replies = resumed_messages(&messages, ResumeStage::Snapshot);
        assert_eq!(replies.len(), 2);
        if early {
            assert_eq!(f.actor.retained_without_writer(), outbound_len);
            for mut rx in waiting {
                assert_eq!(rx.try_recv(), Ok(false));
            }
            let statuses = messages
                .iter()
                .filter_map(|m| match m {
                    ControlMessage::ResultStatus(status) => Some(status),
                    _ => None,
                })
                .collect::<Vec<_>>();
            let [status] = statuses.as_slice() else {
                panic!("one unambiguous report for the interrupted write")
            };
            assert_eq!(status.stream_id, 3);
            assert_eq!(status.outcome, "outcome_unknown");
            assert_eq!(status.detail.as_ref().unwrap().execution, "unknown");
            assert!(f.actor.streams[&3].output.reset_queued());
        }
        let generation = f.successor.generation;
        first.generation = generation;
        second.generation = generation;
        assert_eq!(pending(&f.actor), Some((1, 1)));
        assert_eq!(
            f.actor.missing_peer_replay_bytes(),
            if crossing {
                peer_len
            } else {
                MAX_PAYLOAD_LEN + peer_len
            }
        );
        // An identical repeat must not spend the reservation twice.
        for _ in 0..2 {
            f.actor
                .handle_frame(f.successor.clone(), first.clone())
                .await
                .unwrap();
            assert_eq!(
                f.actor.retained_without_writer(),
                outbound_len + MAX_PAYLOAD_LEN
            );
            assert_eq!(f.actor.missing_peer_replay_bytes(), peer_len);
            assert_eq!(f.actor.streams[&2].pending_bytes, MAX_PAYLOAD_LEN);
            assert_eq!(f.actor.pending_echo_growth, Some(1));
            assert_eq!(
                f.actor.progress_pending_outputs().await.unwrap(),
                WriterWait::Idle
            );
        }
        // A smaller immutable replay leaves exactly this much space
        // for plain bytes. A canary can create a larger replay, so its
        // preflight must evaluate the projected reserve instead.
        let unused = MAX_PAYLOAD_LEN - outbound_len;
        assert!(f.actor.ensure_bulk_retained_capacity(unused).is_ok());
        assert!(f.actor.ensure_bulk_retained_capacity(unused + 1).is_err());
        assert!(
            f.actor
                .ensure_retained_capacity_leaving(1, f.actor.echo_growth_reserve())
                .is_err()
        );
        if operation.is_some() && !early {
            refuse_frozen_adapter_write(&mut f).await;
        }
        f.actor
            .handle_frame(f.successor.clone(), second.clone())
            .await
            .expect("reserved peer replay fits");
        assert_eq!(f.actor.missing_peer_replay_bytes(), 0);
        assert_eq!(f.actor.retained_without_writer(), pair + MAX_PAYLOAD_LEN);
        assert_eq!(f.actor.streams[&2].pending_bytes, MAX_PAYLOAD_LEN);
        assert!(writer.is_empty());
        drop(held);
        f.actor.drive_recovery_replay().unwrap();
        assert_eq!(pending(&f.actor), None);
        f.actor
            .flush_pending_carrier_controls_for_key(&f.successor)
            .unwrap();
        assert!(f.actor.aggregate_retained_bytes() <= MIN_QUEUE);
        let replay = super::output_progress::drain_frames(&mut writer);
        assert_eq!(replay[0], Frame::data(1, generation, 1, 1, 0, outbound));
        if crossing {
            // The first DATA can now be a duplicate whose window update
            // still belongs to the old carrier. Never repeat the replay.
            assert_eq!(
                replay.iter().filter(|f| f.kind == FrameKind::Data).count(),
                1
            );
        } else {
            assert_eq!(replay.len(), 5);
        }
        for frame in &replay {
            let peer = &mut peers[frame.stream_id as usize - 1];
            peer.receive_frame(output, frame).unwrap();
            if frame.kind == FrameKind::Data {
                peer.mark_delivered(output, frame.sequence).unwrap();
            }
        }
        f.actor
            .handle_frame(f.successor.clone(), Frame::ack(1, generation, 1, 1))
            .await
            .unwrap();
        let _ = f.exchange(ResumeStage::Ready, &peers, &replies).await;
        assert!(f.actor.recovery.is_none());
        assert_eq!(f.actor.active.key, f.successor);
        let mut expanded = Vec::new();
        let mut ordinary = Vec::new();
        let mut resets = 0;
        for _ in 0..6 {
            assert!(f.actor.aggregate_retained_bytes() <= MIN_QUEUE);
            for frame in super::output_progress::drain_frames(&mut writer) {
                if matches!(frame.kind, FrameKind::WindowUpdate | FrameKind::Ack) {
                    continue;
                }
                let peer = &mut peers[frame.stream_id as usize - 1];
                peer.receive_frame(output, &frame).unwrap();
                peer.mark_delivered(output, frame.sequence).unwrap();
                match (frame.stream_id, frame.kind) {
                    (2, FrameKind::Data) => expanded.extend_from_slice(&frame.payload),
                    (id, FrameKind::Data) if id == last => {
                        ordinary.extend_from_slice(&frame.payload)
                    }
                    (3, FrameKind::Reset) if operation.is_some() => resets += 1,
                    other => panic!("unexpected successor output {other:?}"),
                }
                f.actor
                    .handle_frame(
                        f.successor.clone(),
                        Frame::ack(1, generation, frame.stream_id, frame.sequence),
                    )
                    .await
                    .unwrap();
            }
            f.actor.progress_pending_outputs().await.unwrap();
        }
        assert_eq!(expanded, record(&[b"!".as_slice(), &body].concat()));
        assert_eq!(ordinary, second.payload);
        assert_eq!(resets, usize::from(operation.is_some()));
        assert!(f.control.is_empty());
        assert!(f.actor.pending_outputs.is_empty());
        assert_eq!(f.actor.aggregate_retained_bytes(), 0);
    }
}

/// Replay with free writer slots but no bulk bytes. READY must activate
/// the same candidate and its sibling's retained records must then leave
/// in order even if the replay ACK freed only a small one.
async fn replay_with_full_sibling(len: usize, terminal: FrameKind, fs: Option<FsWrite>) {
    let (mut actor, old, mut active, control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
    actor.config.limits.max_queue_bytes = MIN_QUEUE;
    actor.config.limits.grant_timeout_ms = 5_000;
    actor.config.validate().expect("minimum queue profile");
    actor.data_budget = Arc::new(QueueBudget::new(MIN_QUEUE));
    let ids: &[u64] = if fs.is_some() {
        &[1, 2, 3]
    } else {
        &TWO_STREAM_IDS
    };
    let mut peers: Vec<_> = ids
        .iter()
        .map(|&id| {
            let mut stream = super::output_progress::confirmed_stream(id);
            stream.sequence = StreamState::new(id, MIN_QUEUE as u64).expect("stream");
            if id == 3 {
                stream.sequence =
                    StreamState::with_credits(id, MIN_QUEUE as u64, FS_REQUEST.len() as u64)
                        .unwrap();
                stream.operation = FS_STREAM_OPERATION.to_owned();
                stream.http = Some(DeviceHttpState::new(
                    tunnel_http_bridge::reset_signal_pair().0,
                    MIN_QUEUE as u64,
                    tunnel_http_bridge::PauseController::new(false),
                    None,
                ));
            }
            actor.streams.insert(id, stream);
            if id == 3 {
                let mut peer =
                    StreamState::with_credits(id, FS_REQUEST.len() as u64, MIN_QUEUE as u64)
                        .unwrap();
                peer.send_frame(
                    Direction::RelayToConnector,
                    &Frame::data(1, old.generation, id, 1, 0, FS_REQUEST.to_vec()),
                )
                .unwrap();
                peer
            } else {
                StreamState::new(id, MIN_QUEUE as u64).expect("peer stream")
            }
        })
        .collect();
    actor
        .emit_or_defer(PendingOutput {
            stream_id: 1,
            kind: FrameKind::Data,
            payload: record(&vec![3; len - M2_RECORD_HEADER_BYTES]),
            reset_reason: None,
        })
        .await
        .expect("DATA");
    let mut expected = super::output_progress::drain_frames(&mut active);
    let before_loss = if terminal == FrameKind::Reset {
        // The first copy has drained. The two sibling outputs cannot
        // fit their own copies and defer before the RESET is sequenced.
        let records = fill_sibling(&mut actor, len).await;
        assert_eq!(
            records.iter().map(Vec::len).collect::<Vec<_>>(),
            [65_536, 65_208]
        );
        assert_eq!(actor.aggregate_retained_bytes(), 196_280);
        Some(records)
    } else {
        None
    };
    actor
        .emit_terminal(PendingOutput {
            stream_id: 1,
            kind: terminal,
            payload: Vec::new(),
            reset_reason: (terminal == FrameKind::Reset).then_some(M2_RESET_PROTOCOL),
        })
        .await
        .expect("sequence terminal");
    expected.extend(super::output_progress::drain_frames(&mut active));
    assert_eq!(expected.len(), 2);
    assert_eq!(
        (expected[0].kind, expected[1].kind),
        (FrameKind::Data, terminal)
    );
    if terminal == FrameKind::Reset {
        assert_eq!(actor.aggregate_retained_bytes(), 196_282);
    }
    drop(active);
    actor
        .mark_carrier_closed(&old, true, true)
        .await
        .expect("lost before ACK");
    let mut f = after_loss(actor, old, control, ids).await;
    let sibling = match before_loss {
        Some(records) => records,
        None => fill_sibling(&mut f.actor, len).await,
    };
    if fs == Some(FsWrite::BeforeReplay) {
        refuse_frozen_adapter_write(&mut f).await;
    }
    let (candidate, mut writer) = c274_carrier(&f.successor);
    f.actor.candidate = Some(candidate);
    let generation = f.successor.generation;
    let output = Direction::ConnectorToRelay;
    let mut replies: Vec<Resumed> = Vec::new();
    for stage in [ResumeStage::Snapshot, ResumeStage::Ready] {
        replies = f.exchange(stage, &peers, &replies).await;
        assert!(f.actor.aggregate_retained_bytes() <= MIN_QUEUE);
        if stage == ResumeStage::Snapshot {
            assert_eq!(pending(&f.actor), None);
            assert_eq!(f.actor.rotation.phase(), RotationPhase::Recovering);
            assert!(f.actor.admission.writes_frozen());
            for frame in &mut expected {
                frame.generation = generation;
            }
            if fs == Some(FsWrite::DuringReplay) {
                assert!(f.actor.aggregate_retained_bytes() + 1024 > MIN_QUEUE);
                refuse_frozen_adapter_write(&mut f).await;
            }
            if len == MAX_PAYLOAD_LEN {
                // The terminal consumed one feedback slot. The remaining
                // three ACKs must fit, but a fourth would exceed the
                // aggregate ceiling despite ample free writer slots.
                let ack = Frame::ack(1, generation, 1, 0).encode().unwrap();
                for _ in 1..M2_CARRIER_RESERVED_FRAMES {
                    f.actor
                        .queue_reserved_carrier_bytes(&f.successor, ack.clone())
                        .expect("reserved feedback");
                }
                assert!(matches!(
                    f.actor.queue_reserved_carrier_bytes(&f.successor, ack),
                    Err(ClientError::QueueLimit)
                ));
                assert!(f.actor.aggregate_retained_bytes() <= MIN_QUEUE);
            }
            if fs.is_some() {
                replay_abandoned_fs_request(&mut f, &peers[2]).await;
            }
            let mut replay = super::output_progress::drain_frames(&mut writer);
            if len == MAX_PAYLOAD_LEN {
                assert_eq!(
                    replay.split_off(expected.len()),
                    vec![Frame::ack(1, generation, 1, 0); M2_CARRIER_RESERVED_FRAMES - 1]
                );
            }
            assert_eq!(replay, expected);
            if fs.is_some() {
                f.actor
                    .flush_pending_carrier_controls_for_key(&f.successor)
                    .unwrap();
                let feedback = super::output_progress::drain_frames(&mut writer);
                assert_eq!(feedback, [Frame::ack(1, generation, 3, 1)]);
                peers[2].receive_frame(output, &feedback[0]).unwrap();
            }
            for frame in replay {
                peers[0]
                    .receive_frame(output, &frame)
                    .expect("replayed frame");
                peers[0]
                    .mark_delivered(output, frame.sequence)
                    .expect("received");
            }
            f.actor
                .handle_frame(f.successor.clone(), Frame::ack(1, generation, 1, 2))
                .await
                .expect("replay ACK");
            assert!(f.actor.admission.writes_frozen());
        }
    }
    assert!(f.actor.recovery.is_none());
    assert_eq!(f.actor.active.key, f.successor);
    assert_eq!(f.actor.rotation.phase(), RotationPhase::Active);
    let mut delivered = Vec::new();
    let mut fs_resets = 0;
    // First drain any reissued windows. Then allow a turn for each
    // retained record and the optional filesystem RESET.
    for _ in 0..=sibling.len() + f.actor.pending_outputs.len() + 1 {
        assert!(f.actor.aggregate_retained_bytes() <= MIN_QUEUE);
        for frame in super::output_progress::drain_frames(&mut writer) {
            if matches!(frame.kind, FrameKind::WindowUpdate | FrameKind::Ack) {
                continue;
            }
            if frame.stream_id == 3 {
                assert!(fs.is_some());
                assert_eq!(
                    (frame.generation, frame.kind, frame.sequence),
                    (generation, FrameKind::Reset, 1)
                );
                assert_eq!(
                    frame.reset_reason().unwrap(),
                    Some(tunnel_protocol::reset_reason::ADAPTER_FAILURE)
                );
                fs_resets += 1;
                f.actor
                    .handle_frame(f.successor.clone(), Frame::ack(1, generation, 3, 1))
                    .await
                    .expect("filesystem RESET ACK");
                continue;
            }
            assert_eq!(
                (frame.stream_id, frame.generation, frame.kind),
                (2, generation, FrameKind::Data)
            );
            assert_eq!(frame.sequence, delivered.len() as u64 + 1);
            peers[1]
                .receive_frame(output, &frame)
                .expect("sibling DATA");
            peers[1]
                .mark_delivered(output, frame.sequence)
                .expect("sibling delivered");
            delivered.push(frame.payload);
            f.actor
                .handle_frame(
                    f.successor.clone(),
                    Frame::ack(1, generation, 2, frame.sequence),
                )
                .await
                .expect("sibling ACK");
        }
        f.actor
            .progress_pending_outputs()
            .await
            .expect("writer drained");
    }
    assert_eq!(
        delivered.concat(),
        sibling.concat(),
        "sibling DATA is delivered in order even when the first prefix is shortened"
    );
    assert_eq!(fs_resets, usize::from(fs.is_some()));
    if fs.is_some() {
        assert_eq!(
            f.actor.streams[&3]
                .sequence
                .direction(Direction::RelayToConnector)
                .receive_credit(),
            FS_REQUEST.len() as u64
        );
        assert!(f.control.is_empty());
    }
    assert!(writer.is_empty() && f.actor.pending_outputs.is_empty());
    assert_eq!(f.actor.aggregate_retained_bytes(), 0);
}

#[tokio::test]
async fn snapshot_replies_wait_for_critical_spill_room() {
    let mut fixture = two_stream_recovery().await;
    let old_key = fixture.actor.active.key.clone();
    let (candidate, mut data) = c274_carrier(&fixture.successor);
    fixture.actor.candidate = Some(candidate);

    fill_spill_except_one(&mut fixture.actor);
    fixture
        .actor
        .maybe_prepare_recovery_plans(true)
        .await
        .expect("snapshot pressure stays bounded");
    assert!(data.is_empty(), "replay must not precede its control pair");
    let recovery = fixture.actor.recovery.as_ref().expect("recovery");
    assert!((0..2).all(|index| !recovery.progress.snapshot_replied(index)));
    assert_eq!(fixture.actor.active.key, old_key);
    assert_eq!(
        fixture
            .actor
            .candidate
            .as_ref()
            .map(|candidate| &candidate.key),
        Some(&fixture.successor)
    );

    let mut messages = drain_spill(&mut fixture.actor, &mut fixture.control);
    fixture
        .actor
        .maybe_finish_recovery()
        .await
        .expect("the normal tick resumes both snapshots after spill drain");
    messages.extend(drain_control_messages(&mut fixture.control));
    let snapshots = resumed_messages(&messages, ResumeStage::Snapshot);
    assert_eq!(
        snapshots.len(),
        2,
        "each direction gets one immutable reply"
    );
    for reply in &snapshots {
        assert_eq!(reply.attempt, fixture.attempt);
        assert_eq!(reply.snapshot_id, fixture.roster.snapshot_id);
        assert_eq!(
            reply.reply_to,
            format!("snapshot-{}", reply.direction.index())
        );
        if reply.direction == Direction::ConnectorToRelay {
            assert_eq!(
                reply
                    .replay
                    .iter()
                    .map(|range| (range.stream_id, range.from, range.through))
                    .collect::<Vec<_>>(),
                vec![(1, 1, 2), (2, 1, 2)]
            );
        } else {
            assert!(reply.replay.is_empty());
        }
    }
    assert!(resumed_messages(&messages, ResumeStage::Ready).is_empty());

    fixture
        .actor
        .maybe_prepare_recovery_plans(true)
        .await
        .expect("redrive remains idempotent");
    assert!(drain_control_messages(&mut fixture.control).is_empty());
    assert_eq!(
        replay_frames(&mut data),
        expected_replay(fixture.successor.generation)
    );
    assert_eq!(pending(&fixture.actor), None);
    assert_eq!(fixture.actor.rotation.phase(), RotationPhase::Recovering);
    assert_eq!(fixture.actor.active.key, old_key);
}

async fn send_ready_pair(fixture: &mut RecoveryFixture, snapshots: &[Resumed]) {
    for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
        let reply_to = snapshots
            .iter()
            .find(|reply| reply.direction == direction)
            .expect("snapshot reply")
            .message_id
            .clone();
        fixture
            .actor
            .handle_resume(Resume {
                message_id: format!("ready-{}", direction.index()),
                reply_to,
                attempt: fixture.attempt.clone(),
                snapshot_id: fixture.roster.snapshot_id.clone(),
                stage: ResumeStage::Ready,
                direction,
                reconnect_credential: None,
                entries: ready_entries(&fixture.ids, direction),
                remaining_ms: fixture.actor.rotation.config().recovery_timeout_ms,
            })
            .await
            .expect("READY request");
    }
}

fn acknowledge_both_replays(fixture: &mut RecoveryFixture) {
    for stream_id in TWO_STREAM_IDS {
        fixture
            .actor
            .streams
            .get_mut(&stream_id)
            .expect("stream")
            .sequence
            .receive_frame(
                Direction::RelayToConnector,
                &Frame::ack(1, fixture.successor.generation, stream_id, 2),
            )
            .expect("final replay ACK");
    }
}

#[tokio::test]
async fn ready_replies_wait_for_final_replay_ack_and_spill_room() {
    let mut fixture = two_stream_recovery().await;
    let old_key = fixture.actor.active.key.clone();
    let (candidate, mut data) = c274_carrier(&fixture.successor);
    let held: Vec<_> = (0..M2_CARRIER_QUEUE_FRAMES - M2_CARRIER_RESERVED_FRAMES - 1)
        .map(|_| candidate.tx.clone().try_reserve_owned().expect("hold slot"))
        .collect();
    fixture.actor.candidate = Some(candidate);
    fixture
        .actor
        .maybe_prepare_recovery_plans(true)
        .await
        .expect("initial replay prefix");
    let snapshot_messages = drain_control_messages(&mut fixture.control);
    let snapshots = resumed_messages(&snapshot_messages, ResumeStage::Snapshot);
    assert_eq!(snapshots.len(), 2);
    assert_eq!(data.len(), 1);
    assert_eq!(pending(&fixture.actor), Some((2, 1)));

    send_ready_pair(&mut fixture, &snapshots).await;
    {
        let recovery = fixture.actor.recovery.as_ref().expect("recovery");
        assert!(recovery.progress.both_ready_received());
        assert!((0..2).all(|index| !recovery.progress.ready_replied(index)));
    }
    assert_eq!(fixture.actor.active.key, old_key);
    assert_eq!(data.len(), 1);

    drop(held);
    fixture
        .actor
        .maybe_finish_recovery()
        .await
        .expect("replay drains before activation");
    assert_eq!(pending(&fixture.actor), None);
    assert_eq!(
        replay_frames(&mut data),
        expected_replay(fixture.successor.generation)
    );

    acknowledge_both_replays(&mut fixture);

    fill_spill_except_one(&mut fixture.actor);
    fixture
        .actor
        .maybe_finish_recovery()
        .await
        .expect("READY pressure stays bounded");
    assert_eq!(fixture.actor.active.key, old_key);
    assert_eq!(
        fixture
            .actor
            .candidate
            .as_ref()
            .map(|candidate| &candidate.key),
        Some(&fixture.successor)
    );
    assert!(fixture.actor.recovery.is_some());
    let recovery = fixture.actor.recovery.as_ref().expect("recovery");
    assert!((0..2).all(|index| !recovery.progress.ready_replied(index)));

    let mut messages = drain_spill(&mut fixture.actor, &mut fixture.control);
    fixture
        .actor
        .maybe_finish_recovery()
        .await
        .expect("activation resumes after spill drain");
    messages.extend(drain_control_messages(&mut fixture.control));
    let ready = resumed_messages(&messages, ResumeStage::Ready);
    assert_eq!(ready.len(), 2, "each READY request gets one reply");
    for reply in &ready {
        assert_eq!(reply.attempt, fixture.attempt);
        assert_eq!(reply.snapshot_id, fixture.roster.snapshot_id);
        assert_eq!(reply.reply_to, format!("ready-{}", reply.direction.index()));
        assert!(reply.replay.is_empty());
    }
    assert!(fixture.actor.recovery.is_none());
    assert!(fixture.actor.candidate.is_none());
    assert_eq!(fixture.actor.active.key, fixture.successor);
    // Activation reissues the exact receive limits, once, after replay.
    for id in TWO_STREAM_IDS {
        let CarrierCommand::Frame(item) = data.try_recv().expect("reissued credit") else {
            panic!("expected a credit update");
        };
        let frame = Frame::decode(&item.bytes).unwrap();
        assert_eq!(
            frame,
            Frame::window_update(1, fixture.successor.generation, id, 4096)
        );
    }

    fixture
        .actor
        .maybe_finish_recovery()
        .await
        .expect("post-activation redrive is inert");
    assert!(drain_control_messages(&mut fixture.control).is_empty());
    assert!(data.is_empty());
}

#[tokio::test]
async fn recovery_activation_retries_parked_http_data_and_fin_immediately() {
    let mut fixture = two_stream_recovery().await;
    let old_key = fixture.actor.active.key.clone();
    {
        let stream = fixture.actor.streams.get_mut(&1).expect("HTTP stream");
        stream.operation = HTTP_FORWARD_OPERATION.to_owned();
        stream
            .auth
            .transition(AuthEvent::Confirm)
            .expect("confirm HTTP stream");
        let (notifier, _signal) = tunnel_http_bridge::reset_signal_pair();
        stream.http = Some(m2_http::DeviceHttpState::new(
            notifier,
            4096,
            tunnel_http_bridge::PauseController::new(true),
            None,
        ));
    }

    let (candidate, mut data) = c274_carrier(&fixture.successor);
    fixture.actor.candidate = Some(candidate);
    fixture
        .actor
        .maybe_prepare_recovery_plans(true)
        .await
        .expect("initial replay and snapshots");
    let snapshot_messages = drain_control_messages(&mut fixture.control);
    let snapshots = resumed_messages(&snapshot_messages, ResumeStage::Snapshot);
    assert_eq!(snapshots.len(), 2);
    assert_eq!(
        replay_frames(&mut data),
        expected_replay(fixture.successor.generation)
    );

    let (write_reply, mut write_result) = oneshot::channel();
    fixture
        .actor
        .handle_http_request(crate::http_forward::HttpActorRequest::Write {
            stream_id: 1,
            data: vec![9; 8],
            fin: false,
            reply: write_reply,
        })
        .await
        .expect("park HTTP DATA during recovery");
    let (finish_reply, mut finish_result) = oneshot::channel();
    fixture
        .actor
        .handle_http_request(crate::http_forward::HttpActorRequest::Finish {
            stream_id: 1,
            reply: finish_reply,
        })
        .await
        .expect("park HTTP FIN behind DATA");
    assert!(matches!(
        write_result.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(matches!(
        finish_result.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    send_ready_pair(&mut fixture, &snapshots).await;
    assert!(
        fixture
            .actor
            .recovery
            .as_ref()
            .expect("recovery")
            .progress
            .both_ready_received()
    );
    assert_eq!(fixture.actor.active.key, old_key);
    assert!(matches!(
        write_result.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(matches!(
        finish_result.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    acknowledge_both_replays(&mut fixture);

    // This is the only wake after READY: activation must retry the parked
    // writer itself, without another ACK, WINDOW_UPDATE, or maintenance tick.
    fixture
        .actor
        .maybe_finish_recovery()
        .await
        .expect("activate recovery and retry HTTP output");
    assert!(fixture.actor.recovery.is_none());
    assert_eq!(fixture.actor.active.key, fixture.successor);
    assert_eq!(write_result.try_recv(), Ok(true));
    assert_eq!(finish_result.try_recv(), Ok(true));

    let mut frames = Vec::new();
    while let Ok(command) = data.try_recv() {
        let CarrierCommand::Frame(item) = command else {
            panic!("unexpected candidate command");
        };
        let frame = Frame::decode(&item.bytes).expect("valid frame");
        assert_eq!(frame.generation, fixture.successor.generation);
        if frame.kind != FrameKind::WindowUpdate {
            assert_eq!(frame.stream_id, 1);
            frames.push((frame.kind, frame.sequence, frame.payload));
        }
    }
    assert_eq!(
        frames,
        vec![
            (FrameKind::Data, 3, vec![9; 8]),
            (FrameKind::Fin, 4, vec![])
        ]
    );
}

#[tokio::test]
async fn an_invalid_later_stream_cannot_prune_an_earlier_retained_prefix() {
    let direction = Direction::ConnectorToRelay;
    for invalid in [true, false] {
        let mut f = recovery_base(&TWO_STREAM_IDS).await;
        for leg in [Direction::RelayToConnector, direction] {
            let mut request = f.snapshot_request(leg);
            if leg == direction {
                for entry in &mut request.entries {
                    // Both local streams emitted two single-byte frames.
                    // Only the first prefix can legitimately be covered.
                    let cursor = if entry.stream_id == 1 {
                        1
                    } else if invalid {
                        3
                    } else {
                        0
                    };
                    entry.recv_contiguous = cursor;
                    entry.delivered_contiguous = cursor;
                    entry.received_bytes = cursor;
                }
            }
            f.actor
                .handle_resume(request)
                .await
                .expect("hold until installation");
        }
        let (candidate, mut rx) = c274_carrier(&f.successor);
        f.actor.candidate = Some(candidate);
        let result = f.actor.maybe_prepare_recovery_plans(true).await;
        let first = f.actor.streams[&1].sequence.direction(direction);
        let second = f.actor.streams[&2].sequence.direction(direction);
        assert_eq!(
            (
                second.peer_acked(),
                second.replay_len(),
                second.replay_bytes()
            ),
            (0, 2, 2)
        );
        if invalid {
            assert!(matches!(result, Err(ClientError::Protocol(_))));
            assert_eq!(
                (first.peer_acked(), first.replay_len(), first.replay_bytes()),
                (0, 2, 2)
            );
            let episode = f.actor.recovery.as_ref().unwrap();
            assert!(episode.readiness.is_none() && episode.replay.is_none());
            assert!(rx.is_empty() && drain_control_messages(&mut f.control).is_empty());
        } else {
            result.expect("valid pair");
            assert_eq!(
                (first.peer_acked(), first.replay_len(), first.replay_bytes()),
                (1, 1, 1)
            );
            let generation = f.successor.generation;
            assert_eq!(
                replay_frames(&mut rx),
                [(1, generation, 2), (2, generation, 1), (2, generation, 2)]
            );
            assert_eq!(
                resumed_messages(
                    &drain_control_messages(&mut f.control),
                    ResumeStage::Snapshot
                )
                .len(),
                2
            );
        }
    }
}

#[tokio::test]
async fn a_full_recovery_journal_cannot_publish_an_unrecorded_snapshot() {
    let mut f = two_stream_recovery().await;
    let snapshots = &f.actor.recovery.as_ref().unwrap().local_snapshots;
    let addresses = snapshots.each_ref().map(|rows| rows.as_ptr());
    let expected = snapshots.clone();
    let now = f.actor.now_ms();
    let mut journal = ControlJournal::new(2, 512, now, now + 10_000).expect("tiny journal");
    for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
        let request = ControlMessage::Resume(f.snapshot_request(direction));
        let bytes = encode_control(&request).unwrap();
        journal
            .observe(request.message_id(), &bytes, now)
            .expect("room for each request");
    }
    f.actor.control_journal = Some(journal);
    let (candidate, rx) = c274_carrier(&f.successor);
    f.actor.candidate = Some(candidate);
    let result = f.actor.maybe_prepare_recovery_plans(true).await;
    let snapshots = &f.actor.recovery.as_ref().unwrap().local_snapshots;
    assert_eq!(*snapshots, expected);
    assert_eq!(snapshots.each_ref().map(|rows| rows.as_ptr()), addresses);
    assert!(
        matches!(result,Err(ClientError::Protocol(detail)) if detail.contains("journal completion failed"))
    );
    assert!(drain_control_messages(&mut f.control).is_empty());
    assert!(f.actor.pending_critical_controls.is_empty() && rx.is_empty());
    let progress = &f.actor.recovery.as_ref().unwrap().progress;
    assert!((0..2).all(|i| !progress.snapshot_replied(i)));
    let replay = f.actor.recovery.as_ref().unwrap().replay.as_ref().unwrap();
    assert_eq!(
        replay.announcements[Direction::ConnectorToRelay.index()].len(),
        2
    );
    assert_eq!(replay.cursor.pending(), Some((1, 1)));
}

#[tokio::test]
async fn refusing_the_second_snapshot_keeps_its_ranges_until_a_successful_retry() {
    let mut f = two_stream_recovery().await;
    let now = f.actor.now_ms();
    let mut journal = ControlJournal::new(2, 16 * 1024, now, now + 10_000).unwrap();
    let first = ControlMessage::Resume(f.snapshot_request(Direction::RelayToConnector));
    journal
        .observe(first.message_id(), &encode_control(&first).unwrap(), now)
        .unwrap();
    // The second request is deliberately absent from this journal.
    f.actor.control_journal = Some(journal);
    let (candidate, mut rx) = c274_carrier(&f.successor);
    f.actor.candidate = Some(candidate);
    assert!(
        matches!(f.actor.maybe_prepare_recovery_plans(true).await, Err(ClientError::Protocol(detail)) if detail.contains("journal completion failed"))
    );
    let replies = drain_control_messages(&mut f.control);
    let first = resumed_messages(&replies, ResumeStage::Snapshot);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].direction, Direction::RelayToConnector);
    assert!(rx.is_empty());
    let second = ControlMessage::Resume(f.snapshot_request(Direction::ConnectorToRelay));
    // Completing the first response may have advanced the journal clock.
    let now = f.actor.now_ms();
    f.actor
        .control_journal
        .as_mut()
        .unwrap()
        .observe(second.message_id(), &encode_control(&second).unwrap(), now)
        .unwrap();
    f.actor.drive_recovery_replay().unwrap();
    let replies = drain_control_messages(&mut f.control);
    let second = resumed_messages(&replies, ResumeStage::Snapshot);
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].direction, Direction::ConnectorToRelay);
    assert_eq!(
        second[0]
            .replay
            .iter()
            .map(|r| (r.stream_id, r.from, r.through))
            .collect::<Vec<_>>(),
        [(1, 1, 2), (2, 1, 2)]
    );
    assert_eq!(
        replay_frames(&mut rx),
        expected_replay(f.successor.generation)
    );
    let issued = f.actor.recovery.as_ref().unwrap().replay.as_ref().unwrap();
    assert!(
        issued
            .announcements
            .iter()
            .all(|entries| entries.capacity() == 0)
    );
}

#[tokio::test]
async fn recovery_snapshots_replay_the_exact_journaled_response_without_more_data() {
    let mut f = two_stream_recovery().await;
    let snapshots = &f.actor.recovery.as_ref().unwrap().local_snapshots;
    let addresses = snapshots.each_ref().map(|rows| rows.as_ptr());
    let expected = snapshots.clone();
    let (candidate, mut rx) = c274_carrier(&f.successor);
    f.actor.candidate = Some(candidate);
    f.actor
        .maybe_prepare_recovery_plans(true)
        .await
        .expect("plan");
    let snapshots = &f.actor.recovery.as_ref().unwrap().local_snapshots;
    assert_eq!(*snapshots, expected);
    assert_eq!(snapshots.each_ref().map(|rows| rows.as_ptr()), addresses);
    assert_eq!(replay_frames(&mut rx).len(), 4);
    let original = drain_control_messages(&mut f.control);
    assert_eq!(original.len(), 2);
    for message in original {
        let ControlMessage::Resumed(reply) = &message else {
            panic!("expected snapshot response")
        };
        let now = f.actor.now_ms();
        let bytes = encode_control(&message).expect("canonical response");
        assert_eq!(
            f.actor
                .control_journal
                .as_mut()
                .unwrap()
                .response(&reply.reply_to, now)
                .unwrap(),
            Some(bytes.as_slice())
        );
        f.actor
            .handle_resume(f.snapshot_request(reply.direction))
            .await
            .expect("duplicate");
        let duplicates = drain_control_messages(&mut f.control);
        assert_eq!(duplicates.len(), 1);
        assert_eq!(encode_control(&duplicates[0]).unwrap(), bytes);
        assert!(rx.is_empty());
    }
}

#[tokio::test]
async fn an_empty_roster_still_requires_both_snapshot_requests() {
    let mut f = recovery_base(&[]).await;
    let (candidate, rx) = c274_carrier(&f.successor);
    f.actor.candidate = Some(candidate);
    f.actor
        .maybe_prepare_recovery_plans(true)
        .await
        .expect("no requests");
    for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
        assert!(f.actor.recovery.as_ref().unwrap().replay.is_none());
        assert!(drain_control_messages(&mut f.control).is_empty());
        f.actor
            .handle_resume(f.snapshot_request(direction))
            .await
            .expect("snapshot");
    }
    assert_eq!(pending(&f.actor), None);
    let snapshots = resumed_messages(
        &drain_control_messages(&mut f.control),
        ResumeStage::Snapshot,
    );
    assert_eq!(snapshots.len(), 2);
    assert!(rx.is_empty());
    assert_eq!(f.actor.rotation.phase(), RotationPhase::Recovering);
    send_ready_pair(&mut f, &snapshots).await;
    assert_eq!(f.actor.rotation.phase(), RotationPhase::Active);
    assert_eq!(f.actor.active.key, f.successor);
    assert_eq!(
        resumed_messages(&drain_control_messages(&mut f.control), ResumeStage::Ready).len(),
        2
    );
    assert!(rx.is_empty());
}

#[tokio::test]
async fn a_mismatched_candidate_cannot_announce_or_start_replay() {
    let mut f = two_stream_recovery().await;
    for wrong in [
        CarrierKey::new(f.successor.generation, "different"),
        CarrierKey::new(
            f.successor.generation + 1,
            f.successor.connection_id.clone(),
        ),
    ] {
        let (candidate, rx) = c274_carrier(&wrong);
        f.actor.candidate = Some(candidate);
        f.actor
            .maybe_prepare_recovery_plans(true)
            .await
            .expect("wait for the named candidate");
        assert!(f.actor.recovery.as_ref().unwrap().replay.is_none());
        assert!(rx.is_empty() && drain_control_messages(&mut f.control).is_empty());
    }
    let (candidate, mut rx) = c274_carrier(&f.successor);
    f.actor.candidate = Some(candidate);
    f.actor
        .maybe_prepare_recovery_plans(true)
        .await
        .expect("install matching candidate");
    assert_eq!(replay_frames(&mut rx).len(), 4);
    assert_eq!(
        resumed_messages(
            &drain_control_messages(&mut f.control),
            ResumeStage::Snapshot
        )
        .len(),
        2
    );
}

/// The owner cannot issue READY until the exit acknowledges its entire
/// replay. No terminal or new application traffic follows this DATA.
#[tokio::test]
async fn final_replayed_data_ack_does_not_wait_for_the_maintenance_tick() {
    for (http, full, first) in [
        (true, false, 1),
        (true, true, 2),
        (false, false, 2),
        (false, true, 1),
    ] {
        let (mut actor, old, active, control) = test_actor_with_carrier(4);
        let mut stream = test_stream();
        let (notifier, _signal) = tunnel_http_bridge::reset_signal_pair();
        if http {
            stream.operation = HTTP_FORWARD_OPERATION.to_owned();
            stream.http = Some(m2_http::DeviceHttpState::new(
                notifier,
                1024,
                tunnel_http_bridge::PauseController::new(true),
                None,
            ));
        }
        actor.streams.insert(1, stream);
        drop(active);
        actor
            .mark_carrier_closed(&old, true, true)
            .await
            .expect("lost data");
        let mut peer = StreamState::new(1, 1024).expect("owner stream");
        let direction = Direction::RelayToConnector;
        for seq in 1..=2 {
            peer.send_frame(
                direction,
                &Frame::data(1, old.generation, 1, seq, 0, vec![1]),
            )
            .expect("retained DATA");
        }
        let mut f = after_loss(actor, old, control, &[1]).await;
        let (mut candidate, _) = c274_carrier(&f.successor);
        let (tx, mut data) = mpsc::channel(1);
        candidate.tx = tx.clone();
        f.actor.candidate = Some(candidate);
        for d in [direction, Direction::ConnectorToRelay] {
            let mut request = f.snapshot_request(d);
            request.entries = vec![
                ResumeDirectionState::from_sequence_snapshot(1, peer.snapshot().direction(d))
                    .expect("owner cursor"),
            ];
            f.actor.handle_resume(request).await.expect("resume");
        }
        assert_eq!(
            resumed_messages(
                &drain_control_messages(&mut f.control),
                ResumeStage::Snapshot
            )
            .len(),
            2
        );
        let replay = |seq| Frame::data(1, f.successor.generation, 1, seq, 0, vec![1]);
        f.actor
            .handle_frame(f.successor.clone(), replay(first))
            .await
            .expect("first frame");
        assert!(data.is_empty(), "coalesce intermediate replay ACKs");
        let held = full.then(|| tx.try_reserve().expect("fill the writer"));
        f.actor
            .handle_frame(f.successor.clone(), replay(3 - first))
            .await
            .expect("final frame");
        if full {
            let candidate = f.actor.candidate.as_ref().expect("candidate");
            assert_eq!(candidate.pending_controls[&1].acknowledged, Some(2));
            assert!(candidate.pending_controls[&1].retry_on_capacity);
            assert!(data.is_empty());
            drop(held);
            f.actor.flush_pending_carrier_controls().expect("retry");
        }
        assert_eq!(
            super::output_progress::drain_frames(&mut data),
            [Frame::ack(1, f.successor.generation, 1, 2)]
        );
        // Echo refunds both bytes when buffering them. HTTP waits until
        // the service actually reads them. Neither can emit a second ACK.
        f.actor
            .flush_pending_carrier_controls()
            .expect("remaining credit");
        let feedback = super::output_progress::drain_frames(&mut data);
        if http {
            assert!(feedback.is_empty());
        } else {
            assert_eq!(
                feedback,
                [Frame::window_update(1, f.successor.generation, 1, 1026)]
            );
        }
        assert!(
            f.actor
                .candidate
                .as_ref()
                .expect("candidate")
                .pending_controls
                .is_empty()
        );
        assert!(f.actor.recovery.is_some());
        assert!(
            f.control.is_empty(),
            "an ACK alone cannot authorize activation"
        );
    }
}
