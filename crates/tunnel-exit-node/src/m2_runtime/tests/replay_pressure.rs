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
        old.connection_id,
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
    fn snapshot_request(&self, direction: Direction) -> Resume {
        Resume {
            message_id: format!("snapshot-{}", direction_index(direction)),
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
                request.message_id = format!("ready-{}", direction_index(direction));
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
            format!("snapshot-{}", direction_index(reply.direction))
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
                message_id: format!("ready-{}", direction_index(direction)),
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
        assert_eq!(
            reply.reply_to,
            format!("ready-{}", direction_index(reply.direction))
        );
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
        let result = f.actor.maybe_prepare_recovery_plans(true);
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
            assert!(episode.local_plans.is_empty() && episode.replay.is_none());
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
    let result = f.actor.maybe_prepare_recovery_plans(true);
    assert!(
        matches!(result,Err(ClientError::Protocol(detail)) if detail.contains("journal completion failed"))
    );
    assert!(drain_control_messages(&mut f.control).is_empty());
    assert!(f.actor.pending_critical_controls.is_empty() && rx.is_empty());
    let progress = &f.actor.recovery.as_ref().unwrap().progress;
    assert!((0..2).all(|i| !progress.snapshot_replied(i)));
}

#[tokio::test]
async fn recovery_snapshots_replay_the_exact_journaled_response_without_more_data() {
    let mut f = two_stream_recovery().await;
    let (candidate, mut rx) = c274_carrier(&f.successor);
    f.actor.candidate = Some(candidate);
    f.actor.maybe_prepare_recovery_plans(true).expect("plan");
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
    assert_eq!(
        resumed_messages(
            &drain_control_messages(&mut f.control),
            ResumeStage::Snapshot
        )
        .len(),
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
            .expect("wait for the named candidate");
        assert!(f.actor.recovery.as_ref().unwrap().replay.is_none());
        assert!(rx.is_empty() && drain_control_messages(&mut f.control).is_empty());
    }
    let (candidate, mut rx) = c274_carrier(&f.successor);
    f.actor.candidate = Some(candidate);
    f.actor
        .maybe_prepare_recovery_plans(true)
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
