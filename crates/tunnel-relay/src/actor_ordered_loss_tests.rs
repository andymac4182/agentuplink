//! The socket reader can enqueue its last frame before its disconnect,
//! then stop the writer before the actor processes either command.
use super::stream_identity_tests::{
    m4_37_opened_echo_stream, m4_37_session_close_code, m6c160_drain_kinds, session_attempt,
    test_rotation_runtime,
};
use super::*;

struct Fixture {
    actor: RelayActor,
    control: ControlRegistration,
    data: DataRegistration,
    stream: ConsumerStreamRegistration,
}

impl Fixture {
    async fn open() -> Self {
        let (mut actor, control, rx, mut carrier, key, stream) =
            m4_37_opened_echo_stream(9_001, "ordered-loss").await;
        let session = actor.sessions.get_mut(&key.scope()).expect("session");
        let attempt = session_attempt(&key, &runtime::owner_id(&session.owner), "ordered-loss", 1);
        carrier.connection_id = attempt.old_connection_id.clone();
        let now = monotonic_millis();
        let mut rotation = test_rotation_runtime(now, attempt, now + 30_000);
        rotation.attempt = None;
        rotation.old_connection_id = carrier.connection_id.clone();
        session.connection_id = carrier.connection_id.clone();
        session.rotation = Some(rotation);
        let active = session.active_carrier.as_mut().expect("writer");
        active.context = carrier.context();
        let data = DataRegistration {
            carrier,
            rx,
            warm: None,
            disconnecting: Arc::clone(&active.disconnecting),
            ended: Default::default(),
            draining: Default::default(),
            place: None,
        };
        Self {
            actor,
            control,
            data,
            stream,
        }
    }

    fn attach_http(&mut self) -> http_stream::HttpStreamWatchers {
        Self::install_http(self.stream_mut())
    }

    fn install_http(stream: &mut M2Stream) -> http_stream::HttpStreamWatchers {
        let (http, watchers) = HttpStreamState::new(
            false,
            wire::M2_INITIAL_WINDOW_BYTES,
            HTTP_FORWARD_STREAM_OPERATION,
        );
        stream.http = Some(http);
        stream.authorized_until = Some(Instant::now() + Duration::from_secs(30));
        watchers
    }

    async fn add_http_sibling(
        &mut self,
    ) -> (ConsumerStreamRegistration, http_stream::HttpStreamWatchers) {
        let key = self.data.carrier.session.clone();
        let first = self.stream_mut();
        let consumer = first.consumer.clone();
        let grant = first.grant.clone();
        let expires = first.consumer_expires_at;
        let (send, mut reply) = oneshot::channel();
        self.actor.open_echo_stream(
            consumer,
            key.device_id,
            grant.service_id,
            grant,
            expires,
            send,
        );
        let sibling = reply.try_recv().unwrap().unwrap();
        sibling.claim_admission();
        let ControlOutbound::Text(open) = self.control.rx.try_recv().unwrap() else {
            panic!("expected sibling OPEN");
        };
        let ControlMessage::Open(sent) = wire::parse_control(open.as_bytes()).unwrap() else {
            panic!("expected sibling OPEN");
        };
        drop(open);
        self.actor
            .inbound_control(
                key.clone(),
                ControlMessage::Opened(tunnel_protocol::Opened::new(
                    "sibling-opened",
                    sent.message_id,
                    key.session_id.clone(),
                    key.epoch,
                    sibling.stream_id,
                    sibling.operation_id.clone(),
                    sent.initial_receive_window,
                    sent.initial_send_window,
                )),
            )
            .await;
        let stream = self
            .actor
            .session_mut(&key)
            .unwrap()
            .streams
            .get_mut(&sibling.stream_id)
            .unwrap();
        (sibling, Self::install_http(stream))
    }

    fn stream_mut(&mut self) -> &mut M2Stream {
        self.actor
            .sessions
            .get_mut(&self.data.carrier.session.scope())
            .expect("session")
            .streams
            .get_mut(&self.stream.stream_id)
            .expect("stream")
    }

    fn write_http(&mut self, body: &[u8]) -> oneshot::Receiver<Result<HttpWrite, EchoOutcome>> {
        let (send, reply) = oneshot::channel();
        self.actor.write_echo_stream(
            self.data.carrier.session.clone(),
            self.stream.stream_id,
            self.stream.operation_id.clone(),
            body.to_vec(),
            StreamWriteReply::Http(send),
        );
        reply
    }

    fn finish_http(&mut self) -> bool {
        self.actor.finish_http_stream(
            &self.data.carrier.session,
            self.stream.stream_id,
            &self.stream.operation_id,
        )
    }

    fn attach_candidate(
        &mut self,
        capacity: usize,
        peer: &StreamSnapshot,
    ) -> (u64, mpsc::Receiver<DataOutbound>) {
        let key = self.data.carrier.session.clone();
        let id = self.stream.stream_id;
        let (tx, rx) = mpsc::channel(capacity);
        let session = self.actor.sessions.get_mut(&key.scope()).expect("session");
        let rotation = session.rotation.as_mut().expect("rotation");
        let attempt = rotation.attempt.as_ref().expect("attempt").clone();
        rotation
            .state
            .reserve_recovery_socket(monotonic_millis())
            .expect("reserve");
        rotation.candidate = Some(DataCarrier {
            context: CarrierContext::new(
                key.session_id.clone(),
                key.epoch,
                attempt.new_generation,
                attempt.new_connection_id.clone(),
            ),
            tx,
            disconnecting: Default::default(),
        });
        let recovery = rotation.recovery.as_mut().expect("recovery");
        recovery.progress.attach_candidate_for_test();
        for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
            let index = direction_index(direction);
            recovery.snapshot_reply_ids[index] = Some(format!("snapshot-{index}"));
            let entry = ResumeDirectionState::from_sequence_snapshot(id, peer.direction(direction))
                .expect("peer snapshot");
            recovery.remote_snapshots[index].insert(id, entry);
        }
        (attempt.new_generation, rx)
    }

    // The stand-in supplies the peer's empty history and READY pair.
    // Run actual activation, including the first flush on the new writer.
    async fn activate_empty(&mut self) -> mpsc::Receiver<DataOutbound> {
        self.activate_empty_after(None).await
    }

    /// `overtaking` reaches the relay on the candidate before the READY pair
    /// is complete.
    async fn activate_empty_after(
        &mut self,
        overtaking: Option<(u64, u64)>,
    ) -> mpsc::Receiver<DataOutbound> {
        let key = self.data.carrier.session.clone();
        let peer = StreamState::new(self.stream.stream_id, wire::M2_INITIAL_WINDOW_BYTES as u64)
            .expect("peer stream")
            .snapshot();
        let plan = self
            .stream_mut()
            .sequence
            .reconcile_ranges(&peer)
            .expect("history");
        let verdict = ValidatedRecovery::from_sequence_ranges(&plan).expect("verdict");
        let (generation, rx) = self.attach_candidate(8, &peer);
        if let Some((stream_id, sequence)) = overtaking {
            let context = &self.actor.sessions[&key.scope()]
                .rotation
                .as_ref()
                .and_then(|rotation| rotation.candidate.as_ref())
                .expect("candidate")
                .context;
            let carrier = CarrierKey {
                session: key.clone(),
                generation,
                connection_id: context.connection_id.clone(),
            };
            let reset = Frame::reset(key.epoch, generation, stream_id, sequence, 1, 4_002);
            self.actor
                .inbound_data(carrier, reset.encode().expect("valid frame"))
                .await;
        }
        let recovery = self
            .actor
            .session_mut(&key)
            .unwrap()
            .rotation
            .as_mut()
            .unwrap()
            .recovery
            .as_mut()
            .unwrap();
        recovery
            .ready_remote_snapshots
            .clone_from(&recovery.remote_snapshots);
        for event in [
            RecoveryEvent::SnapshotsSent,
            RecoveryEvent::ReadySent,
            RecoveryEvent::RemoteReady(0),
            RecoveryEvent::RemoteReady(1),
        ] {
            recovery.progress.on_event(event).expect("READY pair");
        }
        self.actor.activate_recovery(&key, vec![verdict]).await;
        assert_eq!(self.actor.sessions[&key.scope()].generation, generation);
        rx
    }

    async fn receive(&mut self, frame: Frame) {
        self.actor
            .inbound_data(
                self.data.carrier.clone(),
                frame.encode().expect("valid frame"),
            )
            .await;
    }

    async fn recover(&mut self) {
        let carrier = &self.data.carrier;
        self.actor.disconnect_data(carrier.clone()).await;
        let session = &self.actor.sessions[&carrier.session.scope()];
        assert!(session.active_carrier.is_none());
        assert_eq!(
            session.rotation.as_ref().expect("rotation").state.phase(),
            RotationPhase::Recovering
        );
        assert!(matches!(
            self.data.rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
    }
}

#[tokio::test]
async fn dropping_a_queued_barrier_does_not_complete_it() {
    let mut f = Fixture::open().await;
    let (done, mut wait) = oneshot::channel();
    let tx = f.actor.sessions[&f.data.carrier.session.scope()]
        .data_tx()
        .expect("active");
    tx.try_send(DataOutbound::Barrier(done)).expect("queued");
    f.data.close_for_disconnect();
    assert!(tx.is_closed());
    assert!(matches!(
        wait.try_recv(),
        Err(oneshot::error::TryRecvError::Closed)
    ));
}

/// The RESET of an older exit node for a reclaimed stream (T3C-42) came just
/// before the data socket broke, or on its replacement before this relay
/// activated that.  Its ACK goes out on the replacement.
#[tokio::test]
async fn a_late_reset_is_acknowledged_after_a_recovery() {
    for before_the_loss in [true, false] {
        let mut f = Fixture::open().await;
        let key = f.data.carrier.session.clone();
        let late = f.stream.stream_id + 1;
        let session = f.actor.sessions.get_mut(&key.scope()).expect("session");
        session.forgotten_stream_through = late;
        session.late_resets.expect(late, 4, Instant::now());
        if before_the_loss {
            f.data.close_for_disconnect();
            f.receive(Frame::reset(
                key.epoch,
                f.data.carrier.generation,
                late,
                5,
                1,
                4_002,
            ))
            .await;
        }
        f.recover().await;
        assert_eq!(f.actor.http_forward_diagnostics.late_resets(), 0);
        let overtaking = (!before_the_loss).then_some((late, 5));
        let mut rx = f.activate_empty_after(overtaking).await;
        let generation = f.actor.sessions[&key.scope()].generation;
        let mut acknowledged = Vec::new();
        while let Ok(DataOutbound::Binary(mut bytes)) = rx.try_recv() {
            let frame = Frame::decode(bytes.as_slice()).expect("frame");
            if frame.kind == FrameKind::Ack && frame.stream_id == late {
                acknowledged.push((frame.generation, frame.ack));
            }
            bytes.release();
        }
        assert_eq!(acknowledged, [(generation, 5)], "{before_the_loss}");
        assert_eq!(f.actor.http_forward_diagnostics.late_resets(), 1);
        assert_eq!(m4_37_session_close_code(&mut f.control), None);
    }
}

#[tokio::test]
async fn last_data_is_accounted_once_and_credit_waits_for_recovery() {
    let mut f = Fixture::open().await;
    let key = f.data.carrier.session.clone();
    let id = f.stream.stream_id;
    f.actor
        .sessions
        .get_mut(&key.scope())
        .expect("session")
        .streams
        .get_mut(&id)
        .expect("stream")
        .authorized_until = Some(Instant::now() + Duration::from_secs(60));
    let (send, mut reply) = oneshot::channel();
    let body = b"echo";
    f.actor.write_echo_stream(
        key.clone(),
        id,
        f.stream.operation_id.clone(),
        body.to_vec(),
        send,
    );
    assert_eq!(m6c160_drain_kinds(&mut f.data.rx), [FrameKind::Data]);

    let mut payload = (body.len() as u32).to_be_bytes().to_vec();
    payload.extend_from_slice(body);
    let frame = Frame::data(
        key.epoch,
        f.data.carrier.generation,
        id,
        1,
        1,
        payload.clone(),
    );
    f.data.close_for_disconnect();
    f.receive(frame.clone()).await;
    assert_eq!(
        reply.try_recv().expect("echo reply").expect("complete"),
        payload
    );
    f.receive(frame).await;

    assert_eq!(m4_37_session_close_code(&mut f.control), None);
    let session = &f.actor.sessions[&key.scope()];
    let stream = &session.streams[&id];
    assert_eq!(
        stream
            .sequence
            .direction(Direction::ConnectorToRelay)
            .recv_contiguous(),
        1
    );
    assert_eq!(
        stream
            .sequence
            .direction(Direction::RelayToConnector)
            .last_emitted(),
        1
    );
    assert!(stream.credit_reissue_pending);
    assert!(session.owed_acks.contains_key(&id));
    f.recover().await;
}

#[tokio::test]
async fn the_last_fin_or_reset_retains_its_unsequenced_answer() {
    for reset in [false, true] {
        let mut f = Fixture::open().await;
        let key = f.data.carrier.session.clone();
        let id = f.stream.stream_id;
        let g = f.data.carrier.generation;
        let frame = if reset {
            Frame::reset(
                key.epoch,
                g,
                id,
                1,
                0,
                tunnel_protocol::reset_reason::CANCELLED,
            )
        } else {
            Frame::fin(key.epoch, g, id, 1, 0)
        };
        f.data.close_for_disconnect();
        f.receive(frame).await;
        assert_eq!(m4_37_session_close_code(&mut f.control), None);
        let stream = &f.actor.sessions[&key.scope()].streams[&id];
        assert_eq!(
            stream
                .sequence
                .direction(Direction::ConnectorToRelay)
                .recv_contiguous(),
            1
        );
        assert_eq!(
            stream
                .sequence
                .direction(Direction::RelayToConnector)
                .last_emitted(),
            0
        );
        assert!(stream.pending_terminal.is_some());
        f.recover().await;
    }
}

#[tokio::test]
async fn a_close_only_applies_to_its_physical_carrier_and_episode() {
    let mut f = Fixture::open().await;
    let mut stale = f.data.carrier.clone();
    let key = stale.session.clone();
    stale.connection_id.push_str("-stale");
    f.data.close_for_disconnect();
    f.actor.disconnect_data(stale).await;
    assert!(f.actor.sessions[&key.scope()].active_carrier.is_some());
    f.recover().await;
    let episode = f.actor.sessions[&key.scope()]
        .rotation
        .as_ref()
        .expect("rotation")
        .attempt
        .clone();
    f.recover().await;
    assert_eq!(
        f.actor.sessions[&key.scope()]
            .rotation
            .as_ref()
            .expect("rotation")
            .attempt,
        episode
    );
}

#[tokio::test]
async fn unannounced_writer_drop_still_fences_a_rotating_session() {
    let Fixture {
        mut actor,
        mut control,
        data,
        stream,
    } = Fixture::open().await;
    let carrier = data.carrier.clone();
    let key = carrier.session.clone();
    drop(data);
    let fin = Frame::fin(key.epoch, carrier.generation, stream.stream_id, 1, 0);
    actor
        .inbound_data(carrier, fin.encode().expect("FIN"))
        .await;
    assert!(!actor.sessions.contains_key(&key.scope()));
    assert_eq!(
        m4_37_session_close_code(&mut control).as_deref(),
        Some(REVERSE_CHANNEL_UNAVAILABLE_REASON)
    );
}

#[tokio::test]
async fn recovery_cannot_outlive_the_control_connection() {
    let mut f = Fixture::open().await;
    let carrier = f.data.carrier.clone();
    let key = carrier.session.clone();
    f.data.close_for_disconnect();
    drop(f.control);
    f.actor.disconnect_data(carrier).await;
    assert!(!f.actor.sessions.contains_key(&key.scope()));
    assert_eq!(
        f.actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some(CONTROL_CLOSED_REASON)
    );
}

#[tokio::test]
async fn cursor_beyond_the_emitted_fence_cannot_prune_retained_data_before_close() {
    let mut f = Fixture::open().await;
    let key = f.data.carrier.session.clone();
    let id = f.stream.stream_id;
    let direction = Direction::RelayToConnector;
    let frame = Frame::data(key.epoch, 1, id, 1, 0, vec![1]);
    f.stream_mut()
        .sequence
        .send_frame(direction, &frame)
        .unwrap();
    f.data.close_for_disconnect();
    f.recover().await;
    let before = f.stream_mut().sequence.snapshot();
    let sent = before.direction(direction);
    assert!(sent.replay_bytes > 0);
    assert_eq!((sent.last_emitted, sent.peer_acked), (1, 0));
    let mut peer = StreamState::new(id, wire::M2_INITIAL_WINDOW_BYTES as u64)
        .unwrap()
        .snapshot();
    let cursor = &mut peer.directions[direction_index(direction)];
    cursor.recv_contiguous = sent.last_emitted + 1;
    cursor.delivered_contiguous = cursor.recv_contiguous;
    cursor.received_bytes = sent.sent_bytes;
    let (_, rx) = f.attach_candidate(8, &peer);
    let session = f.actor.session_mut(&key).unwrap();
    assert!(matches!(
        RelayActor::begin_recovery_replay(session),
        Err(RelayError::Protocol(_))
    ));
    assert_eq!(session.streams[&id].sequence.snapshot(), before);
    let recovery = session
        .rotation
        .as_ref()
        .unwrap()
        .recovery
        .as_ref()
        .unwrap();
    assert!(recovery.replay.is_none());
    assert!(!recovery.progress.ready_sent());
    assert!(rx.is_empty());
}

#[tokio::test]
async fn retained_replay_pressure_resumes_at_the_last_accepted_frame() {
    check_replay_pressure(1, 0).await;
}

#[tokio::test]
async fn replay_preserves_feedback_slots_even_on_small_writers() {
    check_replay_pressure(3, 2).await;
    check_replay_pressure(128, CARRIER_FEEDBACK_SLOTS).await;
}

async fn check_replay_pressure(capacity: usize, reserve: usize) {
    let mut f = Fixture::open().await;
    let key = f.data.carrier.session.clone();
    let id = f.stream.stream_id;
    let credit = crate::wire::M2_INITIAL_WINDOW_BYTES as u64;
    let peer = StreamState::new(id, credit)
        .expect("peer stream")
        .snapshot();
    {
        let stream = f.stream_mut();
        for sequence in 1..=3 {
            let frame = Frame::data(key.epoch, 1, id, sequence, 0, vec![1]);
            stream
                .sequence
                .send_frame(Direction::RelayToConnector, &frame)
                .expect("retain");
        }
    }
    f.data.close_for_disconnect();
    f.recover().await;
    let (generation, mut rx) = f.attach_candidate(capacity, &peer);
    // Leave one slot for replay alongside the feedback reserve. Each
    // receive below frees exactly one more slot for the next sequence.
    let candidate = f.actor.sessions[&key.scope()]
        .rotation
        .as_ref()
        .expect("rotation")
        .candidate
        .as_ref()
        .expect("candidate");
    let _held: Vec<_> = (0..capacity - reserve - 1)
        .map(|_| candidate.tx.clone().try_reserve_owned().expect("hold slot"))
        .collect();
    for sequence in 1..=3 {
        // No slot opens between these two turns.
        for _ in 0..2 {
            f.actor.prepare_recovery_plans(&key).await;
            let session = &f.actor.sessions[&key.scope()];
            let rotation = session.rotation.as_ref().expect("rotation");
            assert_eq!(rx.capacity(), reserve);
            assert_eq!(rotation.replayed_frames, sequence);
            assert_eq!(session.total_replayed_frames, sequence);
            assert!(
                !rotation
                    .recovery
                    .as_ref()
                    .expect("pending ACK")
                    .progress
                    .ready_sent()
            );
        }
        let DataOutbound::Binary(mut bytes) = rx.try_recv().expect("replay") else {
            panic!("unexpected non-frame during replay");
        };
        let frame = Frame::decode(bytes.as_slice()).expect("decode");
        bytes.release();
        assert_eq!(
            (frame.stream_id, frame.generation, frame.sequence),
            (id, generation, sequence)
        );
    }
    f.actor.prepare_recovery_plans(&key).await;
    assert!(rx.is_empty());
    assert_eq!(f.actor.sessions[&key.scope()].total_replayed_frames, 3);
}

/// Supply the peer's final READY pair from the frames it actually saw,
/// after the real candidate ACK has allowed the actor to send READY.
async fn activate_after_replay(f: &mut Fixture, peers: &[StreamSnapshot], generation: u64) {
    let key = f.data.carrier.session.clone();
    let session = &f.actor.sessions[&key.scope()];
    let verdicts = peers
        .iter()
        .map(|peer| {
            let plan = session.streams[&peer.stream_id]
                .sequence
                .reconcile_ranges(peer)
                .expect("same history");
            ValidatedRecovery::from_sequence_ranges(&plan).expect("verdict")
        })
        .collect();
    let recovery = f
        .actor
        .session_mut(&key)
        .unwrap()
        .rotation
        .as_mut()
        .unwrap()
        .recovery
        .as_mut()
        .unwrap();
    assert!(recovery.progress.ready_sent());
    for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
        let index = direction_index(direction);
        for peer in peers {
            let id = peer.stream_id;
            let entry = ResumeDirectionState::from_sequence_snapshot(id, peer.direction(direction))
                .unwrap();
            recovery.ready_remote_snapshots[index].insert(id, entry);
        }
        recovery
            .progress
            .on_event(RecoveryEvent::RemoteReady(index))
            .unwrap();
    }
    f.actor.activate_recovery(&key, verdicts).await;
    assert_eq!(f.actor.sessions[&key.scope()].generation, generation);
}

#[tokio::test]
async fn borrowed_replay_leaves_the_siblings_advertised_receive_space_available() {
    const RESPONSE: usize = 4096;
    let mut f = Fixture::open().await;
    let _watchers = f.attach_http();
    let (sibling, _sibling_watchers) = f.add_http_sibling().await;
    let key = f.data.carrier.session.clone();
    let id = f.stream.stream_id;
    let other = sibling.stream_id;
    let credit = wire::M2_INITIAL_WINDOW_BYTES as u64;
    let mut peer = StreamState::new(id, credit).unwrap();
    let mut returning = StreamState::new(other, credit).unwrap();
    let response = Frame::data(
        key.epoch,
        f.data.carrier.generation,
        other,
        1,
        0,
        vec![0x37; RESPONSE],
    );
    returning
        .send_frame(Direction::ConnectorToRelay, &response)
        .unwrap();
    let mut upload = f.write_http(&vec![0x43; tunnel_protocol::MAX_PAYLOAD_LEN]);
    assert!(matches!(upload.try_recv(), Ok(Ok(HttpWrite::Accepted))));
    assert_eq!(m6c160_drain_kinds(&mut f.data.rx), [FrameKind::Data]);
    f.data.close_for_disconnect();
    f.recover().await;
    while f.control.rx.try_recv().is_ok() {}
    let (generation, mut rx) = f.attach_candidate(8, &peer.snapshot());
    let session = f.actor.session_mut(&key).unwrap();
    let rotation = session.rotation.as_mut().unwrap();
    let carrier = CarrierKey {
        session: key.clone(),
        generation,
        connection_id: rotation
            .candidate
            .as_ref()
            .unwrap()
            .context
            .connection_id
            .clone(),
    };
    let recovery = rotation.recovery.as_mut().unwrap();
    let snapshot = returning.snapshot();
    for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
        recovery.remote_snapshots[direction_index(direction)].insert(
            other,
            ResumeDirectionState::from_sequence_snapshot(other, snapshot.direction(direction))
                .unwrap(),
        );
    }
    RelayActor::begin_recovery_replay(session).unwrap();
    let budget = session.queue_budget.clone();
    let held = budget.data_limit() - budget.used() - RESPONSE;
    assert!(budget.reserve_data(held));
    f.actor.prepare_recovery_plans(&key).await;
    let DataOutbound::Binary(outgoing) = rx.try_recv().expect("outgoing replay") else {
        panic!("expected upload");
    };
    let (bytes, charge) = outgoing.into_parts();
    assert_eq!(bytes.len(), tunnel_protocol::MAX_FRAME_LEN);
    assert_eq!(budget.used(), budget.data_limit() - RESPONSE + bytes.len());
    // B's replay has ACK zero. The in-flight A copy must not be paid
    // for by discarding B's last 4,096 bytes or resetting that stream.
    f.actor
        .inbound_data(
            carrier.clone(),
            response.encode_for_carrier(key.epoch, generation).unwrap(),
        )
        .await;
    let stream = &f.actor.sessions[&key.scope()].streams[&other];
    assert!(!stream.terminal);
    assert!(
        !stream
            .sequence
            .direction(Direction::ConnectorToRelay)
            .discarding_data()
    );
    assert_eq!(stream.budget_bytes, RESPONSE);
    let DataOutbound::Binary(mut feedback) = rx.try_recv().expect("sibling ACK") else {
        panic!("expected ACK");
    };
    let ack = Frame::decode(feedback.as_slice()).unwrap();
    assert_eq!(
        (ack.stream_id, ack.kind, ack.ack),
        (other, FrameKind::Ack, 1)
    );
    returning
        .receive_frame(Direction::RelayToConnector, &ack)
        .unwrap();
    feedback.release();
    assert_eq!(budget.used(), budget.data_limit() + bytes.len());
    assert!(!budget.reserve_data(1));
    let room = budget.limit() - budget.used();
    assert!(budget.reserve_control(room));
    assert!(!budget.reserve_control(1));
    budget.release(room);
    peer.receive_frame(Direction::RelayToConnector, &Frame::decode(&bytes).unwrap())
        .unwrap();
    drop(charge);
    assert_eq!(budget.used(), budget.data_limit());
    f.actor
        .inbound_data(
            carrier,
            Frame::ack(key.epoch, generation, id, 1).encode().unwrap(),
        )
        .await;
    activate_after_replay(&mut f, &[peer.snapshot(), returning.snapshot()], generation).await;
    let (send, mut reply) = oneshot::channel();
    f.actor
        .read_http_stream(&key, other, &sibling.operation_id, send);
    assert_eq!(reply.try_recv(), Ok(HttpRead::Data(response.payload)));
    while f.control.rx.try_recv().is_ok() {}
    let _ = m6c160_drain_kinds(&mut rx);
    budget.release(held);
    assert_eq!(budget.used(), 0);
}

#[test]
fn refused_or_dropped_borrowed_replay_returns_the_entire_reservation() {
    let budget = QueueBudget::new(2 * RESERVED_CONTROL_BYTES);
    let (tx, mut rx) = mpsc::channel(1);
    let held = budget.data_limit() - 1;
    assert!(budget.reserve_data(held));
    tx.try_send(DataOutbound::Close).unwrap();
    let replay = || queue_replay(&tx, &budget, vec![0x41; tunnel_protocol::MAX_FRAME_LEN]);
    assert_eq!(replay(), Err(QueueRefusal::Full));
    assert_eq!(budget.used(), held);
    assert!(matches!(rx.try_recv(), Ok(DataOutbound::Close)));
    assert!(replay().is_ok());
    assert_eq!(budget.used(), held + tunnel_protocol::MAX_FRAME_LEN);
    assert_eq!(replay(), Err(QueueRefusal::Budget));
    drop(rx);
    assert_eq!(budget.used(), held);
    assert_eq!(replay(), Err(QueueRefusal::Closed));
    assert_eq!(budget.used(), held);
    assert_eq!(budget.usage.writer_bytes.load(Ordering::Acquire), 0);
    budget.release(held);
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn byte_saturated_recovery_replays_data_and_terminals_before_unfreezing() {
    for terminal in [false, true] {
        let mut f = Fixture::open().await;
        let _watchers = f.attach_http();
        let key = f.data.carrier.session.clone();
        let id = f.stream.stream_id;
        let payload = vec![0x5a; tunnel_protocol::MAX_PAYLOAD_LEN];
        let mut prefix = f.write_http(&payload);
        assert!(matches!(prefix.try_recv(), Ok(Ok(HttpWrite::Accepted))));
        let mut expected = vec![FrameKind::Data];
        if terminal {
            assert!(f.finish_http());
            assert!(
                f.actor
                    .reset_http_stream(
                        &key,
                        id,
                        &f.stream.operation_id,
                        tunnel_protocol::reset_reason::CANCELLED
                    )
                    .accepted
            );
            expected.extend([FrameKind::Fin, FrameKind::Reset]);
        }
        assert_eq!(m6c160_drain_kinds(&mut f.data.rx), expected);
        f.data.close_for_disconnect();
        f.recover().await;
        while f.control.rx.try_recv().is_ok() {}
        if terminal {
            // The original RESET is already sequenced. Cleanup during the
            // freeze must neither park a second RESET nor send a CANCEL.
            assert!(f.actor.close_echo_stream(&key, id, &f.stream.operation_id));
            assert!(f.stream_mut().pending_terminal.is_none());
            assert!(f.control.rx.is_empty());
        }
        let mut suffix = (!terminal).then(|| f.write_http(b"after"));
        let budget = f.actor.sessions[&key.scope()].queue_budget.clone();
        // Stand in for the remaining frozen siblings. None may release its
        // charge until the replacement activates. All writer slots are free.
        let siblings = budget.data_limit() - budget.used();
        assert!(budget.reserve_data(siblings));
        let mut peer = StreamState::new(id, wire::M2_INITIAL_WINDOW_BYTES as u64).unwrap();
        let (generation, mut rx) = f.attach_candidate(8, &peer.snapshot());
        let candidate = f.actor.sessions[&key.scope()]
            .rotation
            .as_ref()
            .unwrap()
            .candidate
            .as_ref()
            .unwrap();
        let carrier = CarrierKey {
            session: key.clone(),
            generation,
            connection_id: candidate.context.connection_id.clone(),
        };
        let last = expected.len() as u64;
        for (index, kind) in expected.into_iter().enumerate() {
            f.actor.prepare_recovery_plans(&key).await;
            f.actor.prepare_recovery_plans(&key).await;
            assert_eq!(rx.len(), 1, "only one copy may cross the data limit");
            let DataOutbound::Binary(mut bytes) = rx.try_recv().expect("replay") else {
                panic!("expected a replay frame");
            };
            assert_eq!(budget.used(), budget.data_limit() + bytes.as_slice().len());
            let protected = tunnel_protocol::MAX_CONTROL_MESSAGE_BYTES
                + CARRIER_FEEDBACK_SLOTS * (tunnel_protocol::HEADER_LEN + size_of::<u16>());
            assert!(budget.reserve_control(protected));
            assert!(budget.used() <= budget.limit());
            budget.release(protected);
            let frame = Frame::decode(bytes.as_slice()).unwrap();
            bytes.release();
            assert_eq!(
                (frame.generation, frame.sequence, frame.kind),
                (generation, index as u64 + 1, kind)
            );
            if kind == FrameKind::Data {
                assert_eq!(frame.payload, payload);
            }
            peer.receive_frame(Direction::RelayToConnector, &frame)
                .unwrap();
            assert_eq!(budget.used(), budget.data_limit());
        }
        assert_eq!(f.actor.sessions[&key.scope()].total_replayed_frames, last);
        assert!(rx.is_empty());
        f.actor
            .inbound_data(
                carrier,
                Frame::ack(key.epoch, generation, id, last)
                    .encode()
                    .unwrap(),
            )
            .await;
        activate_after_replay(&mut f, &[peer.snapshot()], generation).await;
        if let Some(reply) = suffix.as_mut() {
            assert!(matches!(reply.try_recv(), Ok(Ok(HttpWrite::Accepted))));
        }
        let mut sent = Vec::new();
        while let Ok(DataOutbound::Binary(mut bytes)) = rx.try_recv() {
            let frame = Frame::decode(bytes.as_slice()).unwrap();
            bytes.release();
            if frame.sequence != 0 {
                sent.push((frame.sequence, frame.payload));
            }
        }
        if terminal {
            assert!(sent.is_empty());
        } else {
            assert_eq!(sent, [(2, b"after".to_vec())]);
        }
        while f.control.rx.try_recv().is_ok() {}
        budget.release(siblings);
        assert_eq!(budget.used(), if terminal { 0 } else { 5 });
    }
}

#[tokio::test]
async fn announced_loss_holds_http_upload_until_activation_without_double_charging() {
    let mut f = Fixture::open().await;
    let _watchers = f.attach_http();
    let initial = f.stream_mut().budget_bytes;
    let original = f.stream_mut().sequence.snapshot();
    f.data.close_for_disconnect();
    let mut first = f.write_http(b"one");
    for _ in 0..3 {
        f.actor.retry_writer_held_http();
    }
    assert!(matches!(
        first.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert_eq!(f.actor.snapshot().http_writer_reparks, 0);
    assert_eq!(f.stream_mut().budget_bytes, initial + 3);
    f.recover().await;
    let mut second = f.write_http(b"two");
    assert!(f.finish_http());
    assert_eq!(f.stream_mut().pending_record_bytes, 6);
    assert_eq!(f.stream_mut().sequence.snapshot(), original);
    let mut rx = f.activate_empty().await;
    assert!(matches!(first.try_recv(), Ok(Ok(HttpWrite::Accepted))));
    assert!(matches!(second.try_recv(), Ok(Ok(HttpWrite::Accepted))));
    let mut frames = Vec::new();
    while let Ok(DataOutbound::Binary(mut bytes)) = rx.try_recv() {
        let frame = Frame::decode(bytes.as_slice()).expect("successor frame");
        bytes.release();
        if frame.sequence > 0 {
            frames.push((frame.sequence, frame.kind, frame.payload));
        }
    }
    assert_eq!(
        frames,
        [
            (1, FrameKind::Data, b"one".to_vec()),
            (2, FrameKind::Data, b"two".to_vec()),
            (3, FrameKind::Fin, Vec::new())
        ]
    );
    assert_eq!(f.stream_mut().pending_record_bytes, 0);
    assert_eq!(f.stream_mut().budget_bytes, initial + 6);
    assert!(f.stream_mut().pending_terminal.is_none());
    assert!(f.actor.http_maintenance.writer_held.is_empty());
}

#[tokio::test]
async fn cleanup_during_recovery_keeps_the_adapter_reset_without_a_cancel() {
    let mut f = Fixture::open().await;
    let _watchers = f.attach_http();
    let key = f.data.carrier.session.clone();
    let id = f.stream.stream_id;
    let operation = f.stream.operation_id.clone();
    let reason = tunnel_protocol::reset_reason::ADAPTER_FAILURE;
    f.data.close_for_disconnect();
    f.recover().await;
    let control = &f.actor.sessions[&key.scope()].control_tx;
    while control.try_send(ControlOutbound::Close).is_ok() {}
    assert!(
        f.actor
            .reset_http_stream(&key, id, &operation, reason)
            .accepted
    );
    assert!(f.actor.close_echo_stream(&key, id, &operation));
    f.actor
        .refresh_http_session_state(HttpMaintenanceScope::None)
        .await;
    assert_eq!(f.actor.snapshot().http_cancel_refusals, [0; 4]);
    assert_eq!(
        f.stream_mut().pending_terminal,
        Some(Terminal::Reset(reason))
    );
    while f.control.rx.try_recv().is_ok() {}

    let mut successor = f.activate_empty().await;
    let DataOutbound::Binary(mut bytes) = successor.try_recv().expect("deferred RESET") else {
        panic!("expected a frame");
    };
    let frame = Frame::decode(bytes.as_slice()).unwrap();
    bytes.release();
    assert_eq!(
        (frame.stream_id, frame.sequence, frame.kind),
        (id, 1, FrameKind::Reset)
    );
    assert_eq!(frame.reset_reason().unwrap(), Some(reason));
    assert!(f.stream_mut().pending_terminal.is_none());
    assert!(
        m6c160_drain_kinds(&mut successor)
            .iter()
            .all(|kind| *kind == FrameKind::WindowUpdate)
    );

    // The recovered session can still admit and serve a request.
    while f.control.rx.try_recv().is_ok() {}
    let (sibling, _watchers) = f.add_http_sibling().await;
    let (tx, mut reply) = oneshot::channel();
    f.actor.write_echo_stream(
        key,
        sibling.stream_id,
        sibling.operation_id.clone(),
        b"after".to_vec(),
        StreamWriteReply::Http(tx),
    );
    assert!(matches!(reply.try_recv(), Ok(Ok(HttpWrite::Accepted))));
    assert_eq!(m6c160_drain_kinds(&mut successor), [FrameKind::Data]);
}

#[tokio::test]
async fn cancelled_upload_during_recovery_releases_both_parked_chunks_and_replaces_fin() {
    let mut f = Fixture::open().await;
    let _watchers = f.attach_http();
    let initial = f.stream_mut().budget_bytes;
    let key = f.data.carrier.session.clone();
    let id = f.stream.stream_id;
    let operation = f.stream.operation_id.clone();

    f.data.close_for_disconnect();
    let mut first = f.write_http(b"one");
    f.recover().await;
    let mut second = f.write_http(b"two");
    assert!(f.finish_http());
    assert_eq!(f.stream_mut().budget_bytes, initial + 6);
    assert_eq!(f.stream_mut().pending_terminal, Some(Terminal::Fin));
    for _ in 0..2 {
        assert!(f.actor.close_echo_stream(&key, id, &operation));
        assert_eq!(f.stream_mut().budget_bytes, initial);
        assert!(f.stream_mut().pending_records.is_empty());
        assert_eq!(
            f.stream_mut().pending_terminal,
            Some(Terminal::Reset(tunnel_protocol::reset_reason::CANCELLED))
        );
    }
    for reply in [&mut first, &mut second] {
        assert!(matches!(
            reply.try_recv(),
            Ok(Err(EchoOutcome::Failure { .. }))
        ));
    }
    let mut successor = f.activate_empty().await;
    let kinds = m6c160_drain_kinds(&mut successor);
    assert_eq!(
        kinds
            .into_iter()
            .filter(|kind| *kind != FrameKind::WindowUpdate)
            .collect::<Vec<_>>(),
        [FrameKind::Reset]
    );
    assert!(f.stream_mut().pending_terminal.is_none());
    assert_eq!(f.stream_mut().pending_record_bytes, 0);
}

#[tokio::test]
async fn announced_loss_accepts_a_lone_http_fin_for_the_replacement() {
    let mut f = Fixture::open().await;
    let _watchers = f.attach_http();
    f.data.close_for_disconnect();
    assert!(f.finish_http());
    assert_eq!(f.stream_mut().pending_terminal, Some(Terminal::Fin));
    f.recover().await;
    let mut rx = f.activate_empty().await;
    assert_eq!(m6c160_drain_kinds(&mut rx).first(), Some(&FrameKind::Fin));
    assert!(f.stream_mut().pending_terminal.is_none());
}

#[tokio::test]
async fn activation_keeps_an_unauthorized_record_in_the_charged_fifo() {
    let mut f = Fixture::open().await;
    let _watchers = f.attach_http();
    let initial = f.stream_mut().budget_bytes;
    f.data.close_for_disconnect();
    f.recover().await;
    let mut response = f.write_http(b"deferred");
    f.stream_mut().authorized_until = None;
    let mut rx = f.activate_empty().await;
    assert!(matches!(
        response.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(!m6c160_drain_kinds(&mut rx).contains(&FrameKind::Data));
    assert_eq!(f.stream_mut().pending_record_bytes, 8);
    assert_eq!(f.stream_mut().budget_bytes, initial + 8);
    f.stream_mut().authorized_until = Some(Instant::now() + Duration::from_secs(30));
    f.actor.flush_frozen_writes(&f.data.carrier.session);
    assert!(matches!(response.try_recv(), Ok(Ok(HttpWrite::Accepted))));
    assert_eq!(m6c160_drain_kinds(&mut rx), [FrameKind::Data]);
    assert_eq!(f.stream_mut().budget_bytes, initial + 8);
}

#[tokio::test]
async fn announced_loss_defers_peer_terminal_until_activation() {
    let mut f = Fixture::open().await;
    let key = f.data.carrier.session.clone();
    let id = f.stream.stream_id;
    let terminal = Terminal::Reset(tunnel_protocol::reset_reason::CANCELLED);

    f.data.close_for_disconnect();
    assert!(f.actor.queue_peer_terminal_reply(&key, id, terminal));
    // A queued ACK or timer can redrive before DisconnectData.
    f.actor.flush_pending_terminal(&key, id);
    let session = &f.actor.sessions[&key.scope()];
    assert_eq!(session.streams[&id].pending_terminal, Some(terminal));
    assert!(!session.streams[&id].terminal_fin_failure);
    assert!(session.terminal_fin_failure_deadline.is_idle());

    f.recover().await;
    let mut successor = f.activate_empty().await;
    // The stream is retained until both directions have closed. The
    // successor reissues its unchanged receive limit after the RESET.
    assert_eq!(
        m6c160_drain_kinds(&mut successor),
        [FrameKind::Reset, FrameKind::WindowUpdate]
    );
    assert!(f.stream_mut().pending_terminal.is_none());
}

#[tokio::test]
async fn announced_loss_defers_consumer_terminal_until_activation() {
    let mut f = Fixture::open().await;
    let key = f.data.carrier.session.clone();
    let id = f.stream.stream_id;
    let operation_id = f.stream.operation_id.clone();

    f.data.close_for_disconnect();
    assert!(f.actor.close_echo_stream(&key, id, &operation_id));
    // A queued ACK or timer can redrive before DisconnectData.
    f.actor.flush_pending_terminal(&key, id);
    let session = &f.actor.sessions[&key.scope()];
    assert_eq!(session.streams[&id].pending_terminal, Some(Terminal::Fin));
    assert!(!session.streams[&id].terminal_fin_failure);
    assert!(session.terminal_fin_failure_deadline.is_idle());

    f.recover().await;
    let mut successor = f.activate_empty().await;
    assert_eq!(m6c160_drain_kinds(&mut successor), [FrameKind::Fin]);
    assert!(f.stream_mut().pending_terminal.is_none());
}

#[tokio::test]
async fn announced_loss_defers_http_reset_and_keeps_scoped_cancel() {
    let mut f = Fixture::open().await;
    let _watchers = f.attach_http();
    let key = f.data.carrier.session.clone();
    let id = f.stream.stream_id;
    let operation_id = f.stream.operation_id.clone();
    let terminal = Terminal::Reset(tunnel_protocol::reset_reason::CANCELLED);

    f.data.close_for_disconnect();
    let outcome = f.actor.reset_http_stream(
        &key,
        id,
        &operation_id,
        tunnel_protocol::reset_reason::CANCELLED,
    );
    assert!(outcome.accepted);
    // A queued ACK or timer can redrive before DisconnectData.
    f.actor.flush_pending_terminal(&key, id);
    let session = &f.actor.sessions[&key.scope()];
    assert_eq!(session.streams[&id].pending_terminal, Some(terminal));
    assert!(!session.streams[&id].terminal_fin_failure);
    assert!(session.terminal_fin_failure_deadline.is_idle());

    let mut cancels = 0;
    while let Ok(outbound) = f.control.rx.try_recv() {
        let ControlOutbound::Text(mut text) = outbound else {
            continue;
        };
        let message = wire::parse_control(text.as_bytes()).expect("CANCEL decodes");
        text.release();
        if matches!(message, ControlMessage::Cancel(cancel) if cancel.stream_id == id) {
            cancels += 1;
        }
    }
    assert_eq!(cancels, 1, "announced loss still sends one scoped CANCEL");

    f.recover().await;
    let mut successor = f.activate_empty().await;
    // The stream is retained until both directions have closed. The
    // successor reissues its unchanged receive limit after the RESET.
    assert_eq!(
        m6c160_drain_kinds(&mut successor),
        [FrameKind::Reset, FrameKind::WindowUpdate]
    );
    assert!(f.stream_mut().pending_terminal.is_none());
}

#[tokio::test]
async fn announced_loss_does_not_clear_an_earlier_terminal_debt() {
    let mut f = Fixture::open().await;
    let key = f.data.carrier.session.clone();
    let id = f.stream.stream_id;
    let operation_id = f.stream.operation_id.clone();
    let data_tx = f.actor.sessions[&key.scope()]
        .data_tx()
        .cloned()
        .expect("carrier");
    let budget = f.actor.sessions[&key.scope()].queue_budget.clone();
    while data_tx.capacity() > 0 {
        assert!(budget.reserve_data(1));
        data_tx
            .try_send(DataOutbound::Binary(super::QueuedBytes::new(
                vec![0],
                budget.clone(),
            )))
            .expect("fill carrier");
    }

    let refused = Terminal::Reset(tunnel_protocol::reset_reason::ADAPTER_FAILURE);
    assert!(!f.actor.queue_peer_terminal_reply(&key, id, refused));
    assert!(
        f.actor.sessions[&key.scope()]
            .terminal_fin_failure_deadline
            .is_armed()
    );

    f.data.close_for_disconnect();
    assert!(f.actor.close_echo_stream(&key, id, &operation_id));
    assert!(
        f.actor.sessions[&key.scope()]
            .terminal_fin_failure_deadline
            .is_armed()
    );
}

#[tokio::test]
async fn ordinary_terminal_refusal_still_arms_failure_debt() {
    let mut peer = Fixture::open().await;
    let peer_key = peer.data.carrier.session.clone();
    let peer_id = peer.stream.stream_id;
    drop(peer.data);
    assert!(!peer.actor.queue_peer_terminal_reply(
        &peer_key,
        peer_id,
        Terminal::Reset(tunnel_protocol::reset_reason::ADAPTER_FAILURE),
    ));
    let peer_session = &peer.actor.sessions[&peer_key.scope()];
    assert!(peer_session.streams[&peer_id].terminal_fin_failure);
    assert!(peer_session.terminal_fin_failure_deadline.is_armed());

    let mut close = Fixture::open().await;
    let close_key = close.data.carrier.session.clone();
    let close_id = close.stream.stream_id;
    let close_operation = close.stream.operation_id.clone();
    drop(close.data);
    assert!(
        close
            .actor
            .close_echo_stream(&close_key, close_id, &close_operation)
    );
    let close_session = &close.actor.sessions[&close_key.scope()];
    assert!(close_session.streams[&close_id].terminal_fin_failure);
    assert!(close_session.terminal_fin_failure_deadline.is_armed());
}

#[tokio::test]
async fn unannounced_or_nonrecoverable_writer_loss_still_refuses_http() {
    for announced in [false, true] {
        let mut f = Fixture::open().await;
        let _watchers = f.attach_http();
        if announced {
            f.actor
                .session_mut(&f.data.carrier.session)
                .unwrap()
                .rotation = None;
            f.data.close_for_disconnect();
        } else {
            f.data.rx.close();
        }
        assert!(matches!(
            f.write_http(b"rejected").try_recv(),
            Ok(Err(EchoOutcome::Failure {
                code: "REVERSE_CHANNEL_UNAVAILABLE",
                ..
            }))
        ));
        assert!(f.stream_mut().pending_records.is_empty());
        assert!(!f.finish_http());
    }
}
