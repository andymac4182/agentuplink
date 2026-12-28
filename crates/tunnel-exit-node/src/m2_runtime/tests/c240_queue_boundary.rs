//! Valid-state C240 evidence. Expected green on the existing aggregate guard;
//! no pending, sequence, replay, or retained-byte counter is seeded to overflow.
use super::*;

const STREAM: u64 = 7;
const LIMIT: usize = 256 * 1024;
const BULK: usize = 192 * 1024;

struct Fixture {
    actor: M2Actor,
    key: CarrierKey,
    carrier: mpsc::Receiver<CarrierCommand>,
    control: mpsc::Receiver<crate::QueuedMessage>,
    sender: StreamState,
}

impl Fixture {
    fn new(frozen: bool) -> Self {
        let (mut actor, key, carrier, control) = test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        // Install a valid configuration while all byte-owning queues are
        // empty. The carrier and aggregate limits agree from the first frame.
        actor.config.limits.max_queue_bytes = LIMIT;
        actor.config.limits.grant_timeout_ms = 5_000;
        actor
            .config
            .validate()
            .expect("valid minimum queue profile");
        assert_eq!(actor.aggregate_retained_bytes(), 0);
        actor.data_budget = Arc::new(QueueBudget::new(LIMIT));
        assert_eq!(LIMIT - critical_reserved_bytes(LIMIT), BULK);
        let mut stream = test_stream();
        stream.sequence = StreamState::new(STREAM, LIMIT as u64).expect("receiver sequence");
        let now = Instant::now();
        let wall = SystemTime::now();
        stream.auth.deadline = DualDeadline::new(now, wall, Duration::from_secs(5))
            .expect("live bounded authorization challenge");
        stream.auth.operation_deadline = DualDeadline::new(now, wall, Duration::from_secs(60))
            .expect("live echo-stream operation");
        actor.streams.insert(STREAM, stream);
        actor.admission.apply(if frozen {
            AdmissionEvent::Freeze
        } else {
            AdmissionEvent::Resume
        });
        Self {
            actor,
            key,
            carrier,
            control,
            sender: StreamState::new(STREAM, LIMIT as u64).expect("sender sequence"),
        }
    }

    /// Exercise the limits selected by a real OPEN, including the
    /// asymmetric receive and replay sizes of a minimum-byte session.
    fn open_echo(&mut self, id: u64, operation: &str) -> AuthorizationConfirmed {
        self.actor.streams.remove(&id);
        let mut open = test_open(id);
        open.operation = operation.to_owned();
        open.initial_send_window = LIMIT as u64;
        open.initial_receive_window = LIMIT as u64;
        self.actor.handle_open(open).expect("admit echo");
        let messages = drain_control_messages(&mut self.control);
        let [
            ControlMessage::Opened(_),
            ControlMessage::AuthorizationChallenge(challenge),
        ] = messages.as_slice()
        else {
            panic!("expected OPENED and authorization challenge")
        };
        AuthorizationConfirmed::new(
            format!("c240-real-confirmation-{id}"),
            challenge.message_id.clone(),
            "session",
            1,
            id,
            challenge.challenge_id.clone(),
            challenge.nonce.clone(),
            challenge.permission_digest.clone(),
            challenge.grant_revision,
            5_000,
        )
    }

    fn data(&mut self, payload: Vec<u8>) -> Frame {
        let next = self
            .sender
            .direction(Direction::RelayToConnector)
            .last_emitted()
            + 1;
        let frame = Frame::data(1, 1, STREAM, next, 0, payload);
        self.sender
            .send_frame(Direction::RelayToConnector, &frame)
            .expect("peer generates a valid sequence within its credit/replay limits");
        frame
    }

    async fn deliver(&mut self, frame: &Frame) -> Result<(), ClientError> {
        self.actor
            .handle_carrier_message(
                self.key.clone(),
                Message::Binary(frame.encode().expect("valid protocol encoding").into()),
            )
            .await
    }

    fn live(&self) {
        let stream = &self.actor.streams[&STREAM];
        assert!(
            !stream
                .auth
                .deadline
                .expired_at(Instant::now(), SystemTime::now())
        );
        assert!(
            !stream
                .auth
                .operation_deadline
                .expired_at(Instant::now(), SystemTime::now())
        );
        assert!(
            !stream.auth.confirmed()
                && stream.auth.refresh_in_flight()
                && !stream.auth.invalidated()
        );
        assert_eq!(self.actor.auth_expired_streams, 0);
        assert_eq!(self.actor.expire_stream_calls, 0);
    }

    fn no_application_output(&mut self) {
        assert!(
            matches!(
                self.carrier.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ),
            "the carrier remains open with no DATA or RESET queued"
        );
        assert!(
            matches!(
                self.control.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ),
            "the control channel remains open with no invented response"
        );
        assert!(self.actor.pending_outputs.is_empty());
        assert_eq!(self.actor.pending_output_bytes, 0);
    }

    async fn fill(&mut self) {
        let mut payloads = Vec::new();
        for marker in 1..=3 {
            // Each payload is also a valid echo record, not just a valid DATA
            // envelope. Nothing reaches the adapter before confirmation.
            let payload = record(&vec![marker; MAX_PAYLOAD_LEN - M2_RECORD_HEADER_BYTES]);
            assert_eq!(payload.len(), MAX_PAYLOAD_LEN);
            let frame = self.data(payload.clone());
            self.deliver(&frame)
                .await
                .expect("DATA fits the actual bulk ceiling");
            payloads.push(payload);
            assert_eq!(
                self.actor.aggregate_retained_bytes(),
                payloads.len() * MAX_PAYLOAD_LEN
            );
            self.live();
        }
        assert_eq!(
            pending_payloads(&self.actor),
            payloads.iter().cloned().map(Some).collect::<Vec<_>>()
        );
    }
}

fn pending_payloads(actor: &M2Actor) -> Vec<Option<Vec<u8>>> {
    actor.streams[&STREAM]
        .pending
        .iter()
        .map(|input| match input {
            BufferedInput::Data(bytes) => Some(bytes.clone()),
            BufferedInput::Fin => None,
        })
        .collect()
}

// DirectionSnapshot exposes reorder frame/byte counts, not private payloads.
// The gap test separately checks every payload after legitimate gap closure.
#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    sequence: [tunnel_protocol::DirectionSnapshot; 2],
    ready: [Vec<Frame>; 2],
    pending: Vec<Option<Vec<u8>>>,
    pending_bytes: usize,
    record: Vec<u8>,
    record_expected: Option<usize>,
    auth_identity: (String, String, String, u64),
    auth_flags: [bool; 3],
    auth_deadlines: [(Instant, SystemTime, Instant, SystemTime); 2],
    terminals: [bool; 5],
    feedback: BTreeMap<u64, PendingCarrierControl>,
    aggregate: usize,
    carrier_bytes: usize,
    writes_frozen: bool,
}

fn snapshot(actor: &M2Actor) -> Snapshot {
    let stream = &actor.streams[&STREAM];
    let deadline = |value: DualDeadline| {
        (
            value.started,
            value.started_wall,
            value.monotonic,
            value.wall,
        )
    };
    Snapshot {
        sequence: [
            stream
                .sequence
                .direction(Direction::RelayToConnector)
                .snapshot(),
            stream
                .sequence
                .direction(Direction::ConnectorToRelay)
                .snapshot(),
        ],
        ready: [
            stream.sequence.ready_frames(Direction::RelayToConnector),
            stream.sequence.ready_frames(Direction::ConnectorToRelay),
        ],
        pending: pending_payloads(actor),
        pending_bytes: stream.pending_bytes,
        record: stream.record_buffer.clone(),
        record_expected: stream.record_expected,
        auth_identity: (
            stream.auth.challenge_id.clone(),
            stream.auth.nonce.clone(),
            stream.auth.permission_digest.clone(),
            stream.auth.grant_revision,
        ),
        auth_flags: [
            stream.auth.confirmed(),
            stream.auth.refresh_in_flight(),
            stream.auth.invalidated(),
        ],
        auth_deadlines: [
            deadline(stream.auth.deadline),
            deadline(stream.auth.operation_deadline),
        ],
        terminals: [
            stream.input.fin(),
            stream.input.reset(),
            stream.output.fin(),
            stream.output.reset(),
            stream.output.reset_queued(),
        ],
        feedback: actor.active.pending_controls.clone(),
        aggregate: actor.aggregate_retained_bytes(),
        carrier_bytes: actor.data_budget.current(),
        writes_frozen: actor.admission.writes_frozen(),
    }
}

async fn reject_without_mutation(fixture: &mut Fixture, frame: &Frame) {
    fixture.live();
    let before = snapshot(&fixture.actor);
    // Also pin propagation through the real event -> carrier -> decoded-frame
    // chain. The full socket supervisor is not started by this unit test.
    let error = fixture
        .actor
        .handle_event(ActorEvent::Data(CarrierEvent::Message {
            key: fixture.key.clone(),
            message: Box::new(Message::Binary(frame.encode().unwrap().into()).into()),
        }))
        .await
        .expect_err("bulk ceiling rejects the next payload byte");
    assert!(matches!(error, ClientError::QueueLimit));
    assert_eq!(error.code(), "RESOURCE_EXHAUSTED");
    assert!(
        !error.retryable(),
        "quota does not authorize an automatic replay/reconnect"
    );
    assert_eq!(
        snapshot(&fixture.actor),
        before,
        "rejected DATA must not mutate input, authorization, credit or terminals"
    );
    fixture.live();
    fixture.no_application_output();
}

#[tokio::test]
async fn c240_live_input_reaches_aggregate_limit_before_authorization_reset() {
    for frozen in [false, true] {
        let mut fixture = Fixture::new(frozen);
        fixture.fill().await;
        assert_eq!(fixture.actor.streams[&STREAM].pending_bytes, BULK);
        assert_eq!(
            fixture.actor.streams[&STREAM]
                .sequence
                .direction(Direction::RelayToConnector)
                .delivered_contiguous(),
            3
        );
        let extra = fixture.data(vec![0x5a]);
        reject_without_mutation(&mut fixture, &extra).await;
        assert_eq!(fixture.actor.aggregate_retained_bytes(), BULK);
        assert!(
            BULK + extra.payload.len() < LIMIT,
            "the later full-ceiling fallback is never reached"
        );
    }
}

async fn check_full_queue_duplicate(fixture: &mut Fixture) {
    let before = snapshot(&fixture.actor);
    let mut replay = fixture
        .sender
        .direction(Direction::RelayToConnector)
        .retained_frame(2)
        .expect("valid sequence")
        .expect("unacknowledged DATA")
        .clone();
    fixture.deliver(&replay).await.expect("same DATA again");
    assert_eq!(snapshot(&fixture.actor), before);
    fixture.no_application_output();

    replay.payload[M2_RECORD_HEADER_BYTES] ^= 1;
    assert!(matches!(
        fixture.deliver(&replay).await,
        Err(ClientError::Protocol(_))
    ));
    assert_eq!(snapshot(&fixture.actor), before);
    fixture.no_application_output();
}

#[tokio::test]
async fn duplicate_inside_a_full_receive_prefix_is_checked_without_another_charge() {
    for frozen in [false, true] {
        let mut fixture = Fixture::new(frozen);
        fixture.fill().await;
        check_full_queue_duplicate(&mut fixture).await;
        let extra = fixture.data(vec![0x5a]);
        reject_without_mutation(&mut fixture, &extra).await;
    }
}

#[tokio::test]
async fn c240_gap_bytes_move_through_ready_to_pending_without_double_charging() {
    let mut fixture = Fixture::new(false);
    let gap = fixture.data(Vec::new());
    let mut payloads = vec![Some(Vec::new())];
    for marker in 1..=3 {
        let payload = record(&vec![marker; MAX_PAYLOAD_LEN - M2_RECORD_HEADER_BYTES]);
        let frame = fixture.data(payload.clone());
        fixture
            .deliver(&frame)
            .await
            .expect("valid DATA waits above the gap");
        payloads.push(Some(payload));
    }
    let direction = fixture.actor.streams[&STREAM]
        .sequence
        .direction(Direction::RelayToConnector);
    assert_eq!(
        (
            direction.recv_contiguous(),
            direction.ready_bytes(),
            direction.reorder_bytes()
        ),
        (0, 0, BULK)
    );
    assert_eq!(fixture.actor.streams[&STREAM].pending_bytes, 0);
    assert_eq!(fixture.actor.aggregate_retained_bytes(), BULK);
    assert_eq!(fixture.actor.streams[&STREAM].buffered_sequences, [2, 3, 4]);
    check_full_queue_duplicate(&mut fixture).await;
    assert_eq!(fixture.actor.streams[&STREAM].buffered_sequences, [2, 3, 4]);
    let rejected = fixture.data(vec![0x33]);
    reject_without_mutation(&mut fixture, &rejected).await;
    // This is a newly delivered legitimate empty frame, not a replay of the
    // rejected payload. It closes the gap without allocating another byte.
    fixture
        .deliver(&gap)
        .await
        .expect("zero-payload gap closure releases accounted ready bytes");
    let direction = fixture.actor.streams[&STREAM]
        .sequence
        .direction(Direction::RelayToConnector);
    assert_eq!(
        (
            direction.recv_contiguous(),
            direction.delivered_contiguous()
        ),
        (4, 4)
    );
    assert_eq!((direction.ready_bytes(), direction.reorder_bytes()), (0, 0));
    assert!(fixture.actor.streams[&STREAM].buffered_sequences.is_empty());
    assert_eq!(fixture.actor.streams[&STREAM].pending_bytes, BULK);
    assert_eq!(pending_payloads(&fixture.actor), payloads);
    assert_eq!(fixture.actor.aggregate_retained_bytes(), BULK);
    fixture.live();
    fixture.no_application_output();
}

async fn send_confirmation(fixture: &mut Fixture) {
    fixture
        .actor
        .handle_control(ControlMessage::AuthorizationConfirmed(
            AuthorizationConfirmed::new(
                "c240-confirmed",
                "challenge",
                "session",
                1,
                STREAM,
                "challenge",
                "nonce",
                "permission",
                1,
                5_000,
            ),
        ))
        .await
        .expect("live matching confirmation");
    assert!(fixture.actor.streams[&STREAM].auth.confirmed());
}

async fn confirm(fixture: &mut Fixture) {
    send_confirmation(fixture).await;
    assert!(fixture.actor.streams[&STREAM].pending.is_empty());
    assert_eq!(fixture.actor.streams[&STREAM].pending_bytes, 0);
}

async fn drain_accepted(fixture: &mut Fixture, expected: &[u8]) {
    let direction = Direction::ConnectorToRelay;
    let mut received = Vec::new();
    let mut through = 0;
    // Three records and at most one extra frame for the first
    // suffix. Advancing requires only real writer releases and ACKs.
    for _ in 0..4 {
        fixture.actor.progress_pending_outputs().await.unwrap();
        assert!(fixture.actor.aggregate_retained_bytes() <= LIMIT);
        for frame in super::output_progress::drain_frames(&mut fixture.carrier) {
            assert_eq!(
                (frame.stream_id, frame.kind, frame.sequence),
                (STREAM, FrameKind::Data, through + 1)
            );
            fixture.sender.receive_frame(direction, &frame).unwrap();
            fixture
                .sender
                .mark_delivered(direction, frame.sequence)
                .unwrap();
            through = frame.sequence;
            received.extend_from_slice(&frame.payload);
            fixture
                .deliver(&Frame::ack(1, 1, STREAM, through))
                .await
                .unwrap();
        }
        assert_eq!(
            fixture.actor.aggregate_retained_bytes() + received.len(),
            expected.len()
        );
    }
    assert_eq!(received, expected);
    assert_eq!(fixture.actor.aggregate_retained_bytes(), 0);
    assert!(fixture.actor.pending_outputs.is_empty());
}

#[tokio::test]
async fn c240_reassembly_keeps_the_second_completed_record_charged() {
    let mut fixture = Fixture::new(false);
    let first = record(&vec![1; MAX_PAYLOAD_LEN - M2_RECORD_HEADER_BYTES]);
    let second = record(&vec![2; MAX_PAYLOAD_LEN - 8 - M2_RECORD_HEADER_BYTES]);
    let third = record(&vec![3; 65_400 - M2_RECORD_HEADER_BYTES]);
    let split = first.len() - 8;
    // The middle frame completes two records. Dropping the second
    // charge early admits a maximum-size first frame whose immutable
    // replay no longer fits once the remaining records enter the FIFO.
    let middle = [&first[split..], &second].concat();
    for payload in [first[..split].to_vec(), middle, third.clone()] {
        let frame = fixture.data(payload);
        fixture.deliver(&frame).await.unwrap();
    }
    let expected = [first, second, third].concat();
    assert_eq!(fixture.actor.aggregate_retained_bytes(), expected.len());
    confirm(&mut fixture).await;
    assert_eq!(fixture.actor.unframed_echo_bytes, 0);
    assert_eq!(fixture.actor.pending_output_bytes, expected.len());
    assert_eq!(fixture.actor.pending_outputs.len(), 3);
    assert_eq!(fixture.actor.data_budget.current(), 0);
    drain_accepted(&mut fixture, &expected).await;
}

#[tokio::test]
async fn c240_full_authorization_queue_transfers_and_drains_every_accepted_byte() {
    for frozen in [false, true] {
        for feedback in [false, true] {
            let mut fixture = Fixture::new(frozen);
            fixture.actor.config.limits.max_queue_frames = 3;
            fixture.actor.config.validate().unwrap();
            fixture.fill().await;
            let expected = pending_payloads(&fixture.actor)
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .concat();
            assert_eq!(expected.len(), BULK);
            if feedback {
                fixture
                    .actor
                    .flush_pending_carrier_controls_for_key(&fixture.key)
                    .unwrap();
                assert!(fixture.actor.data_budget.current() > 0);
            }
            let before = fixture.actor.aggregate_retained_bytes();
            confirm(&mut fixture).await;
            assert_eq!(fixture.actor.pending_output_bytes, BULK);
            assert_eq!(fixture.actor.aggregate_retained_bytes(), before);
            assert_eq!(fixture.actor.pending_outputs.len(), 3);
            assert_eq!(fixture.actor.admission.writes_frozen(), frozen);
            let prior = super::output_progress::drain_frames(&mut fixture.carrier);
            assert!(
                prior
                    .iter()
                    .all(|frame| matches!(frame.kind, FrameKind::Ack | FrameKind::WindowUpdate))
            );
            assert_eq!(fixture.actor.aggregate_retained_bytes(), BULK);

            // A refused first prefix cannot lose its suffix, take an extra
            // pending slot, or consume a stream sequence.
            fixture.actor.apply_admission(AdmissionEvent::Resume);
            let tx = fixture.actor.active.tx.clone();
            let held = tx.try_reserve_many(tx.max_capacity()).unwrap();
            fixture.actor.flush_pending_outputs().await.unwrap();
            assert_eq!(fixture.actor.pending_outputs.len(), 3);
            assert_eq!(
                fixture.actor.pending_outputs[0].payload,
                expected[..MAX_PAYLOAD_LEN]
            );
            assert_eq!(fixture.actor.pending_output_bytes, BULK);
            assert_eq!(fixture.actor.aggregate_retained_bytes(), BULK);
            let direction = Direction::ConnectorToRelay;
            assert_eq!(
                fixture.actor.streams[&STREAM]
                    .sequence
                    .direction(direction)
                    .last_emitted(),
                0
            );
            drop(held);

            drain_accepted(&mut fixture, &expected).await;
        }
    }
}

fn frozen_one_slot() -> Fixture {
    let mut fixture = Fixture::new(true);
    fixture.actor.config.limits.max_streams = 1;
    fixture.actor.config.limits.max_queue_frames = 1;
    fixture.actor.config.validate().unwrap();
    fixture.actor.streams.get_mut(&STREAM).unwrap().sequence = StreamState::with_limits(
        STREAM,
        LIMIT as u64,
        SequenceLimits::new(1, LIMIT, 1, LIMIT),
    )
    .unwrap();
    fixture
}

#[tokio::test]
async fn c240_one_fifo_slot_keeps_undispatched_input_charged_until_room_returns() {
    let mut fixture = frozen_one_slot();
    fixture.fill().await;
    let expected = pending_payloads(&fixture.actor)
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .concat();
    send_confirmation(&mut fixture).await;
    assert_eq!(fixture.actor.pending_outputs.len(), 1);
    assert_eq!(fixture.actor.pending_output_bytes, MAX_PAYLOAD_LEN);
    assert_eq!(
        fixture.actor.streams[&STREAM].pending_bytes,
        2 * MAX_PAYLOAD_LEN
    );
    assert_eq!(fixture.actor.aggregate_retained_bytes(), BULK);
    fixture.actor.apply_admission(AdmissionEvent::Resume);
    drain_accepted(&mut fixture, &expected).await;
    assert!(fixture.actor.streams[&STREAM].pending.is_empty());
}

#[tokio::test]
async fn c240_frozen_fifo_preserves_following_input_until_fin_or_peer_reset() {
    for reset in [false, true] {
        let mut fixture = frozen_one_slot();
        let first = [record(b"first"), record(b"second")].concat();
        let next = record(b"third");
        let later = record(b"fourth");
        for payload in [first.clone(), next.clone()] {
            let frame = fixture.data(payload);
            fixture.deliver(&frame).await.unwrap();
        }
        send_confirmation(&mut fixture).await;
        assert_eq!(fixture.actor.pending_outputs.len(), 1);
        assert_eq!(fixture.actor.pending_outputs[0].payload, first);
        assert_eq!(fixture.actor.streams[&STREAM].pending_bytes, next.len());
        let frame = fixture.data(later.clone());
        fixture.deliver(&frame).await.unwrap();
        let tail = [next, later].concat();
        assert_eq!(
            fixture.actor.aggregate_retained_bytes(),
            first.len() + tail.len()
        );
        let terminal = if reset {
            Frame::reset(1, 1, STREAM, 4, 0, M2_RESET_PROTOCOL)
        } else {
            Frame::fin(1, 1, STREAM, 4, 0)
        };
        fixture
            .sender
            .send_frame(Direction::RelayToConnector, &terminal)
            .unwrap();
        fixture.deliver(&terminal).await.unwrap();
        let stream = &fixture.actor.streams[&STREAM];
        if reset {
            assert!(stream.pending.is_empty());
            assert_eq!(fixture.actor.aggregate_retained_bytes(), first.len());
        } else {
            assert!(matches!(stream.pending.back(), Some(BufferedInput::Fin)));
            assert_eq!(stream.pending_bytes, tail.len());
        }

        fixture.actor.apply_admission(AdmissionEvent::Resume);
        let mut sent = Vec::new();
        for _ in 0..3 {
            fixture.actor.flush_pending_outputs().await.unwrap();
            for frame in super::output_progress::drain_frames(&mut fixture.carrier) {
                fixture
                    .deliver(&Frame::ack(1, 1, STREAM, frame.sequence))
                    .await
                    .unwrap();
                sent.push(frame);
            }
        }
        let mut expected = vec![Frame::data(1, 1, STREAM, 1, 4, first)];
        if reset {
            expected.push(Frame::reset(1, 1, STREAM, 2, 4, M2_RESET_PROTOCOL));
        } else {
            expected.push(Frame::data(1, 1, STREAM, 2, 4, tail));
            expected.push(Frame::fin(1, 1, STREAM, 3, 4));
        }
        assert_eq!(sent, expected);
        assert!(fixture.actor.pending_outputs.is_empty());
        assert!(fixture.actor.streams[&STREAM].pending.is_empty());
        assert_eq!(fixture.actor.aggregate_retained_bytes(), 0);
    }
}

#[tokio::test]
async fn c240_one_replay_slot_preserves_echo_then_fin_without_blocking_a_sibling() {
    let mut fixture = Fixture::new(false);
    fixture.actor.config.limits.max_streams = 4;
    fixture.actor.config.limits.max_queue_frames = 4;
    fixture.actor.config.validate().unwrap();
    // The negotiated queue is divided by the session stream count at OPEN.
    let limits = SequenceLimits::new(1, LIMIT / 4, 1, LIMIT / 4);
    fixture.actor.streams.get_mut(&STREAM).unwrap().sequence =
        StreamState::with_limits(STREAM, LIMIT as u64, limits).unwrap();
    let first = record(b"first");
    let second = record(b"second");
    for payload in [&first, &second] {
        let frame = fixture.data(payload.clone());
        fixture.deliver(&frame).await.unwrap();
    }
    confirm(&mut fixture).await;
    let sent = super::output_progress::drain_frames(&mut fixture.carrier);
    assert_eq!(sent, [Frame::data(1, 1, STREAM, 1, 2, first.clone())]);
    assert_eq!(fixture.actor.pending_output_bytes, second.len());
    assert_eq!(
        fixture.actor.aggregate_retained_bytes(),
        first.len() + second.len()
    );
    let fin = Frame::fin(1, 1, STREAM, 3, 0);
    fixture
        .sender
        .send_frame(Direction::RelayToConnector, &fin)
        .unwrap();
    fixture.deliver(&fin).await.unwrap();

    fixture.actor.apply_admission(AdmissionEvent::Freeze);
    fixture
        .actor
        .streams
        .insert(2, super::output_progress::confirmed_stream(2));
    let sibling = record(b"sibling");
    fixture
        .actor
        .emit_or_defer(PendingOutput {
            stream_id: 2,
            kind: FrameKind::Data,
            payload: sibling.clone(),
            reset_reason: None,
        })
        .await
        .unwrap();
    fixture.actor.apply_admission(AdmissionEvent::Resume);
    // A refused reservation must restore the skipped suffix in place.
    let tx = fixture.actor.active.tx.clone();
    let held = tx.try_reserve_many(tx.max_capacity()).unwrap();
    fixture.actor.flush_pending_outputs().await.unwrap();
    assert_eq!(
        fixture
            .actor
            .pending_outputs
            .iter()
            .map(|output| (output.stream_id, output.kind))
            .collect::<Vec<_>>(),
        [
            (STREAM, FrameKind::Data),
            (STREAM, FrameKind::Fin),
            (2, FrameKind::Data)
        ]
    );
    drop(held);
    assert_eq!(
        fixture.actor.progress_pending_outputs().await.unwrap(),
        WriterWait::Idle
    );
    assert_eq!(
        super::output_progress::drain_frames(&mut fixture.carrier),
        [Frame::data(1, 1, 2, 1, 0, sibling)]
    );
    fixture.deliver(&Frame::ack(1, 1, 2, 1)).await.unwrap();
    assert_eq!(
        fixture.actor.progress_pending_outputs().await.unwrap(),
        WriterWait::Idle
    );
    assert!(fixture.carrier.is_empty());
    assert_eq!(
        fixture.actor.aggregate_retained_bytes(),
        first.len() + second.len()
    );

    fixture.deliver(&Frame::ack(1, 1, STREAM, 1)).await.unwrap();
    fixture.actor.progress_pending_outputs().await.unwrap();
    assert_eq!(
        super::output_progress::drain_frames(&mut fixture.carrier),
        [
            Frame::data(1, 1, STREAM, 2, 3, second),
            Frame::fin(1, 1, STREAM, 3, 3)
        ]
    );
    fixture.deliver(&Frame::ack(1, 1, STREAM, 3)).await.unwrap();
    assert!(fixture.actor.pending_outputs.is_empty());
    assert_eq!(fixture.actor.aggregate_retained_bytes(), 0);
}

#[tokio::test]
async fn c240_real_open_accepts_a_single_relay_frame_larger_than_its_replay_share() {
    let mut fixture = Fixture::new(false);
    let confirmation = fixture.open_echo(STREAM, "echo_stream");
    let limits = fixture.actor.streams[&STREAM]
        .sequence
        .direction(Direction::RelayToConnector)
        .limits();
    assert_eq!(limits.max_replay_bytes, 4096);
    assert_eq!(limits.max_reorder_bytes, MAX_PAYLOAD_LEN);
    let expected = record(&vec![5; 8192 - M2_RECORD_HEADER_BYTES]);
    let frame = fixture.data(expected.clone());
    fixture.deliver(&frame).await.expect("one relay DATA frame");
    fixture
        .actor
        .handle_authorization_confirmed(confirmation)
        .await
        .unwrap();
    assert_eq!(fixture.actor.pending_output_bytes, expected.len());
    drain_accepted(&mut fixture, &expected).await;
    assert_eq!(
        fixture.actor.streams[&STREAM]
            .sequence
            .direction(Direction::ConnectorToRelay)
            .last_emitted(),
        2
    );

    let mut full = Fixture::new(false);
    let _confirmation = full.open_echo(STREAM, "echo_stream");
    full.fill().await;
    let excess = full.data(vec![1]);
    reject_without_mutation(&mut full, &excess).await;
}

#[tokio::test]
async fn c240_unary_echo_waits_behind_a_sibling_without_combining_requests() {
    let mut fixture = Fixture::new(false);
    fixture.actor.config.limits.max_queue_frames = 1;
    fixture.actor.config.limits.max_streams = 2;
    fixture.actor.config.validate().unwrap();
    let confirmation = fixture.open_echo(STREAM, "echo");
    fixture
        .actor
        .streams
        .get_mut(&STREAM)
        .unwrap()
        .export
        .device_canary = Some("!".into());
    fixture
        .actor
        .streams
        .insert(2, super::output_progress::confirmed_stream(2));
    let tx = fixture.actor.active.tx.clone();
    let held = tx.try_reserve_many(tx.max_capacity()).unwrap();
    let sibling = record(b"other");
    fixture
        .actor
        .emit_or_defer(PendingOutput {
            stream_id: 2,
            kind: FrameKind::Data,
            payload: sibling.clone(),
            reset_reason: None,
        })
        .await
        .unwrap();

    let first = fixture.data(b"a".to_vec());
    fixture.deliver(&first).await.unwrap();
    fixture
        .actor
        .handle_authorization_confirmed(confirmation)
        .await
        .unwrap();
    assert_eq!(fixture.actor.streams[&STREAM].pending_bytes, 1);
    let second = fixture.data(b"b".to_vec());
    fixture.deliver(&second).await.unwrap();
    let fin = Frame::fin(1, 1, STREAM, 3, 0);
    fixture
        .sender
        .send_frame(Direction::RelayToConnector, &fin)
        .unwrap();
    fixture.deliver(&fin).await.unwrap();
    assert_eq!(
        pending_payloads(&fixture.actor),
        [Some(vec![b'a']), Some(vec![b'b']), None]
    );
    assert_eq!(fixture.actor.aggregate_retained_bytes(), sibling.len() + 2);
    assert_eq!(fixture.actor.pending_outputs.len(), 1);

    drop(held);
    let mut sent = Vec::new();
    for _ in 0..3 {
        fixture.actor.progress_pending_outputs().await.unwrap();
        for frame in super::output_progress::drain_frames(&mut fixture.carrier) {
            if matches!(frame.kind, FrameKind::Ack | FrameKind::WindowUpdate) {
                continue;
            }
            fixture
                .deliver(&Frame::ack(1, 1, frame.stream_id, frame.sequence))
                .await
                .unwrap();
            sent.push(frame);
        }
    }
    assert_eq!(
        sent,
        [
            Frame::data(1, 1, 2, 1, 0, sibling),
            Frame::data(1, 1, STREAM, 1, 3, b"!a".to_vec()),
            Frame::data(1, 1, STREAM, 2, 3, b"!b".to_vec()),
            Frame::fin(1, 1, STREAM, 3, 3),
        ]
    );
    assert!(fixture.actor.pending_outputs.is_empty());
    assert!(fixture.actor.streams[&STREAM].pending.is_empty());
    assert_eq!(fixture.actor.aggregate_retained_bytes(), 0);
}

#[tokio::test]
async fn c240_canaries_wait_for_a_feedback_release_without_losing_accepted_input() {
    use futures_util::FutureExt as _;

    for frozen in [false, true] {
        let mut fixture = Fixture::new(false);
        fixture.actor.streams.remove(&STREAM);
        fixture.actor.config.limits.max_streams = 3;
        fixture.actor.config.validate().unwrap();
        let mut confirmations = Vec::new();
        let mut peers = Vec::new();
        let mut expected = Vec::new();
        let input = Direction::RelayToConnector;
        let output = Direction::ConnectorToRelay;
        for id in 1..=3 {
            confirmations.push(fixture.open_echo(id, "echo_stream"));
            fixture
                .actor
                .streams
                .get_mut(&id)
                .unwrap()
                .export
                .device_canary = Some("!".into());
            let body = vec![id as u8; MAX_PAYLOAD_LEN - M2_RECORD_HEADER_BYTES - 1];
            let frame = Frame::data(1, 1, id, 1, 0, record(&body));
            let mut peer = StreamState::new(id, LIMIT as u64).unwrap();
            peer.send_frame(input, &frame).unwrap();
            fixture.deliver(&frame).await.unwrap();
            peers.push(peer);
            expected.push(record(&[b"!".as_slice(), &body].concat()));
        }
        if frozen {
            fixture.actor.apply_admission(AdmissionEvent::Freeze);
        }
        assert_eq!(fixture.actor.aggregate_retained_bytes(), BULK - 3);
        let ack = Frame::ack(1, 1, 1, 1);
        fixture
            .actor
            .queue_reserved_carrier_bytes(&fixture.key, ack.encode().unwrap())
            .unwrap();
        for confirmation in confirmations {
            fixture
                .actor
                .handle_authorization_confirmed(confirmation)
                .await
                .expect("canary waits with the accepted input");
        }
        let actor = &mut fixture.actor;
        assert!(actor.pending_outputs.is_empty());
        assert_eq!(actor.retained_without_writer(), BULK - 3);
        assert_eq!(actor.pending_echo_growth, Some(1));
        for stream in actor.streams.values() {
            assert!(stream.auth.confirmed());
            assert_eq!(stream.pending_bytes, MAX_PAYLOAD_LEN - 1);
            assert_eq!(stream.pending.len(), 1);
            assert!(stream.record_buffer.is_empty());
            assert_eq!(stream.sequence.direction(output).last_emitted(), 0);
        }
        let wait = actor.progress_pending_outputs().await.unwrap();
        assert!(matches!(wait, WriterWait::Bytes(_)));
        assert!(
            wait.changed(&actor.active, &actor.data_budget)
                .now_or_never()
                .is_none()
        );
        assert_eq!(
            super::output_progress::drain_frames(&mut fixture.carrier),
            [ack]
        );
        // The release happened before this select arm was polled again.
        assert!(
            wait.changed(&actor.active, &actor.data_budget)
                .now_or_never()
                .is_some()
        );
        actor.progress_pending_outputs().await.unwrap();
        assert_eq!(actor.pending_echo_growth, None);
        assert_eq!(actor.retained_without_writer(), BULK);
        assert!(
            actor
                .streams
                .values()
                .all(|s| s.pending.is_empty() && s.pending_bytes == 0)
        );
        if frozen {
            assert_eq!(actor.pending_output_bytes, BULK);
            assert!(fixture.carrier.is_empty());
            actor.apply_admission(AdmissionEvent::Resume);
        }

        let mut received = vec![Vec::new(); 3];
        for _ in 0..6 {
            actor.progress_pending_outputs().await.unwrap();
            assert!(actor.aggregate_retained_bytes() <= LIMIT);
            for frame in super::output_progress::drain_frames(&mut fixture.carrier) {
                assert_eq!(frame.kind, FrameKind::Data);
                let index = frame.stream_id as usize - 1;
                peers[index].receive_frame(output, &frame).unwrap();
                peers[index].mark_delivered(output, frame.sequence).unwrap();
                received[index].extend_from_slice(&frame.payload);
                actor
                    .handle_frame(
                        fixture.key.clone(),
                        Frame::ack(1, 1, frame.stream_id, frame.sequence),
                    )
                    .await
                    .unwrap();
            }
        }
        assert_eq!(received, expected);
        assert!(actor.pending_outputs.is_empty());
        assert_eq!(actor.aggregate_retained_bytes(), 0);
    }
}

#[test]
fn c240_canary_growth_matches_reassembly_across_every_record_split() {
    let mut stream = test_stream();
    stream.export.device_canary = Some("xy".into());
    let input = [record(b""), record(b"a"), record(b"bc"), record(b"")].concat();
    for split in 0..=input.len() {
        stream.record_buffer.clear();
        stream.record_expected = None;
        parse_echo_records(
            &mut stream.record_buffer,
            &mut stream.record_expected,
            "xy",
            &input[..split],
        )
        .unwrap();
        let growth = stream.echo_growth(&input[split..]);
        let completed = parse_echo_records(
            &mut stream.record_buffer,
            &mut stream.record_expected,
            "xy",
            &input[split..],
        )
        .unwrap();
        assert_eq!(growth, 2 * completed.len(), "split at {split}");
    }
}

#[tokio::test]
async fn c240_reassembled_echo_drains_in_stream_sized_replay_prefixes() {
    let mut fixture = Fixture::new(true);
    // A minimum-byte session with 64 streams and 128 frames has two
    // slots and 4 KiB of replay per stream. Its input record can span
    // several independently accepted and delivered DATA frames.
    let room = LIMIT / 64;
    let limits = SequenceLimits::new(2, room, 2, room);
    fixture.actor.streams.get_mut(&STREAM).unwrap().sequence =
        StreamState::with_limits(STREAM, LIMIT as u64, limits).unwrap();
    let expected = record(&vec![5; 2 * room - M2_RECORD_HEADER_BYTES]);
    for piece in expected.chunks(room) {
        let frame = fixture.data(piece.to_vec());
        fixture.deliver(&frame).await.unwrap();
    }
    confirm(&mut fixture).await;
    assert_eq!(fixture.actor.pending_outputs.len(), 1);
    assert_eq!(fixture.actor.pending_output_bytes, expected.len());
    fixture.actor.apply_admission(AdmissionEvent::Resume);
    drain_accepted(&mut fixture, &expected).await;
}

async fn echo_with_exhausted_credit() -> (Fixture, Vec<u8>, usize) {
    let mut fixture = Fixture::new(false);
    let expected = record(b"credit");
    let prefix = M2_RECORD_HEADER_BYTES;
    fixture.actor.streams.get_mut(&STREAM).unwrap().sequence =
        StreamState::with_credits_and_limits(
            STREAM,
            prefix as u64,
            LIMIT as u64,
            SequenceLimits::default(),
        )
        .unwrap();
    let frame = fixture.data(expected.clone());
    fixture.deliver(&frame).await.unwrap();
    confirm(&mut fixture).await;
    assert_eq!(
        fixture.actor.progress_pending_outputs().await.unwrap(),
        WriterWait::Idle
    );
    assert_eq!(
        super::output_progress::drain_frames(&mut fixture.carrier),
        [Frame::data(1, 1, STREAM, 1, 1, expected[..prefix].to_vec())]
    );
    (fixture, expected, prefix)
}

#[tokio::test]
async fn c240_peer_reset_ends_a_credit_blocked_echo_without_pruning_replay() {
    let (mut fixture, _, prefix) = echo_with_exhausted_credit().await;
    for terminal in [
        Frame::fin(1, 1, STREAM, 2, 0),
        Frame::reset(1, 1, STREAM, 3, 0, M2_RESET_PROTOCOL),
    ] {
        fixture
            .sender
            .send_frame(Direction::RelayToConnector, &terminal)
            .unwrap();
        fixture.deliver(&terminal).await.unwrap();
    }
    assert_eq!(fixture.actor.pending_outputs.len(), 3);
    fixture.actor.progress_pending_outputs().await.unwrap();
    assert_eq!(
        super::output_progress::drain_frames(&mut fixture.carrier),
        [Frame::reset(1, 1, STREAM, 2, 3, M2_RESET_PROTOCOL)]
    );
    assert!(fixture.actor.pending_outputs.is_empty());
    let sent = fixture.actor.streams[&STREAM]
        .sequence
        .direction(Direction::ConnectorToRelay);
    assert_eq!(sent.sent_bytes(), prefix as u64);
    assert_eq!(sent.replay_len(), 2);
    assert_eq!(
        fixture.actor.aggregate_retained_bytes(),
        prefix + size_of::<u16>()
    );
    fixture.deliver(&Frame::ack(1, 1, STREAM, 2)).await.unwrap();
    assert_eq!(fixture.actor.aggregate_retained_bytes(), 0);
}

#[tokio::test]
async fn c240_credit_limited_echo_keeps_its_suffix_until_a_window_update() {
    let (mut fixture, expected, prefix) = echo_with_exhausted_credit().await;
    fixture.deliver(&Frame::ack(1, 1, STREAM, 1)).await.unwrap();
    assert_eq!(
        fixture.actor.progress_pending_outputs().await.unwrap(),
        WriterWait::Idle
    );
    assert!(fixture.carrier.is_empty());
    assert_eq!(
        fixture.actor.aggregate_retained_bytes(),
        expected.len() - prefix
    );
    fixture
        .deliver(&Frame::window_update(1, 1, STREAM, expected.len() as u64))
        .await
        .unwrap();
    fixture.actor.progress_pending_outputs().await.unwrap();
    assert_eq!(
        super::output_progress::drain_frames(&mut fixture.carrier),
        [Frame::data(1, 1, STREAM, 2, 1, expected[prefix..].to_vec())]
    );
    fixture.deliver(&Frame::ack(1, 1, STREAM, 2)).await.unwrap();
    assert_eq!(fixture.actor.aggregate_retained_bytes(), 0);
    assert!(fixture.actor.pending_outputs.is_empty());
}

#[tokio::test]
async fn c240_accepted_data_dispatches_once_only_after_matching_confirmation() {
    let mut fixture = Fixture::new(false);
    let payload = record(b"c240-accepted");
    let frame = fixture.data(payload.clone());
    fixture
        .deliver(&frame)
        .await
        .expect("bounded accepted input");
    assert_eq!(
        pending_payloads(&fixture.actor),
        vec![Some(payload.clone())]
    );
    fixture.no_application_output();
    confirm(&mut fixture).await;
    let mut data = Vec::new();
    while let Ok(command) = fixture.carrier.try_recv() {
        if let CarrierCommand::Frame(queued) = command {
            let output = Frame::decode(&queued.bytes).unwrap();
            assert_ne!(output.kind, FrameKind::Reset);
            if output.kind == FrameKind::Data {
                data.push(output);
            }
        }
    }
    assert_eq!(data.len(), 1);
    assert_eq!(data[0].payload, payload);
    assert_eq!(data[0].sequence, 1);
    assert!(fixture.actor.pending_outputs.is_empty());
}

#[tokio::test]
async fn c240_explicit_revocation_clears_real_input_and_preserves_frozen_terminal_order() {
    for frozen in [false, true] {
        let mut fixture = Fixture::new(frozen);
        fixture.fill().await;
        fixture
            .actor
            .handle_control(ControlMessage::AuthorizationInvalidated(
                AuthorizationInvalidated::new(
                    "c240-invalidated",
                    "session",
                    1,
                    STREAM,
                    "challenge",
                    1,
                    "synthetic grant revoked",
                ),
            ))
            .await
            .expect("explicit live authorization invalidation");
        assert!(fixture.actor.streams[&STREAM].auth.invalidated());
        assert!(fixture.actor.streams[&STREAM].pending.is_empty());
        assert_eq!(fixture.actor.streams[&STREAM].pending_bytes, 0);
        assert_eq!(fixture.actor.pending_output_bytes, 0);
        assert_eq!(fixture.actor.auth_expired_streams, 1);
        if frozen {
            assert!(
                matches!(
                    fixture.carrier.try_recv(),
                    Err(mpsc::error::TryRecvError::Empty)
                ),
                "the carrier remains open and the terminal cannot cross the freeze"
            );
            assert_eq!(fixture.actor.pending_outputs.len(), 1);
            let terminal = &fixture.actor.pending_outputs[0];
            assert_eq!(
                (terminal.kind, terminal.reset_reason),
                (FrameKind::Reset, Some(4_001))
            );
            assert!(terminal.payload.is_empty());
            assert_eq!(
                fixture.actor.streams[&STREAM]
                    .sequence
                    .direction(Direction::ConnectorToRelay)
                    .last_emitted(),
                0
            );
            fixture.actor.admission.apply(AdmissionEvent::Resume);
            fixture
                .actor
                .flush_pending_outputs()
                .await
                .expect("one terminal flushes after unfreeze");
        }
        let mut emitted = Vec::new();
        while let Ok(command) = fixture.carrier.try_recv() {
            if let CarrierCommand::Frame(queued) = command {
                emitted.push(Frame::decode(&queued.bytes).unwrap());
            }
        }
        assert_eq!(emitted.len(), 1, "no buffered application DATA is replayed");
        assert_eq!(
            (emitted[0].kind, emitted[0].sequence, emitted[0].ack),
            (FrameKind::Reset, 1, 3)
        );
        assert_eq!(emitted[0].reset_reason().unwrap(), Some(4_001));
        assert!(fixture.actor.pending_outputs.is_empty());
        assert_eq!(fixture.actor.data_budget.current(), 0);
        assert_eq!(
            fixture.actor.aggregate_retained_bytes(),
            2,
            "only the emitted RESET reason remains in bounded transport replay"
        );
        let late = fixture.data(record(b"after-revocation"));
        fixture
            .deliver(&late)
            .await
            .expect("late bytes acknowledged without dispatch");
        assert!(fixture.actor.streams[&STREAM].pending.is_empty());
        assert_eq!(fixture.actor.streams[&STREAM].pending_bytes, 0);
        assert_eq!(
            fixture.actor.streams[&STREAM]
                .sequence
                .direction(Direction::RelayToConnector)
                .delivered_contiguous(),
            4
        );
        fixture.no_application_output();
        assert_eq!(fixture.actor.aggregate_retained_bytes(), 2);
    }
}
