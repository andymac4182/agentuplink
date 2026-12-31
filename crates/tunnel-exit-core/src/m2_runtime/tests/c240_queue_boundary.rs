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
        self.open_echo_with_credit(id, operation, LIMIT as u64)
    }

    fn open_echo_with_credit(
        &mut self,
        id: u64,
        operation: &str,
        credit: u64,
    ) -> AuthorizationConfirmed {
        self.actor.streams.remove(&id);
        let mut open = test_open(id);
        open.operation = operation.to_owned();
        open.initial_send_window = credit;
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
            BufferedInput::EchoSuffix(_) => panic!("expected undispatched input"),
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
            message: Message::Binary(frame.encode().unwrap().into()).into(),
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
    assert_eq!(direction.reorder_len(), 3);
    assert!(!direction.is_buffered(1));
    assert!((2..=4).all(|sequence| direction.is_buffered(sequence)));
    check_full_queue_duplicate(&mut fixture).await;
    let direction = fixture.actor.streams[&STREAM]
        .sequence
        .direction(Direction::RelayToConnector);
    assert_eq!(direction.reorder_len(), 3);
    assert!((2..=4).all(|sequence| direction.is_buffered(sequence)));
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
    assert_eq!(direction.reorder_len(), 0);
    assert!((1..=4).all(|sequence| !direction.is_buffered(sequence)));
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
    // The first two records can each need a short suffix to preserve
    // room for a crossing peer replay. Only real releases and ACKs
    // advance the writer; every turn must deliver at least one prefix.
    for _ in 0..5 {
        if received.len() == expected.len() {
            break;
        }
        let before = received.len();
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
        assert!(received.len() > before, "an ACK unlocked another prefix");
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

/// A 4 KiB replay share must not pin a 64 KiB allocation for its
/// front chunk, allocate a fresh suffix on refusal, or occupy more slots.
#[tokio::test]
async fn c240_full_relay_record_uses_one_fifo_slot_and_exact_replay_allocations() {
    let mut fixture = Fixture::new(false);
    fixture.actor.config.limits.max_queue_frames = 1;
    fixture.actor.config.validate().unwrap();
    let confirmation = fixture.open_echo(STREAM, "echo_stream");
    let body = (0..MAX_PAYLOAD_LEN - M2_RECORD_HEADER_BYTES)
        .map(|i| (i % 251) as u8)
        .collect::<Vec<_>>();
    let expected = record(&body);
    let frame = fixture.data(expected.clone());
    fixture.deliver(&frame).await.unwrap();
    fixture
        .actor
        .handle_authorization_confirmed(confirmation)
        .await
        .unwrap();
    let direction = Direction::ConnectorToRelay;
    let share = fixture.actor.streams[&STREAM]
        .sequence
        .direction(direction)
        .limits()
        .max_replay_bytes;
    assert_eq!(share, 4096);
    let tx = fixture.actor.active.tx.clone();
    let mut received = Vec::new();
    for (i, chunk) in expected.chunks(share).enumerate() {
        let actor = &mut fixture.actor;
        assert_eq!(actor.pending_outputs.len(), 1);
        assert_eq!(actor.pending_output_bytes, expected.len() - received.len());
        let head = &actor.pending_outputs[0];
        let ptr = head.payload.as_ptr();
        let tail_pointers = head.remaining.iter().map(Vec::as_ptr).collect::<Vec<_>>();
        let held = tx.try_reserve_many(tx.max_capacity()).unwrap();
        for _ in 0..3 {
            assert_eq!(actor.flush_one_pending_output(0, share).unwrap(), None);
            let queued = &actor.pending_outputs[0];
            assert_eq!(queued.payload.as_ptr(), ptr);
            assert_eq!(
                queued.remaining.iter().map(Vec::as_ptr).collect::<Vec<_>>(),
                tail_pointers
            );
            assert_eq!(
                actor.aggregate_retained_bytes(),
                expected.len() - received.len()
            );
            assert!(fixture.carrier.is_empty());
        }
        drop(held);
        actor.progress_pending_outputs().await.unwrap();
        let seq = i as u64 + 1;
        let replay = actor.streams[&STREAM]
            .sequence
            .direction(direction)
            .retained_frame(seq)
            .unwrap()
            .unwrap();
        assert_eq!(replay.payload, chunk);
        assert_eq!(replay.payload.capacity(), share);
        if i != 0 {
            assert_eq!(replay.payload.as_ptr(), ptr, "transfer the prepared chunk");
        }
        // Every remaining chunk's allocation is backed by its logical charge.
        let capacity = actor
            .pending_outputs
            .iter()
            .map(|entry| {
                entry.payload.capacity() + entry.remaining.iter().map(Vec::capacity).sum::<usize>()
            })
            .sum::<usize>();
        assert_eq!(capacity, actor.pending_output_bytes);
        assert_eq!(
            capacity + replay.payload.capacity(),
            expected.len() - received.len()
        );
        assert_eq!(
            actor.aggregate_retained_bytes(),
            capacity + share + replay.encoded_len()
        );
        let frames = super::output_progress::drain_frames(&mut fixture.carrier);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].sequence, seq);
        fixture.sender.receive_frame(direction, &frames[0]).unwrap();
        fixture.sender.mark_delivered(direction, seq).unwrap();
        received.extend_from_slice(&frames[0].payload);
        fixture
            .deliver(&Frame::ack(1, 1, STREAM, seq))
            .await
            .unwrap();
    }
    assert_eq!(received, expected);
    assert!(fixture.actor.pending_outputs.is_empty());
    assert_eq!(fixture.actor.aggregate_retained_bytes(), 0);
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
    for frozen in [false, true] {
        check_canaries(frozen, MAX_PAYLOAD_LEN - 1, true, None).await;
    }
}

#[tokio::test]
async fn c240_canaries_at_the_full_bulk_ceiling_start_without_an_unsent_ack() {
    for frozen in [false, true] {
        for feedback in [false, true] {
            check_canaries(frozen, MAX_PAYLOAD_LEN, feedback, None).await;
        }
    }
}

/// A two-byte expansion followed by a one-byte ACK leaves one byte
/// above the ordinary bulk ceiling. Both other streams have credit.
#[tokio::test]
async fn c240_one_byte_ack_allows_other_canaries_above_the_bulk_ceiling() {
    for slots in [1, 3] {
        for frozen in [false, true] {
            check_canaries(frozen, MAX_PAYLOAD_LEN, false, Some(slots)).await;
        }
    }
}

async fn check_canaries(frozen: bool, len: usize, feedback: bool, stalled_slots: Option<usize>) {
    use futures_util::FutureExt as _;

    let full = len == MAX_PAYLOAD_LEN;
    let mut fixture = Fixture::new(false);
    fixture.actor.streams.remove(&STREAM);
    fixture.actor.config.limits.max_streams = 3;
    if let Some(slots) = stalled_slots {
        fixture.actor.config.limits.max_queue_frames = slots;
    }
    let canary = if stalled_slots.is_some() { "!!" } else { "!" };
    fixture.actor.config.validate().unwrap();
    let mut confirmations = Vec::new();
    let mut peers = Vec::new();
    let mut expected = Vec::new();
    let input = Direction::RelayToConnector;
    let output = Direction::ConnectorToRelay;
    for id in 1..=3 {
        let credit = if id == 1 && stalled_slots.is_some() {
            1
        } else {
            LIMIT as u64
        };
        confirmations.push(fixture.open_echo_with_credit(id, "echo_stream", credit));
        fixture.actor.streams.get_mut(&id).unwrap().device_canary = Some(canary.into());
        let body = vec![id as u8; len - M2_RECORD_HEADER_BYTES];
        let frame = Frame::data(1, 1, id, 1, 0, record(&body));
        let mut peer = StreamState::with_credits(id, LIMIT as u64, credit).unwrap();
        peer.send_frame(input, &frame).unwrap();
        fixture.deliver(&frame).await.unwrap();
        peers.push(peer);
        expected.push(record(&[canary.as_bytes(), &body].concat()));
    }
    if frozen {
        fixture.actor.apply_admission(AdmissionEvent::Freeze);
    }
    assert_eq!(fixture.actor.aggregate_retained_bytes(), 3 * len);
    let ack = Frame::ack(1, 1, 1, 1);
    if feedback {
        fixture
            .actor
            .queue_reserved_carrier_bytes(&fixture.key, ack.encode().unwrap())
            .unwrap();
    }
    for confirmation in confirmations {
        fixture
            .actor
            .handle_authorization_confirmed(confirmation)
            .await
            .expect("canary waits with the accepted input");
    }
    let actor = &mut fixture.actor;
    if feedback || frozen {
        assert!(actor.pending_outputs.is_empty());
        assert_eq!(actor.retained_without_writer(), 3 * len);
        assert_eq!(actor.pending_echo_growth, Some(canary.len()));
        for stream in actor.streams.values() {
            assert!(stream.auth.confirmed());
            assert_eq!(stream.pending_bytes, len);
            assert_eq!(stream.pending.len(), 1);
            assert!(stream.record_buffer.is_empty());
            assert_eq!(stream.sequence.direction(output).last_emitted(), 0);
        }
    }
    if feedback {
        let wait = actor.progress_pending_outputs().await.unwrap();
        if full && frozen {
            assert_eq!(wait, WriterWait::Idle);
        } else {
            assert!(matches!(wait, WriterWait::Bytes(_)));
        }
        assert!(
            wait.changed(&actor.active, &actor.data_budget)
                .now_or_never()
                .is_none()
        );
        assert_eq!(
            super::output_progress::drain_frames(&mut fixture.carrier),
            [ack]
        );
        // Every byte wait must also observe a release before polling.
        if wait != WriterWait::Idle {
            assert!(
                wait.changed(&actor.active, &actor.data_budget)
                    .now_or_never()
                    .is_some()
            );
        }
    }
    if !full {
        actor.progress_pending_outputs().await.unwrap();
        assert_eq!(actor.pending_echo_growth, None);
        assert_eq!(actor.retained_without_writer(), BULK);
        assert!(
            actor
                .streams
                .values()
                .all(|s| s.pending.is_empty() && s.pending_bytes == 0)
        );
    }
    if frozen {
        if full {
            assert_eq!(
                actor.progress_pending_outputs().await.unwrap(),
                WriterWait::Idle
            );
            assert_eq!(actor.pending_output_bytes, 0);
            assert_eq!(actor.retained_without_writer(), BULK);
        } else {
            assert_eq!(actor.pending_output_bytes, BULK);
        }
        assert!(fixture.carrier.is_empty());
        actor.apply_admission(AdmissionEvent::Resume);
    }
    let mut received = vec![Vec::new(); 3];
    for turn in 0..if stalled_slots.is_some() { 40 } else { 12 } {
        if stalled_slots.is_some() && turn == 1 {
            assert_eq!(actor.retained_without_writer(), BULK + 1);
            assert_eq!(actor.streams.totals().replay_bytes, 0);
            assert_eq!(actor.streams[&1].echo_data_room(), 0);
        }
        if stalled_slots.is_some() && turn == 12 {
            assert_eq!(received[0], expected[0][..1]);
            assert_eq!(received[1].len(), expected[1].len());
            assert_eq!(received[2].len(), expected[2].len());
            assert_eq!(actor.aggregate_retained_bytes(), expected[0].len() - 1);
            // Grant more credit to the first stream only after both
            // unrelated siblings delivered every byte in order.
            let grant = Frame::window_update(1, 1, 1, LIMIT as u64);
            peers[0].send_frame(input, &grant).unwrap();
            actor
                .handle_frame(fixture.key.clone(), grant)
                .await
                .unwrap();
        }
        actor.progress_pending_outputs().await.unwrap();
        if let Some(slots) = stalled_slots {
            assert!(actor.pending_outputs.len() <= slots);
            assert!(actor.aggregate_retained_bytes() <= LIMIT - M2_FEEDBACK_BYTES);
            if turn == 0 {
                assert_eq!(actor.streams.totals().replay_bytes, 1);
                assert_eq!(actor.retained_without_writer(), BULK + 2);
            }
        } else if full && turn == 0 {
            // The first canary displaces one byte of the encoded copy,
            // never any feedback space. No external ACK freed capacity.
            assert_eq!(actor.retained_without_writer(), BULK + 1);
            assert_eq!(actor.aggregate_retained_bytes(), LIMIT - M2_FEEDBACK_BYTES);
            assert_eq!(
                actor.streams.totals().replay_bytes,
                LIMIT - BULK - 1 - tunnel_protocol::HEADER_LEN - M2_FEEDBACK_BYTES
            );
        }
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
    assert_eq!(actor.pending_echo_growth, None);
    assert_eq!(actor.aggregate_retained_bytes(), 0);
}

#[tokio::test]
async fn c240_canary_progress_does_not_need_an_unrelated_window_update() {
    for slots in [1, 2, 8] {
        canary_beside_stalled_sibling(slots).await;
    }
}

async fn canary_beside_stalled_sibling(slots: usize) {
    let mut fixture = Fixture::new(false);
    fixture.actor.config.limits.max_queue_frames = slots;
    fixture.actor.config.limits.max_streams = 2;
    fixture.actor.config.validate().unwrap();
    let mut stalled = super::output_progress::confirmed_stream(2);
    stalled.sequence = StreamState::with_credits(2, 0, LIMIT as u64).unwrap();
    fixture.actor.streams.insert(2, stalled);
    let sibling = record(&vec![0xaa; MAX_PAYLOAD_LEN - M2_RECORD_HEADER_BYTES]);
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
    fixture
        .actor
        .streams
        .get_mut(&STREAM)
        .unwrap()
        .device_canary = Some("!".into());
    let mut expected = Vec::new();
    for byte in [1, 2] {
        let body = vec![byte; MAX_PAYLOAD_LEN - M2_RECORD_HEADER_BYTES];
        expected.extend(record(&[b"!".as_slice(), &body].concat()));
        let frame = fixture.data(record(&body));
        fixture.deliver(&frame).await.unwrap();
    }
    assert_eq!(fixture.actor.aggregate_retained_bytes(), BULK);
    assert!(fixture.actor.next_pending_output().is_none());
    send_confirmation(&mut fixture).await;
    let mut received = Vec::new();
    for _ in 0..8 {
        fixture.actor.progress_pending_outputs().await.unwrap();
        assert!(fixture.actor.pending_outputs.len() <= slots);
        assert!(fixture.actor.aggregate_retained_bytes() <= LIMIT - M2_FEEDBACK_BYTES);
        for frame in super::output_progress::drain_frames(&mut fixture.carrier) {
            assert_eq!((frame.kind, frame.stream_id), (FrameKind::Data, STREAM));
            received.extend_from_slice(&frame.payload);
            fixture
                .deliver(&Frame::ack(1, 1, STREAM, frame.sequence))
                .await
                .unwrap();
        }
    }
    assert_eq!(received.len(), expected.len(), "FIFO slots {slots}");
    assert_eq!(received, expected);
    assert_eq!(fixture.actor.aggregate_retained_bytes(), sibling.len());
    assert_eq!(fixture.actor.pending_outputs.len(), 1);
    fixture
        .deliver(&Frame::window_update(1, 1, 2, sibling.len() as u64))
        .await
        .unwrap();
    fixture.actor.progress_pending_outputs().await.unwrap();
    assert_eq!(
        super::output_progress::drain_frames(&mut fixture.carrier),
        [Frame::data(1, 1, 2, 1, 0, sibling)]
    );
    fixture.deliver(&Frame::ack(1, 1, 2, 1)).await.unwrap();
    assert_eq!(fixture.actor.aggregate_retained_bytes(), 0);
}

/// The input slot owns the transformed tail until it either rejoins
/// the ordinary FIFO or is cancelled. Neither path may repeat the canary.
#[tokio::test]
async fn c240_full_fifo_partial_prefix_rejoins_in_order_or_cancels() {
    for reset in [false, true] {
        let mut f = Fixture::new(false);
        f.actor.config.limits.max_queue_frames = 1;
        f.actor.config.limits.max_streams = 2;
        f.actor.config.validate().unwrap();
        let stream = f.actor.streams.get_mut(&STREAM).unwrap();
        stream.sequence = StreamState::with_credits(STREAM, 1, LIMIT as u64).unwrap();
        stream.device_canary = Some("!".into());
        let mut other = super::output_progress::confirmed_stream(2);
        other.sequence = StreamState::with_credits(2, 0, LIMIT as u64).unwrap();
        f.actor.streams.insert(2, other);
        let sibling = record(b"other");
        f.actor
            .emit_or_defer(PendingOutput {
                stream_id: 2,
                kind: FrameKind::Data,
                payload: sibling.clone(),
                reset_reason: None,
            })
            .await
            .unwrap();
        let expected = record(b"!echo");
        let frame = f.data(record(b"echo"));
        f.deliver(&frame).await.unwrap();
        send_confirmation(&mut f).await;
        let tx = f.actor.active.tx.clone();
        let held = tx.try_reserve_many(tx.max_capacity()).unwrap();
        assert_eq!(
            f.actor.progress_pending_outputs().await.unwrap(),
            WriterWait::Slots(M2_CARRIER_RESERVED_FRAMES + 1)
        );
        drop(held);
        f.actor
            .active
            .writer_failure_announced
            .store(true, Ordering::Release);
        assert_eq!(
            f.actor.progress_pending_outputs().await.unwrap(),
            WriterWait::Idle
        );
        assert_eq!(pending_payloads(&f.actor), [Some(frame.payload.clone())]);
        f.actor
            .active
            .writer_failure_announced
            .store(false, Ordering::Release);
        assert_eq!(
            f.actor.progress_pending_outputs().await.unwrap(),
            WriterWait::Idle
        );
        assert_eq!(
            super::output_progress::drain_frames(&mut f.carrier),
            [Frame::data(1, 1, STREAM, 1, 1, expected[..1].to_vec())]
        );
        assert_eq!(f.actor.pending_outputs.len(), 1);
        assert_eq!(f.actor.streams[&STREAM].pending_bytes, expected.len() - 1);
        assert_eq!(
            f.actor.aggregate_retained_bytes(),
            expected.len() + sibling.len()
        );
        if reset {
            let terminal = Frame::reset(1, 1, STREAM, 2, 0, M2_RESET_PROTOCOL);
            f.sender
                .send_frame(Direction::RelayToConnector, &terminal)
                .unwrap();
            f.deliver(&terminal).await.unwrap();
            f.actor.progress_pending_outputs().await.unwrap();
            let out = super::output_progress::drain_frames(&mut f.carrier);
            assert_eq!(out.iter().filter(|f| f.kind == FrameKind::Reset).count(), 1);
            assert!(!out.iter().any(|f| f.kind == FrameKind::Data));
            assert_eq!(f.actor.streams[&STREAM].pending_bytes, 0);
            assert_eq!(
                f.actor.aggregate_retained_bytes(),
                sibling.len() + 1 + size_of::<u16>()
            );
            f.deliver(&Frame::ack(1, 1, STREAM, 2)).await.unwrap();
        } else {
            f.deliver(&Frame::ack(1, 1, STREAM, 1)).await.unwrap();
            assert_eq!(
                f.actor.progress_pending_outputs().await.unwrap(),
                WriterWait::Idle
            );
        }
        f.deliver(&Frame::window_update(1, 1, 2, sibling.len() as u64))
            .await
            .unwrap();
        f.actor.progress_pending_outputs().await.unwrap();
        assert_eq!(
            super::output_progress::drain_frames(&mut f.carrier),
            [Frame::data(1, 1, 2, 1, 0, sibling)]
        );
        f.deliver(&Frame::ack(1, 1, 2, 1)).await.unwrap();
        if !reset {
            assert_eq!(f.actor.pending_output_bytes, expected.len() - 1);
            assert_eq!(f.actor.streams[&STREAM].pending_bytes, 0);
            assert_eq!(f.actor.pending_outputs.len(), 1);
            f.deliver(&Frame::window_update(1, 1, STREAM, expected.len() as u64))
                .await
                .unwrap();
            f.actor.progress_pending_outputs().await.unwrap();
            assert_eq!(
                super::output_progress::drain_frames(&mut f.carrier),
                [Frame::data(1, 1, STREAM, 2, 1, expected[1..].to_vec())]
            );
            f.deliver(&Frame::ack(1, 1, STREAM, 2)).await.unwrap();
        }
        assert!(f.actor.pending_outputs.is_empty());
        assert_eq!(f.actor.aggregate_retained_bytes(), 0);
    }
}

/// More than one turn of expansion in the first input, with a header
/// split across frames. A single output slot must preserve every boundary.
#[tokio::test]
async fn c240_full_queue_canary_batch_expands_only_a_complete_record_prefix() {
    let mut fixture = frozen_one_slot();
    fixture.actor.apply_admission(AdmissionEvent::Resume);
    let canary = "!".repeat(M2_MAX_CANARY_BYTES);
    fixture
        .actor
        .streams
        .get_mut(&STREAM)
        .unwrap()
        .device_canary = Some(canary.as_str().into());
    let growth_limit = critical_reserved_bytes(LIMIT) / 2;
    let count = growth_limit / canary.len() + 1;
    let batch = record(b"").repeat(count);
    let mut expected = record(canary.as_bytes()).repeat(count);
    for piece in [&batch[..2], &batch[2..]] {
        let frame = fixture.data(piece.to_vec());
        fixture.deliver(&frame).await.unwrap();
    }
    for len in [
        MAX_PAYLOAD_LEN,
        MAX_PAYLOAD_LEN,
        MAX_PAYLOAD_LEN - batch.len(),
    ] {
        let body = vec![0xaa; len - M2_RECORD_HEADER_BYTES];
        let frame = fixture.data(record(&body));
        fixture.deliver(&frame).await.unwrap();
        expected.extend(record(&[canary.as_bytes(), &body].concat()));
    }
    assert_eq!(fixture.actor.aggregate_retained_bytes(), BULK);
    send_confirmation(&mut fixture).await;
    assert_eq!(fixture.actor.pending_outputs.len(), 1);
    assert_eq!(fixture.actor.retained_without_writer(), BULK + growth_limit);
    assert_eq!(
        fixture.actor.pending_output_bytes,
        growth_limit + batch.len() - M2_RECORD_HEADER_BYTES
    );
    assert!(
        matches!(fixture.actor.streams[&STREAM].pending.front(), Some(BufferedInput::Data(data)) if data == &record(b""))
    );
    let direction = Direction::ConnectorToRelay;
    let mut received = Vec::new();
    let mut feedback = Vec::new();
    for _ in 0..24 {
        fixture.actor.progress_pending_outputs().await.unwrap();
        assert!(fixture.actor.pending_outputs.len() <= 1);
        assert!(fixture.actor.aggregate_retained_bytes() <= LIMIT - M2_FEEDBACK_BYTES);
        for frame in super::output_progress::drain_frames(&mut fixture.carrier) {
            fixture.sender.receive_frame(direction, &frame).unwrap();
            if frame.kind != FrameKind::Data {
                // Confirmation also releases low-window feedback, but it
                // must not pass any retained response in this one-slot FIFO.
                assert_eq!(received.len(), expected.len());
                feedback.push((frame.kind, frame.ack, frame.window));
                continue;
            }
            assert!(feedback.is_empty());
            fixture
                .sender
                .mark_delivered(direction, frame.sequence)
                .unwrap();
            received.extend_from_slice(&frame.payload);
            fixture
                .deliver(&Frame::ack(1, 1, STREAM, frame.sequence))
                .await
                .unwrap();
        }
    }
    assert_eq!(received, expected);
    assert_eq!(
        feedback,
        [
            (FrameKind::Ack, 5, 0),
            (FrameKind::WindowUpdate, 0, (LIMIT + BULK) as u64),
        ]
    );
    assert!(fixture.actor.streams[&STREAM].pending.is_empty());
    assert!(fixture.actor.pending_outputs.is_empty());
    assert_eq!(fixture.actor.aggregate_retained_bytes(), 0);
}

#[test]
fn c240_canary_growth_matches_reassembly_across_every_record_split() {
    let mut stream = test_stream();
    stream.device_canary = Some("xy".into());
    let input = [record(b""), record(b"a"), record(b"bc"), record(b"")].concat();
    for split in 0..=input.len() {
        stream.record_buffer.clear();
        stream.record_expected = None;
        parse_echo_records(
            &mut stream.record_buffer,
            &mut stream.record_expected,
            "xy",
            input[..split].to_vec(),
        )
        .unwrap();
        let (growth, _) = stream.echo_growth(&input[split..], 2);
        let completed = parse_echo_records(
            &mut stream.record_buffer,
            &mut stream.record_expected,
            "xy",
            input[split..].to_vec(),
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

async fn echo_with_exhausted_credit(body: &[u8]) -> (Fixture, Vec<u8>, usize) {
    let mut fixture = Fixture::new(false);
    let expected = record(body);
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
    let body = vec![3; MAX_PAYLOAD_LEN - M2_RECORD_HEADER_BYTES];
    let (mut fixture, _, prefix) = echo_with_exhausted_credit(&body).await;
    assert!(!fixture.actor.pending_outputs[0].remaining.is_empty());
    assert_eq!(fixture.actor.pending_output_bytes, MAX_PAYLOAD_LEN - prefix);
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
    let (mut fixture, expected, prefix) = echo_with_exhausted_credit(b"credit").await;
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
