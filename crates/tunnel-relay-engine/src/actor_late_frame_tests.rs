//! Deterministic regressions for the shared inbound frame validator on the
//! owner's device carrier: ordering, late events and terminal sequences.
//!
//! Every frame the owner receives from a device, whether the device socket is
//! terminated locally or forwarded by an ingress relay as an HTTP/3
//! `CompleteDeviceData` record (`http.rs` peer ingress), enters the actor
//! through `RelayActor::inbound_data` with an installed `CarrierKey`.  These
//! scenarios install that carrier directly, so the assertions hold for the
//! peer path and the local path alike, and drive the real handlers with an
//! explicit connector stand-in: no socket I/O, no wall-clock waiting.
//!
//! Coverage (docs/m7-edge-cases.md): EC-030 serialized sequence reservation,
//! EC-037/IN-06 narrowly bound late events, EC-044 validator dimensions on
//! the peer path, EC-047 terminal frames at the current accepted sequence.

use std::{
    collections::BTreeSet,
    time::{Duration as StdDuration, Instant},
};

use chrono::{Duration, Utc};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{AuthenticatedConsumer, DeviceIdentity, GrantSnapshot, PermissionSet};
use tunnel_protocol::{ControlMessage, Direction, Frame, FrameKind, StreamState, Terminal};
use uuid::Uuid;

use super::stream_identity_tests::admitted_control_actor;
use super::{
    CarrierKey, Command, ControlOutbound, DataCarrier, DataOutbound, DeviceSession, EchoOutcome,
    M2Stream, RelayActor, SessionIdentity, SessionKey, runtime, wire,
};
use crate::consumer_write_diagnostics::{ConsumerWriteOutcome, send_until};
use crate::runtime::StreamTerminalCause;

const STREAM_A: u64 = 7;
const STREAM_B: u64 = 8;
const GENERATION: u64 = 3;
const EPOCH: u64 = 5;

fn operation_id(stream_id: u64) -> String {
    format!("late-operation-{stream_id}")
}

/// One M2 session whose device carrier was installed exactly as
/// `attach_data_verified` installs a forwarded carrier, with two admitted
/// logical streams so every scenario can prove a sibling is unaffected.
struct LateFixture {
    actor: RelayActor,
    key: SessionKey,
    carrier: CarrierKey,
    control_rx: mpsc::Receiver<ControlOutbound>,
    data_rx: mpsc::Receiver<DataOutbound>,
}

impl LateFixture {
    fn new(label: &str) -> Self {
        let now = Utc::now();
        let tenant_id = Uuid::from_u128(9_001);
        let device_id = Uuid::from_u128(9_002);
        let principal_id = Uuid::from_u128(9_003);
        let service_id = Uuid::from_u128(9_004);
        let identity = DeviceIdentity {
            tenant_id,
            device_id,
            owner_user_id: principal_id,
            credential_id: Uuid::from_u128(9_005),
            spki_fingerprint: format!("late-{label}-spki"),
            credential_not_before: now - Duration::minutes(1),
            expires_at: now + Duration::minutes(10),
            credential_revoked_at: None,
            device_active: true,
            credential_active: true,
            device_version: 1,
            owner_epoch: 1,
            last_seen_at: Some(now),
        };
        let key = SessionKey::new(SessionIdentity {
            tenant_id,
            device_id,
            session_id: format!("late-{label}"),
            epoch: EPOCH,
        });
        let (mut actor, registration) = admitted_control_actor(identity, key.clone());
        let capacity = actor.options.limits.max_queue_messages;
        let (data_tx, data_rx) = mpsc::channel(capacity);
        let carrier = CarrierKey {
            session: key.clone(),
            generation: GENERATION,
            connection_id: format!("forwarded-{label}"),
        };
        let consumer = AuthenticatedConsumer {
            tenant_id,
            principal_id,
        };
        let grant = GrantSnapshot {
            tenant_id,
            principal_id,
            device_id,
            service_id,
            revision: 1,
            permissions: PermissionSet {
                operations: BTreeSet::from(["echo:invoke".to_owned()]),
            },
            constraints: serde_json::json!({}),
            valid_until: now + Duration::minutes(10),
            read_started_at: now,
        };
        let session = actor
            .sessions
            .get_mut(&key.scope())
            .expect("fixture session");
        session.profile = runtime::RuntimeProfile::M2;
        session.generation = GENERATION;
        session.connection_id = carrier.connection_id.clone();
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: carrier.context(),
            tx: data_tx,
        });
        session.next_stream_id = STREAM_B + 1;
        for stream_id in [STREAM_A, STREAM_B] {
            session.streams.insert(
                stream_id,
                Box::new(M2Stream {
                    credit_held: false,
                    open_message_id: format!("late-open-{stream_id}"),
                    operation_id: operation_id(stream_id),
                    request_id: None,
                    service_id,
                    consumer: consumer.clone(),
                    grant: crate::actor::grant_digests::GrantDigests::default()
                        .bind_stream(grant.clone(), None)
                        .0,
                    sequence: StreamState::new(stream_id, wire::M2_INITIAL_WINDOW_BYTES as u64)
                        .expect("fixture stream sequence"),
                    response_bytes: Vec::new(),
                    response_records: Default::default(),
                    orphaned_response_records: 0,
                    echo_credit_owed: 0,
                    credit_reissue_pending: false,
                    late_response_records: 0,
                    send_bytes: 0,
                    receive_bytes: 0,
                    opened_at: Instant::now(),
                    authorized_until: Some(Instant::now() + StdDuration::from_secs(60)),
                    consumer_expires_at: now + Duration::minutes(10),
                    challenge_id: None,
                    authorization_in_flight: false,
                    authorization_started_at_ms: None,
                    authorization_deadline_ms: None,
                    authorization_admission_deadline_ms: None,
                    pending_records: Default::default(),
                    pending_record_bytes: 0,
                    budget_bytes: 0,
                    terminal: false,
                    pending_terminal: None,
                    terminal_fin_failure: false,
                    clean_close: Default::default(),
                    admission: crate::actor::StreamAdmission::Admitted,
                    closed: CancellationToken::new(),
                    admission_deadline: Instant::now() + StdDuration::from_secs(60),
                    authorization_failure_code: None,
                    http: None,
                    open_refusal: Default::default(),
                }),
            );
        }
        Self {
            actor,
            key,
            carrier,
            control_rx: registration.rx,
            data_rx,
        }
    }

    fn session_alive(&self) -> bool {
        self.actor.sessions.contains_key(&self.key.scope())
    }

    /// The typed reason of the most recent session closure, from the
    /// bounded diagnostic ring the fence publishes before removal.
    fn close_reason(&self) -> Option<&'static str> {
        self.actor
            .session_terminal_events
            .back()
            .filter(|event| event.session_id == self.key.session_id)
            .map(|event| event.reason)
    }

    fn stream(&self, stream_id: u64) -> &M2Stream {
        self.actor
            .sessions
            .get(&self.key.scope())
            .expect("fixture session")
            .streams
            .get(&stream_id)
            .expect("fixture stream")
    }

    fn has_stream(&self, stream_id: u64) -> bool {
        self.actor
            .sessions
            .get(&self.key.scope())
            .is_some_and(|session| session.streams.contains_key(&stream_id))
    }

    /// `[last_emitted, peer_acked, sent_bytes, send_credit]` of the relay
    /// direction and `[recv_contiguous, delivered_contiguous, received_bytes,
    /// receive_credit]` of the connector direction.
    fn cursors(&self, stream_id: u64) -> [u64; 8] {
        let sequence = &self.stream(stream_id).sequence;
        let send = sequence.direction(Direction::RelayToConnector);
        let receive = sequence.direction(Direction::ConnectorToRelay);
        [
            send.last_emitted(),
            send.peer_acked(),
            send.sent_bytes(),
            send.send_credit(),
            receive.recv_contiguous(),
            receive.delivered_contiguous(),
            receive.received_bytes(),
            receive.receive_credit(),
        ]
    }

    fn relay_last_emitted(&self, stream_id: u64) -> u64 {
        self.stream(stream_id)
            .sequence
            .direction(Direction::RelayToConnector)
            .last_emitted()
    }

    fn recv_contiguous(&self, stream_id: u64) -> u64 {
        self.stream(stream_id)
            .sequence
            .direction(Direction::ConnectorToRelay)
            .recv_contiguous()
    }

    fn write(
        &mut self,
        stream_id: u64,
        body: &[u8],
    ) -> oneshot::Receiver<Result<Vec<u8>, EchoOutcome>> {
        let (response, receiver) = oneshot::channel();
        self.actor.write_echo_stream(
            self.key.clone(),
            stream_id,
            operation_id(stream_id),
            body.to_vec(),
            response,
        );
        receiver
    }

    fn close(&mut self, stream_id: u64) -> bool {
        self.actor
            .close_echo_stream(&self.key, stream_id, &operation_id(stream_id))
    }

    fn close_with_cause(
        &mut self,
        stream_id: u64,
        cause: Option<runtime::StreamTerminalCause>,
    ) -> bool {
        self.actor.close_echo_stream_with_cause(
            &self.key,
            stream_id,
            &operation_id(stream_id),
            cause,
        )
    }

    fn session_mut(&mut self) -> &mut DeviceSession {
        self.actor
            .sessions
            .get_mut(&self.key.scope())
            .expect("fixture session")
    }

    fn stream_mut(&mut self, stream_id: u64) -> &mut M2Stream {
        self.session_mut()
            .streams
            .get_mut(&stream_id)
            .expect("fixture stream")
    }

    /// Every retained first-terminal latch for one stream, in capture order.
    fn terminal_events(&self, stream_id: u64) -> Vec<&runtime::StreamTerminalEvent> {
        self.actor
            .stream_terminal_events
            .iter()
            .filter(|event| event.stream_id == stream_id && event.session_id == self.key.session_id)
            .collect()
    }

    /// The single retained latch for one stream: its reason and typed cause.
    fn terminal_latch(
        &self,
        stream_id: u64,
    ) -> (&'static str, Option<runtime::StreamTerminalCause>) {
        let events = self.terminal_events(stream_id);
        assert_eq!(
            events.len(),
            1,
            "stream {stream_id} must retain exactly one first-terminal latch"
        );
        (events[0].reason, events[0].cause)
    }

    /// Deliver one decoded connector frame through the full validator entry
    /// point, exactly as the forwarded peer record or the local socket does.
    async fn inbound(&mut self, frame: Frame) {
        let bytes = frame.encode().expect("connector frame encodes");
        self.actor.inbound_data(self.carrier.clone(), bytes).await;
    }

    async fn inbound_bytes(&mut self, bytes: Vec<u8>) {
        self.actor.inbound_data(self.carrier.clone(), bytes).await;
    }

    /// Every frame queued to the device carrier since the previous drain, in
    /// queue order.  Panics on a carrier close because every scenario that
    /// expects one asserts the session removal directly.
    fn drain_frames(&mut self) -> Vec<Frame> {
        let mut frames = Vec::new();
        while let Ok(item) = self.data_rx.try_recv() {
            match item {
                DataOutbound::Binary(mut bytes) => {
                    frames.push(Frame::decode(bytes.as_slice()).expect("relay frame decodes"));
                    bytes.release();
                }
                DataOutbound::Barrier(_) => {}
                DataOutbound::Close => {}
            }
        }
        frames
    }

    fn drain_control(&mut self) -> Vec<ControlMessage> {
        let mut messages = Vec::new();
        while let Ok(item) = self.control_rx.try_recv() {
            if let ControlOutbound::Text(mut queued) = item {
                messages
                    .push(wire::parse_control(queued.as_bytes()).expect("relay control decodes"));
                queued.release();
            }
        }
        messages
    }
}

/// A complete length-prefixed application record as carried in DATA payloads.
fn record(body: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(body.len() + 4);
    payload.extend_from_slice(&(body.len() as u32).to_be_bytes());
    payload.extend_from_slice(body);
    payload
}

fn sequenced(frames: &[Frame]) -> Vec<(u64, FrameKind, u64)> {
    frames
        .iter()
        .filter(|frame| {
            matches!(
                frame.kind,
                FrameKind::Data | FrameKind::Fin | FrameKind::Reset
            )
        })
        .map(|frame| (frame.stream_id, frame.kind, frame.sequence))
        .collect()
}

fn acks(frames: &[Frame]) -> Vec<(u64, u64)> {
    frames
        .iter()
        .filter(|frame| frame.kind == FrameKind::Ack)
        .map(|frame| (frame.stream_id, frame.ack))
        .collect()
}

fn resolved(
    receiver: &mut oneshot::Receiver<Result<Vec<u8>, EchoOutcome>>,
) -> Option<Result<Vec<u8>, EchoOutcome>> {
    receiver.try_recv().ok()
}

/// The delivered response body, panicking on a typed failure so the failure
/// code is visible in the assertion output.
fn resolved_ok(receiver: &mut oneshot::Receiver<Result<Vec<u8>, EchoOutcome>>) -> Option<Vec<u8>> {
    match resolved(receiver) {
        Some(Ok(body)) => Some(body),
        Some(Err(failure)) => panic!("record failed instead of resolving: {failure:?}"),
        None => None,
    }
}

// ---------------------------------------------------------------------------
// EC-030: per-session/stream/direction sequence reservation and enqueue are
// serialized; counters advance only after accepted frames.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn interleaved_producers_keep_each_stream_contiguous_without_reordering() {
    let mut fixture = LateFixture::new("interleave");
    let max_body = wire::MAX_BODY_BYTES;
    // Explicit interleaving of two producers on sibling streams, with one
    // maximum record that must span two DATA frames on stream A.
    let mut a1 = fixture.write(STREAM_A, b"a1");
    let mut b1 = fixture.write(STREAM_B, b"b1");
    let mut a2 = fixture.write(STREAM_A, b"a2");
    let mut a3 = fixture.write(STREAM_A, &vec![0x33; max_body]);
    let mut b2 = fixture.write(STREAM_B, b"b2");
    let frames = fixture.drain_frames();
    assert_eq!(
        sequenced(&frames),
        vec![
            (STREAM_A, FrameKind::Data, 1),
            (STREAM_B, FrameKind::Data, 1),
            (STREAM_A, FrameKind::Data, 2),
            (STREAM_A, FrameKind::Data, 3),
            (STREAM_A, FrameKind::Data, 4),
            (STREAM_B, FrameKind::Data, 2),
        ],
        "enqueue order must equal reservation order, per stream contiguous from 1"
    );
    let a3_chunks: Vec<usize> = frames
        .iter()
        .filter(|frame| frame.stream_id == STREAM_A && frame.sequence >= 3)
        .map(|frame| frame.payload.len())
        .collect();
    assert_eq!(
        a3_chunks,
        vec![
            tunnel_protocol::MAX_PAYLOAD_LEN,
            max_body + 4 - tunnel_protocol::MAX_PAYLOAD_LEN
        ],
        "a multi-frame record keeps its chunks adjacent in its own sequence space"
    );
    assert_eq!(fixture.relay_last_emitted(STREAM_A), 4);
    assert_eq!(fixture.relay_last_emitted(STREAM_B), 2);
    for (label, receiver) in [
        ("a1", &mut a1),
        ("b1", &mut b1),
        ("a2", &mut a2),
        ("a3", &mut a3),
        ("b2", &mut b2),
    ] {
        assert!(
            resolved(receiver).is_none(),
            "{label}: an accepted record waits for the connector response"
        );
    }

    // Connector producers on both streams: a gapped frame on A is held
    // without advancing the contiguous cursor, and the ACK it triggers still
    // reports the accepted cursor only.  The missing frame releases both in
    // order, and the sibling's cursor is never touched.
    let before_b = fixture.cursors(STREAM_B);
    fixture
        .inbound(Frame::data(
            EPOCH,
            GENERATION,
            STREAM_A,
            2,
            4,
            record(b"resp-a2"),
        ))
        .await;
    assert_eq!(
        fixture.recv_contiguous(STREAM_A),
        0,
        "a gap must not advance the cursor"
    );
    assert_eq!(acks(&fixture.drain_frames()), vec![(STREAM_A, 0)]);
    assert!(
        resolved(&mut a1).is_none(),
        "no record is delivered across a gap"
    );
    fixture
        .inbound(Frame::data(
            EPOCH,
            GENERATION,
            STREAM_A,
            1,
            4,
            record(b"resp-a1"),
        ))
        .await;
    assert_eq!(fixture.recv_contiguous(STREAM_A), 2);
    assert_eq!(acks(&fixture.drain_frames()), vec![(STREAM_A, 2)]);
    assert_eq!(resolved_ok(&mut a1), Some(record(b"resp-a1")));
    assert_eq!(resolved_ok(&mut a2), Some(record(b"resp-a2")));
    assert_eq!(
        fixture.cursors(STREAM_B),
        before_b,
        "sibling cursors are untouched"
    );
    fixture
        .inbound(Frame::data(
            EPOCH,
            GENERATION,
            STREAM_B,
            1,
            2,
            record(b"resp-b1"),
        ))
        .await;
    assert_eq!(resolved_ok(&mut b1), Some(record(b"resp-b1")));
    assert_eq!(fixture.recv_contiguous(STREAM_B), 1);
    assert!(fixture.session_alive());
}

#[tokio::test]
async fn refused_records_never_advance_the_relay_sequence_or_leak_budget() {
    let mut fixture = LateFixture::new("refusal");
    let mut accepted = fixture.write(STREAM_A, b"accepted");
    assert_eq!(
        sequenced(&fixture.drain_frames()),
        vec![(STREAM_A, FrameKind::Data, 1)]
    );
    let before = fixture.cursors(STREAM_A);
    let budget_before = fixture.stream(STREAM_A).budget_bytes;

    // A body over the limit is refused before any reservation.
    let mut oversized = fixture.write(STREAM_A, &vec![0x44; wire::MAX_BODY_BYTES + 1]);
    assert!(matches!(
        resolved(&mut oversized),
        Some(Err(EchoOutcome::Failure {
            code: "BODY_LIMIT",
            execution: "not_dispatched"
        }))
    ));
    assert_eq!(fixture.cursors(STREAM_A), before);
    assert!(fixture.drain_frames().is_empty());

    // A writer whose bounded queue refuses the frame must not consume the
    // reserved sequence number: the frame was never accepted by the carrier.
    let (full_tx, mut full_rx) = mpsc::channel(1);
    full_tx
        .try_send(DataOutbound::Close)
        .expect("filler occupies the only slot");
    let original_tx = {
        let session = fixture
            .actor
            .sessions
            .get_mut(&fixture.key.scope())
            .expect("fixture session");
        let original = session.data_tx().cloned().expect("active writer");
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: fixture.carrier.context(),
            tx: full_tx,
        });
        original
    };
    // One that is only full for now holds the record, and one that is gone
    // refuses it. Neither takes a sequence number.
    let mut held = fixture.write(STREAM_A, b"held");
    assert!(resolved(&mut held).is_none(), "a full writer is waited for");
    assert_eq!(
        fixture.cursors(STREAM_A),
        before,
        "a held frame must not advance last_emitted or sent_bytes"
    );
    assert_eq!(
        fixture.stream(STREAM_A).budget_bytes,
        budget_before + b"held".len(),
        "a held record stays charged, and only its body"
    );
    assert!(matches!(full_rx.try_recv(), Ok(DataOutbound::Close)));
    assert!(
        full_rx.try_recv().is_err(),
        "nothing was queued behind the filler"
    );
    drop(full_rx);
    let mut refused = fixture.write(STREAM_B, b"refused");
    assert!(
        matches!(
            resolved(&mut refused),
            Some(Err(EchoOutcome::Failure {
                code: "REVERSE_CHANNEL_UNAVAILABLE",
                execution: "not_dispatched"
            }))
        ),
        "a queue refusal is a typed, not-dispatched outcome"
    );
    assert_eq!(fixture.relay_last_emitted(STREAM_B), 0);
    assert_eq!(
        fixture.stream(STREAM_B).budget_bytes,
        0,
        "a refused frame must release its stream budget reservation"
    );

    // With the writer restored the held record takes the very next sequence.
    {
        let session = fixture
            .actor
            .sessions
            .get_mut(&fixture.key.scope())
            .expect("fixture session");
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: fixture.carrier.context(),
            tx: original_tx,
        });
    }
    let mut next = fixture.write(STREAM_A, b"next");
    fixture.actor.retry_writer_held_http();
    assert_eq!(
        sequenced(&fixture.drain_frames()),
        vec![
            (STREAM_A, FrameKind::Data, 2),
            (STREAM_A, FrameKind::Data, 3)
        ]
    );
    assert_eq!(fixture.relay_last_emitted(STREAM_A), 3);
    assert!(resolved(&mut accepted).is_none());
    assert!(resolved(&mut held).is_none());
    assert!(resolved(&mut next).is_none());
    assert!(fixture.session_alive());
}

#[tokio::test]
async fn reset_reply_reserves_both_charges_without_copying_outstanding_data() {
    use super::{QueueBudget, QueueRefusal, SequenceUpdateError, try_queue_sequence_update};
    use tunnel_protocol::reset_reason::CANCELLED;

    let direction = Direction::RelayToConnector;
    let payload = vec![0x5a; wire::MAX_BODY_BYTES];
    let allocation = payload.as_ptr();
    let replay = payload.len();
    let mut state = StreamState::new(STREAM_A, replay as u64).unwrap();
    state
        .send_owned_frame(
            direction,
            Frame::data(EPOCH, GENERATION, STREAM_A, 1, 0, payload),
        )
        .unwrap();
    let reset = |sequence| Frame::reset(EPOCH, GENERATION, STREAM_A, sequence, 0, CANCELLED);
    let charge = reset(2).encoded_len() + 2;
    let budget = QueueBudget::with_control_reserve(replay + charge, charge);
    assert!(budget.reserve_data(replay));
    let before = state.snapshot();
    let (tx, mut rx) = mpsc::channel(1);
    let (closed, discarded) = mpsc::channel(1);
    drop(discarded);

    assert!(budget.reserve_control(1));
    assert_eq!(
        try_queue_sequence_update(&tx, &budget, &mut state, reset(2), true),
        Err(SequenceUpdateError::Refused(QueueRefusal::Budget))
    );
    budget.release(1);
    tx.try_send(DataOutbound::Close).unwrap();
    for (writer, refusal) in [(&tx, QueueRefusal::Full), (&closed, QueueRefusal::Closed)] {
        assert_eq!(
            try_queue_sequence_update(writer, &budget, &mut state, reset(2), true),
            Err(SequenceUpdateError::Refused(refusal))
        );
        assert_eq!(budget.current(), replay);
        assert_eq!(state.snapshot(), before);
    }
    assert!(matches!(rx.try_recv(), Ok(DataOutbound::Close)));
    assert_eq!(
        try_queue_sequence_update(&tx, &budget, &mut state, reset(3), true),
        Err(SequenceUpdateError::Invalid)
    );
    assert_eq!(state.snapshot(), before);
    assert_eq!(budget.current(), replay);
    assert!(rx.is_empty());

    try_queue_sequence_update(&tx, &budget, &mut state, reset(2), true).unwrap();
    assert_eq!(budget.current(), replay + charge);
    let sent = state.direction(direction);
    assert_eq!(
        sent.retained_frame(1).unwrap().unwrap().payload.as_ptr(),
        allocation
    );
    assert_eq!(sent.replay_bytes(), replay + 2);
    let DataOutbound::Binary(item) = rx.try_recv().unwrap() else {
        panic!("expected RESET");
    };
    assert_eq!(Frame::decode(item.as_slice()).unwrap(), reset(2));
    drop(item);
    assert_eq!(budget.current(), replay + 2);
    state.apply_ack(direction, 2).unwrap();
    budget.release(replay + 2);
    assert_eq!(budget.current(), 0);
}

#[tokio::test]
async fn impossible_echo_writer_capacity_is_overload_only_on_a_live_carrier() {
    let mut fixture = LateFixture::new("one-slot-writer");
    let (tx, mut rx) = mpsc::channel(1);
    fixture.session_mut().active_carrier.as_mut().unwrap().tx = tx;
    let budget = fixture.session_mut().queue_budget.clone();
    let initial = budget.current();
    let before = fixture.cursors(STREAM_A);
    let body = vec![0x5a; wire::MAX_BODY_BYTES];
    for code in ["RESOURCE_EXHAUSTED", "REVERSE_CHANNEL_UNAVAILABLE"] {
        let mut refused = fixture.write(STREAM_A, &body);
        assert!(matches!(
            resolved(&mut refused),
            Some(Err(EchoOutcome::Failure {
                code: actual,
                execution: "not_dispatched",
            })) if actual == code
        ));
        assert_eq!(fixture.cursors(STREAM_A), before);
        assert!(fixture.stream(STREAM_A).pending_records.is_empty());
        assert!(fixture.stream(STREAM_A).response_records.is_empty());
        assert_eq!(budget.current(), initial);
        assert!(rx.try_recv().is_err());
        rx.close();
    }
}

#[tokio::test]
async fn only_replay_exhaustion_is_overload_when_a_sequence_batch_fails() {
    use tunnel_protocol::SequenceLimits;

    let mut fixture = LateFixture::new("two-frame-sequence");
    let budget = fixture.session_mut().queue_budget.clone();
    let initial = budget.current();
    let credit = wire::M2_INITIAL_WINDOW_BYTES as u64;
    let body = vec![0x5a; wire::MAX_BODY_BYTES];
    let one_frame = SequenceLimits {
        max_replay_frames: 1,
        ..SequenceLimits::default()
    };
    for (sequence, code) in [
        (
            StreamState::with_limits(STREAM_A, credit, one_frame).unwrap(),
            "RESOURCE_EXHAUSTED",
        ),
        (StreamState::new(STREAM_B, credit).unwrap(), "FRAME_LIMIT"),
    ] {
        fixture.stream_mut(STREAM_A).sequence = sequence;
        let before = fixture.cursors(STREAM_A);
        let mut refused = fixture.write(STREAM_A, &body);
        assert!(matches!(
            resolved(&mut refused),
            Some(Err(EchoOutcome::Failure {
                code: actual,
                execution: "not_dispatched",
            })) if actual == code
        ));
        assert_eq!(fixture.cursors(STREAM_A), before);
        assert_eq!(fixture.stream(STREAM_A).budget_bytes, 0);
        assert_eq!(budget.current(), initial);
        assert!(fixture.stream(STREAM_A).response_records.is_empty());
        assert!(fixture.drain_frames().is_empty());
    }
}

fn write_framed(
    fixture: &mut LateFixture,
    wire_bytes: &[u8],
) -> oneshot::Receiver<Result<Vec<u8>, EchoOutcome>> {
    use crate::consumer_framing::{ConsumerRecordAssembler, ConsumerRecordLimit};
    let mut assembler =
        ConsumerRecordAssembler::new(ConsumerRecordLimit::new(wire::MAX_BODY_BYTES));
    assembler.push(wire_bytes).unwrap();
    let record = assembler.next_record().unwrap().unwrap();
    assert_eq!(assembler.buffered(), 0);
    let (tx, rx) = oneshot::channel();
    fixture.actor.write_echo_stream_inner(
        super::StreamWriteTarget::Owned(fixture.key.clone(), STREAM_A, operation_id(STREAM_A)),
        super::StreamWriteBody::Echo(record),
        tx.into(),
    );
    rx
}

#[tokio::test]
async fn parked_websocket_prefix_counts_against_the_budget_until_replay_takes_over() {
    let mut fixture = LateFixture::new("retained-prefix");
    fixture.stream_mut(STREAM_A).sequence = StreamState::new(STREAM_A, NARROW_SEND_WINDOW).unwrap();
    let budget = fixture.session_mut().queue_budget.clone();
    let initial = budget.current();
    let record = b"\x00\x00\x00\x01x";
    let filler = budget.data_limit() - initial - (record.len() - 1);
    assert!(budget.reserve_data(filler));
    let mut refused = write_framed(&mut fixture, record);
    assert!(matches!(
        resolved(&mut refused),
        Some(Err(EchoOutcome::Failure {
            code: "RESOURCE_EXHAUSTED",
            execution: "not_dispatched"
        }))
    ));
    assert_eq!(budget.current(), initial + filler);
    assert!(!fixture.stream(STREAM_A).credit_held);
    assert!(fixture.stream(STREAM_A).pending_records.is_empty());
    assert_eq!(fixture.relay_last_emitted(STREAM_A), 0);
    budget.release(filler);

    let mut parked = write_framed(&mut fixture, record);
    for _ in 0..8 {
        fixture
            .actor
            .retry_pending_echo_records(&fixture.key, STREAM_A);
        assert!(resolved(&mut parked).is_none());
        assert_eq!(fixture.stream(STREAM_A).pending_record_bytes, record.len());
        assert_eq!(budget.current(), initial + record.len());
    }
    fixture
        .inbound(Frame::window_update(
            EPOCH,
            GENERATION,
            STREAM_A,
            record.len() as u64,
        ))
        .await;
    assert_eq!(fixture.stream(STREAM_A).pending_record_bytes, 0);
    let frames = fixture.drain_frames();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].payload, record);
    assert_eq!(budget.current(), initial + record.len());
    fixture
        .inbound(Frame::ack(EPOCH, GENERATION, STREAM_A, 1))
        .await;
    assert_eq!(budget.current(), initial);
}

#[tokio::test]
async fn writer_backpressure_charges_even_an_empty_framed_record() {
    let mut fixture = LateFixture::new("empty-prefix");
    let budget = fixture.session_mut().queue_budget.clone();
    let initial = budget.current();
    let _barriers = saturate_carrier_slots(&mut fixture);
    let mut parked = write_framed(&mut fixture, &[0; 4]);
    assert!(resolved(&mut parked).is_none());
    assert_eq!(fixture.stream(STREAM_A).pending_record_bytes, 4);
    assert_eq!(budget.current(), initial + 4);
    assert!(fixture.drain_frames().is_empty());
    fixture
        .actor
        .retry_pending_echo_records(&fixture.key, STREAM_A);
    assert_eq!(fixture.stream(STREAM_A).pending_record_bytes, 0);
    let frames = fixture.drain_frames();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].payload, [0; 4]);
    assert_eq!(budget.current(), initial + 4);
    fixture
        .inbound(Frame::ack(EPOCH, GENERATION, STREAM_A, 1))
        .await;
    assert_eq!(budget.current(), initial);
}

#[tokio::test]
async fn a_confirmation_moves_reply_fields_and_keeps_the_invalidation_identity() {
    let mut fixture = LateFixture::new("confirmation-transfer");
    let mut challenge = super::DeviceChallenge {
        message_id: "original-message".into(),
        stream_id: STREAM_A,
        service_id: Uuid::from_u128(9_004).to_string(),
        challenge_id: "live-challenge".into(),
        nonce: "one-time-value".into(),
        permission_digest: "original-digest".into(),
        grant_revision: 42,
        received_at: Instant::now(),
        lifetime: StdDuration::from_secs(5),
    };
    let id = challenge.message_id.as_ptr();
    let nonce = challenge.nonce.as_ptr();
    let digest = challenge.permission_digest.as_ptr();
    let confirmation = challenge.take_confirmation(&fixture.key, 1234);
    let ControlMessage::AuthorizationConfirmed(reply) = &confirmation else {
        panic!("expected a confirmation")
    };
    assert_eq!(reply.reply_to.as_ptr(), id);
    assert_eq!(reply.nonce.as_ptr(), nonce);
    assert_eq!(reply.permission_digest.as_ptr(), digest);
    assert_eq!(reply.remaining_ms, 1234);
    assert_eq!(reply.session_id, fixture.key.session_id);
    assert_eq!(reply.epoch, EPOCH);
    let text = wire::encode_control_message(&confirmation).unwrap();
    assert_eq!(wire::parse_control(text.as_bytes()).unwrap(), confirmation);
    // A deadline may pass between encoding and publication.
    fixture.actor.answer_terminal_stream_challenge(
        &fixture.key,
        &challenge,
        "authorization expired",
    );
    let messages = fixture.drain_control();
    let [ControlMessage::AuthorizationInvalidated(invalidation)] = messages.as_slice() else {
        panic!("expected one invalidation")
    };
    assert_eq!(invalidation.stream_id, STREAM_A);
    assert_eq!(invalidation.challenge_id, "live-challenge");
    assert_eq!(invalidation.grant_revision, 42);
}

#[tokio::test]
async fn a_parked_two_frame_head_keeps_its_turn_and_rejects_stale_commands() {
    let mut fixture = LateFixture::new("parked-order");
    let budget = fixture.session_mut().queue_budget.clone();
    let initial = budget.current();
    let _barriers = saturate_carrier_slots(&mut fixture);
    // Park in reverse stream order. A fresh command for the same stream
    // must still supply the right operation, even when a retry is due.
    let body = vec![0x6d; wire::MAX_BODY_BYTES];
    let mut small = fixture.write(STREAM_B, b"b");
    let mut large = fixture.write(STREAM_A, &body);
    let (tx, mut stale) = oneshot::channel();
    fixture.actor.write_echo_stream(
        fixture.key.clone(),
        STREAM_A,
        operation_id(STREAM_B),
        vec![1],
        tx,
    );
    assert!(matches!(
        resolved(&mut stale),
        Some(Err(EchoOutcome::Failure {
            code: "STREAM_NOT_FOUND",
            execution: "not_dispatched"
        }))
    ));
    assert!(matches!(
        fixture.data_rx.try_recv(),
        Ok(DataOutbound::Barrier(_))
    ));
    for _ in 0..8 {
        fixture.actor.retry_writer_held_http_for(&fixture.key);
        assert_eq!(fixture.relay_last_emitted(STREAM_A), 0);
        assert_eq!(fixture.relay_last_emitted(STREAM_B), 0);
        assert_eq!(budget.current(), initial + body.len() + 1);
    }
    assert!(matches!(
        fixture.data_rx.try_recv(),
        Ok(DataOutbound::Barrier(_))
    ));
    fixture.actor.retry_writer_held_http_for(&fixture.key);
    assert_eq!(fixture.relay_last_emitted(STREAM_A), 2);
    assert_eq!(fixture.relay_last_emitted(STREAM_B), 0);
    let frames = fixture.drain_frames();
    assert_eq!(frames.len(), 2);
    assert_eq!(
        [frames[0].payload.as_slice(), frames[1].payload.as_slice()].concat(),
        record(&body)
    );
    fixture.actor.retry_writer_held_http_for(&fixture.key);
    let frames = fixture.drain_frames();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].stream_id, STREAM_B);
    assert_eq!(frames[0].payload, record(b"b"));
    assert!(fixture.actor.http_maintenance.writer_held.is_empty());
    assert!(resolved(&mut large).is_none() && resolved(&mut small).is_none());
    assert_eq!(budget.current(), initial + body.len() + 1 + 8);
    for (id, ack) in [(STREAM_A, 2), (STREAM_B, 1)] {
        fixture
            .inbound(Frame::ack(EPOCH, GENERATION, id, ack))
            .await;
    }
    assert_eq!(budget.current(), initial);
}

#[tokio::test]
async fn maximum_echo_reserves_both_frames_or_publishes_nothing() {
    let mut fixture = LateFixture::new("two-frame-budget");
    let budget = fixture.session_mut().queue_budget.clone();
    let initial = budget.current();
    let body = vec![0x5a; wire::MAX_BODY_BYTES];
    let replay = body.len() + 4;
    let encoded = replay + 2 * tunnel_protocol::HEADER_LEN;
    let filler = budget.data_limit() - initial - replay - encoded + 1;
    assert!(budget.reserve_data(filler));
    let before = fixture.cursors(STREAM_A);
    let mut refused = fixture.write(STREAM_A, &body);
    assert!(matches!(
        resolved(&mut refused),
        Some(Err(EchoOutcome::Failure {
            code: "RESOURCE_EXHAUSTED",
            execution: "not_dispatched",
        }))
    ));
    assert_eq!(fixture.cursors(STREAM_A), before);
    assert_eq!(fixture.stream(STREAM_A).budget_bytes, 0);
    assert_eq!(budget.current(), initial + filler);
    assert!(fixture.drain_frames().is_empty());
    assert!(fixture.stream(STREAM_A).response_records.is_empty());
    budget.release(1);
    let mut accepted = fixture.write(STREAM_A, &body);
    assert!(resolved(&mut accepted).is_none());
    assert_eq!(budget.current(), budget.data_limit());
    let frames = fixture.drain_frames();
    assert_eq!(frames.len(), 2);
    assert_eq!(
        [frames[0].payload.as_slice(), frames[1].payload.as_slice()].concat(),
        record(&body)
    );
    assert_eq!(fixture.relay_last_emitted(STREAM_A), 2);
    assert_eq!(fixture.stream(STREAM_A).budget_bytes, replay);
    budget.release(filler - 1);
    assert_eq!(budget.current(), initial + replay);
    fixture
        .inbound(Frame::ack(EPOCH, GENERATION, STREAM_A, 2))
        .await;
    assert_eq!(budget.current(), initial);
    assert_eq!(fixture.stream(STREAM_A).budget_bytes, 0);
}

#[tokio::test]
async fn credit_bound_record_waits_for_window_update_and_then_takes_the_next_sequence() {
    let mut fixture = LateFixture::new("credit");
    let window = wire::M2_INITIAL_WINDOW_BYTES;
    // Two maximum records exhaust the initial absolute window exactly.
    let max_body = wire::MAX_BODY_BYTES;
    let _first = fixture.write(STREAM_A, &vec![0x11; max_body]);
    let _second = fixture.write(STREAM_A, &vec![0x22; max_body - 8]);
    let emitted = sequenced(&fixture.drain_frames());
    assert_eq!(
        emitted.len(),
        3,
        "two records span three frames: {emitted:?}"
    );
    assert_eq!(fixture.relay_last_emitted(STREAM_A), 3);
    let sent = fixture
        .stream(STREAM_A)
        .sequence
        .direction(Direction::RelayToConnector)
        .sent_bytes();
    assert_eq!(sent as usize, window, "the window is exactly consumed");
    let before = fixture.cursors(STREAM_A);
    let mut held = fixture.write(STREAM_A, b"held");
    assert!(resolved(&mut held).is_none());
    assert!(
        fixture.drain_frames().is_empty(),
        "no frame beyond credit is emitted"
    );
    assert_eq!(
        fixture.cursors(STREAM_A),
        before,
        "a held record reserves no sequence"
    );
    assert_eq!(fixture.stream(STREAM_A).pending_records.len(), 1);
    // The sibling is not blocked by A's exhausted credit.
    let _sibling = fixture.write(STREAM_B, b"b");
    assert_eq!(
        sequenced(&fixture.drain_frames()),
        vec![(STREAM_B, FrameKind::Data, 1)]
    );
    // Absolute credit from the connector releases the held record with the
    // continuing sequence.
    fixture
        .inbound(Frame::window_update(
            EPOCH,
            GENERATION,
            STREAM_A,
            (window * 2) as u64,
        ))
        .await;
    assert_eq!(
        sequenced(&fixture.drain_frames()),
        vec![(STREAM_A, FrameKind::Data, 4)]
    );
    assert_eq!(fixture.relay_last_emitted(STREAM_A), 4);
    assert!(fixture.stream(STREAM_A).pending_records.is_empty());
    assert!(fixture.session_alive());
}

// ---------------------------------------------------------------------------
// EC-037 / IN-06: late events are narrowly bound to a live stream and
// generation; they cannot recreate state, grant credit or touch a sibling.
// Malformed and conflicting frames still fence the whole session.
// ---------------------------------------------------------------------------

/// What an exit node from before task row T3C-40 does when the relay cancels an
/// exchange that is already complete: FIN, the ACK of the relay's RESET, by
/// which the relay reclaims the stream, and its own RESET (T3C-42).  Returns
/// that RESET, not yet delivered.
async fn cancelled_after_the_fin(fixture: &mut LateFixture) -> Frame {
    fixture
        .inbound(Frame::fin(EPOCH, GENERATION, STREAM_A, 1, 0))
        .await;
    let session = fixture.session_mut();
    let stream = session.streams.get_mut(&STREAM_A).expect("the stream");
    stream.end(&mut session.ended);
    assert!(RelayActor::queue_stream_terminal_frame_mode(
        fixture.session_mut(),
        STREAM_A,
        Terminal::Reset(tunnel_protocol::reset_reason::CANCELLED),
        true,
    ));
    assert_eq!(
        sequenced(&fixture.drain_frames()),
        vec![
            (STREAM_A, FrameKind::Fin, 1),
            (STREAM_A, FrameKind::Reset, 2)
        ]
    );
    fixture
        .inbound(Frame::ack(EPOCH, GENERATION, STREAM_A, 2))
        .await;
    assert!(!fixture.has_stream(STREAM_A), "the relay reclaimed it");
    assert!(
        fixture
            .drain_control()
            .iter()
            .any(|message| matches!(message, ControlMessage::StreamForget(_)))
    );
    assert!(fixture.drain_frames().is_empty());
    Frame::reset(
        EPOCH,
        GENERATION,
        STREAM_A,
        2,
        1,
        tunnel_protocol::reset_reason::CANCELLED,
    )
}

fn late_resets_answered(fixture: &LateFixture) -> u64 {
    fixture.actor.http_forward_diagnostics.late_resets()
}

#[tokio::test]
async fn a_new_ack_retries_a_late_reset_even_without_regular_ack_debt() {
    let mut fixture = LateFixture::new("late-reset-before-new-ack");
    let reset = cancelled_after_the_fin(&mut fixture).await;
    let session = fixture.session_mut();
    let tx = session.data_tx().expect("active carrier").clone();
    let budget = session.queue_budget.clone();
    let slots = tx
        .try_reserve_many(tx.max_capacity())
        .expect("empty carrier");
    fixture.inbound(reset).await;
    let session = fixture.session_mut();
    assert_eq!(session.late_resets.owed(), Some((STREAM_A, 2)));
    assert!(session.owed_acks.is_empty());
    assert!(session.flow_control_owed_deadline.is_idle());
    drop(slots);

    let ack = Frame::ack(EPOCH, GENERATION, STREAM_B, 1)
        .encode()
        .expect("ACK");
    fixture
        .actor
        .queue_ack_or_owe(&fixture.key, &tx, &budget, ack, GENERATION, STREAM_B, 1)
        .expect("room for both ACKs");
    assert_eq!(
        acks(&fixture.drain_frames()),
        [(STREAM_A, 2), (STREAM_B, 1)]
    );
    assert_eq!(late_resets_answered(&fixture), 1);
    assert!(fixture.session_mut().late_resets.is_empty());
}

#[tokio::test]
async fn a_first_refusal_gets_a_fresh_deadline_and_retries_before_the_next_ack() {
    let mut fixture = LateFixture::new("fresh-ack-deadline");
    let session = fixture.session_mut();
    let tx = session.data_tx().expect("active carrier").clone();
    let budget = session.queue_budget.clone();
    let expired = Instant::now();
    session.flow_control_owed_deadline.set(Some(expired));
    let slots = tx
        .try_reserve_many(tx.max_capacity())
        .expect("empty carrier");
    let ack = |sequence| {
        Frame::ack(EPOCH, GENERATION, STREAM_B, sequence)
            .encode()
            .expect("ACK")
    };
    fixture
        .actor
        .queue_ack_or_owe(&fixture.key, &tx, &budget, ack(1), GENERATION, STREAM_B, 1)
        .expect("deferred");
    let session = fixture.session_mut();
    assert_eq!(session.owed_acks[&STREAM_B].sequence, 1);
    assert!(
        session
            .flow_control_owed_deadline
            .deadline()
            .is_some_and(|deadline| deadline > expired)
    );
    drop(slots);

    fixture
        .actor
        .queue_ack_or_owe(&fixture.key, &tx, &budget, ack(2), GENERATION, STREAM_B, 2)
        .expect("room for both ACKs");
    assert_eq!(
        acks(&fixture.drain_frames()),
        [(STREAM_B, 1), (STREAM_B, 2)]
    );
    let session = fixture.session_mut();
    assert!(session.owed_acks.is_empty());
    assert!(session.flow_control_owed_deadline.is_idle());
}

#[tokio::test]
async fn a_late_reset_behind_the_devices_fin_is_acknowledged_once() {
    let mut fixture = LateFixture::new("late-reset");
    let reset = cancelled_after_the_fin(&mut fixture).await;

    // Nothing else is, whatever a device sends for the stream.
    for junk in [
        Frame::reset(EPOCH, GENERATION, STREAM_A, 1, 1, 4_002),
        Frame::reset(EPOCH, GENERATION, STREAM_A, 3, 1, 4_002),
        Frame::reset(EPOCH, GENERATION, STREAM_A, u64::MAX, 1, 4_002),
        Frame::fin(EPOCH, GENERATION, STREAM_A, 2, 1),
        Frame::data(EPOCH, GENERATION, STREAM_A, 2, 1, record(b"late")),
        Frame::ack(EPOCH, GENERATION, STREAM_A, 1),
    ] {
        fixture.inbound(junk).await;
        assert!(fixture.drain_frames().is_empty());
    }

    fixture.inbound(reset.clone()).await;
    let answers = fixture.drain_frames();
    assert_eq!(acks(&answers), vec![(STREAM_A, 2)]);
    assert_eq!(answers.len(), 1);
    for _ in 0..3 {
        fixture.inbound(reset.clone()).await;
    }
    assert!(
        fixture.drain_frames().is_empty(),
        "one answer, not one each"
    );
    assert!(fixture.drain_control().is_empty());
    assert_eq!(late_resets_answered(&fixture), 1);
    assert!(fixture.session_alive() && !fixture.has_stream(STREAM_A));

    // Above the highest forgotten stream nothing changed.
    fixture
        .inbound(Frame::reset(EPOCH, GENERATION, STREAM_B + 1, 2, 1, 4_002))
        .await;
    assert!(!fixture.session_alive());
    assert_eq!(fixture.close_reason(), Some("INVALID_RESET"));
}

/// The ACK waits for a full carrier, and goes out on the one that is active
/// when there is room, with that one's generation.
#[tokio::test]
async fn an_owed_ack_for_a_late_reset_outlives_a_full_carrier() {
    for replaced in [false, true] {
        let mut fixture = LateFixture::new("late-reset-full");
        let reset = cancelled_after_the_fin(&mut fixture).await;
        // With no stream left the session is idle for the tick.
        fixture.session_mut().streams.clear();
        let (full, mut blocked) = mpsc::channel(1);
        full.try_send(DataOutbound::Barrier(oneshot::channel().0))
            .expect("one slot");
        let session = fixture.session_mut();
        let carrier = session.active_carrier.as_mut().expect("a carrier");
        let roomy = std::mem::replace(&mut carrier.tx, full);
        fixture.inbound(reset).await;
        assert_eq!(late_resets_answered(&fixture), 0);
        assert!(fixture.session_alive());

        fixture.actor.tick().await;
        assert_eq!(late_resets_answered(&fixture), 0, "still full");
        let mut generation = GENERATION;
        let answers = if replaced {
            generation += 1;
            let session = fixture.session_mut();
            session.generation = generation;
            session.active_carrier.as_mut().expect("a carrier").tx = roomy;
            fixture.actor.tick().await;
            fixture.drain_frames()
        } else {
            blocked.try_recv().expect("the writer took one");
            fixture.actor.tick().await;
            let Ok(DataOutbound::Binary(mut bytes)) = blocked.try_recv() else {
                panic!("the owed ACK");
            };
            let frame = Frame::decode(bytes.as_slice()).expect("decodes");
            bytes.release();
            vec![frame]
        };
        assert_eq!(acks(&answers), vec![(STREAM_A, 2)], "replaced {replaced}");
        assert_eq!(answers[0].generation, generation);
        assert_eq!(late_resets_answered(&fixture), 1);
        fixture.actor.tick().await;
        assert_eq!(late_resets_answered(&fixture), 1);
        assert!(fixture.session_alive());
    }
}

#[tokio::test]
async fn late_frames_on_a_forgotten_stream_are_dropped_while_the_sibling_keeps_serving() {
    let mut fixture = LateFixture::new("forgotten");
    // Sibling B is live with one outstanding record.
    let mut b1 = fixture.write(STREAM_B, b"b1");
    assert_eq!(
        sequenced(&fixture.drain_frames()),
        vec![(STREAM_B, FrameKind::Data, 1)]
    );

    // Close A: relay FIN 1, connector FIN 1 acknowledging it, relay ACK, and
    // the owner's STREAM_FORGET reclaims the stream.
    assert!(fixture.close(STREAM_A));
    assert_eq!(
        sequenced(&fixture.drain_frames()),
        vec![(STREAM_A, FrameKind::Fin, 1)]
    );
    fixture
        .inbound(Frame::fin(EPOCH, GENERATION, STREAM_A, 1, 1))
        .await;
    assert_eq!(acks(&fixture.drain_frames()), vec![(STREAM_A, 1)]);
    let forgets: Vec<u64> = fixture
        .drain_control()
        .into_iter()
        .filter_map(|message| match message {
            ControlMessage::StreamForget(forget) => Some(forget.stream_id),
            _ => None,
        })
        .collect();
    assert_eq!(
        forgets,
        vec![STREAM_A],
        "the owner reclaims exactly stream A"
    );
    assert!(!fixture.has_stream(STREAM_A));
    assert_eq!(
        fixture
            .actor
            .sessions
            .get(&fixture.key.scope())
            .map(|session| session.forgotten_stream_through),
        Some(STREAM_A)
    );
    let receipts_before = fixture.actor.stream_terminal_receipt_events.len();
    let terminals_before = fixture.actor.stream_terminal_events.len();
    let sibling_before = fixture.cursors(STREAM_B);

    // Late DATA, FIN, RESET, ACK, credit and a replay of the accepted FIN on
    // the forgotten stream, interleaved with nothing else.
    for late in [
        Frame::window_update(EPOCH, GENERATION, STREAM_A, u64::MAX / 2),
        Frame::data(EPOCH, GENERATION, STREAM_A, 2, 1, record(b"late")),
        Frame::fin(EPOCH, GENERATION, STREAM_A, 2, 1),
        Frame::reset(EPOCH, GENERATION, STREAM_A, 2, 1, 4_002),
        Frame::ack(EPOCH, GENERATION, STREAM_A, 1),
        Frame::fin(EPOCH, GENERATION, STREAM_A, 1, 1),
    ] {
        fixture.inbound(late).await;
        assert!(
            fixture.session_alive(),
            "a late frame on a forgotten stream never fences"
        );
        assert!(
            !fixture.has_stream(STREAM_A),
            "a late frame cannot recreate state"
        );
    }
    assert!(
        fixture.drain_frames().is_empty(),
        "no ACK, credit or terminal is emitted for it"
    );
    assert!(
        fixture.drain_control().is_empty(),
        "no second FORGET or control reply"
    );
    assert_eq!(
        fixture.actor.stream_terminal_receipt_events.len(),
        receipts_before
    );
    assert_eq!(fixture.actor.stream_terminal_events.len(), terminals_before);
    assert!(!fixture.actor.owner_forgets.contains_key(&fixture.key));
    assert_eq!(
        fixture.cursors(STREAM_B),
        sibling_before,
        "late credit on A grants B nothing"
    );

    // The sibling continues in both directions with the continuing sequence.
    fixture
        .inbound(Frame::data(
            EPOCH,
            GENERATION,
            STREAM_B,
            1,
            1,
            record(b"resp-b1"),
        ))
        .await;
    assert_eq!(resolved_ok(&mut b1), Some(record(b"resp-b1")));
    assert_eq!(acks(&fixture.drain_frames()), vec![(STREAM_B, 1)]);
    let mut b2 = fixture.write(STREAM_B, b"b2");
    assert_eq!(
        sequenced(&fixture.drain_frames()),
        vec![(STREAM_B, FrameKind::Data, 2)]
    );
    assert!(resolved(&mut b2).is_none());

    // A frame for a stream that never existed above the FORGET watermark is
    // not a late event: it still fences the session, interrupting B.
    fixture
        .inbound(Frame::data(
            EPOCH,
            GENERATION,
            STREAM_B + 1,
            1,
            0,
            record(b"ghost"),
        ))
        .await;
    assert!(
        !fixture.session_alive(),
        "an unknown live stream ID fails closed"
    );
    assert_eq!(fixture.close_reason(), Some("UNKNOWN_STREAM"));
    assert!(matches!(
        resolved(&mut b2),
        Some(Err(EchoOutcome::Failure {
            code: "REVERSE_CHANNEL_INTERRUPTED",
            ..
        }))
    ));
}

#[tokio::test]
async fn identical_replay_is_idempotent_and_conflicting_replay_fences_the_session() {
    let mut fixture = LateFixture::new("replay");
    let mut a1 = fixture.write(STREAM_A, b"a1");
    let mut b1 = fixture.write(STREAM_B, b"b1");
    fixture.drain_frames();
    let response = Frame::data(EPOCH, GENERATION, STREAM_A, 1, 1, record(b"resp-a1"));
    fixture.inbound(response.clone()).await;
    assert_eq!(resolved_ok(&mut a1), Some(record(b"resp-a1")));
    assert_eq!(acks(&fixture.drain_frames()), vec![(STREAM_A, 1)]);
    let after_first = fixture.cursors(STREAM_A);
    let credit_before = fixture
        .stream(STREAM_A)
        .sequence
        .direction(Direction::ConnectorToRelay)
        .receive_credit();

    // The identical frame again: acknowledged again, delivered never again,
    // no counter movement and no fresh credit.
    fixture.inbound(response.clone()).await;
    assert!(fixture.session_alive());
    let frames = fixture.drain_frames();
    assert_eq!(
        acks(&frames),
        vec![(STREAM_A, 1)],
        "a duplicate is re-acknowledged"
    );
    assert!(
        frames
            .iter()
            .all(|frame| frame.kind != FrameKind::WindowUpdate),
        "a duplicate grants no receive credit"
    );
    assert_eq!(fixture.cursors(STREAM_A), after_first);
    assert_eq!(
        fixture
            .stream(STREAM_A)
            .sequence
            .direction(Direction::ConnectorToRelay)
            .receive_credit(),
        credit_before
    );
    assert!(
        fixture.stream(STREAM_A).response_bytes.is_empty(),
        "no partial second delivery"
    );
    assert!(fixture.stream(STREAM_A).response_records.is_empty());

    // The same sequence with different content is a protocol error while its
    // fingerprint is retained: the session fences and the sibling is
    // interrupted with a typed outcome.
    fixture
        .inbound(Frame::data(
            EPOCH,
            GENERATION,
            STREAM_A,
            1,
            1,
            record(b"resp-a1-forged"),
        ))
        .await;
    assert!(
        !fixture.session_alive(),
        "a conflicting replay fails closed"
    );
    assert_eq!(fixture.close_reason(), Some("INVALID_SEQUENCE"));
    assert!(matches!(
        resolved(&mut b1),
        Some(Err(EchoOutcome::Failure {
            code: "REVERSE_CHANNEL_INTERRUPTED",
            ..
        }))
    ));
}

#[tokio::test]
async fn malformed_bytes_beside_a_healthy_sibling_fence_before_reaching_stream_state() {
    for (label, reason, malformed) in [
        ("truncated-header", "INVALID_FRAME", vec![0x01_u8; 7]),
        (
            "oversized",
            "FRAME_LIMIT",
            vec![0x00_u8; tunnel_protocol::frame::MAX_FRAME_LEN + 1],
        ),
        ("invalid-kind", "INVALID_FRAME", {
            let mut bytes = Frame::data(EPOCH, GENERATION, STREAM_A, 1, 0, record(b"x"))
                .encode()
                .expect("frame encodes");
            bytes[0] = 0xff;
            bytes
        }),
    ] {
        let mut fixture = LateFixture::new(&format!("malformed-{label}"));
        let mut b1 = fixture.write(STREAM_B, b"b1");
        fixture.drain_frames();
        let a_before = fixture.cursors(STREAM_A);
        fixture.inbound_bytes(malformed).await;
        assert!(
            !fixture.session_alive(),
            "{label}: malformed bytes fail closed"
        );
        assert_eq!(fixture.close_reason(), Some(reason), "{label}");
        assert!(
            matches!(
                resolved(&mut b1),
                Some(Err(EchoOutcome::Failure {
                    code: "REVERSE_CHANNEL_INTERRUPTED",
                    ..
                }))
            ),
            "{label}: the healthy sibling is interrupted with a typed outcome"
        );
        assert_eq!(
            a_before[4], 0,
            "{label}: no stream cursor moved before the fence"
        );
    }
}

#[tokio::test]
async fn stale_epoch_or_generation_on_the_active_carrier_fails_closed() {
    for (label, frame) in [
        (
            "stale-generation",
            Frame::data(EPOCH, GENERATION - 1, STREAM_A, 1, 0, record(b"x")),
        ),
        (
            "future-generation",
            Frame::data(EPOCH, GENERATION + 1, STREAM_A, 1, 0, record(b"x")),
        ),
        (
            "stale-epoch",
            Frame::data(EPOCH - 1, GENERATION, STREAM_A, 1, 0, record(b"x")),
        ),
    ] {
        let mut fixture = LateFixture::new(&format!("stale-{label}"));
        let mut b1 = fixture.write(STREAM_B, b"b1");
        fixture.drain_frames();
        fixture.inbound(frame).await;
        assert!(
            !fixture.session_alive(),
            "{label}: STALE_DATA fences the session"
        );
        assert_eq!(fixture.close_reason(), Some("STALE_DATA"), "{label}");
        assert!(matches!(
            resolved(&mut b1),
            Some(Err(EchoOutcome::Failure {
                code: "REVERSE_CHANNEL_INTERRUPTED",
                ..
            }))
        ));
    }
}

// ---------------------------------------------------------------------------
// EC-044: direction and terminal-precedence dimensions of the shared
// validator on the device carrier (generation, fragmentation and post-drain
// rejection are covered above and in the rotation freeze regressions).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn acknowledgement_beyond_the_relay_direction_fails_closed() {
    let mut fixture = LateFixture::new("ack-direction");
    let _a1 = fixture.write(STREAM_A, b"a1");
    fixture.drain_frames();
    assert_eq!(fixture.relay_last_emitted(STREAM_A), 1);
    // A cumulative ACK is bounded by the opposite direction's emitted cursor.
    fixture
        .inbound(Frame::data(
            EPOCH,
            GENERATION,
            STREAM_A,
            1,
            2,
            record(b"resp"),
        ))
        .await;
    assert!(
        !fixture.session_alive(),
        "an ACK beyond last_emitted is a protocol error"
    );
    assert_eq!(fixture.close_reason(), Some("INVALID_SEQUENCE"));
}

#[tokio::test]
async fn connector_terminal_precedence_allows_one_reset_after_fin_and_nothing_after() {
    let mut fixture = LateFixture::new("terminal-precedence");
    let mut a1 = fixture.write(STREAM_A, b"a1");
    let mut b1 = fixture.write(STREAM_B, b"b1");
    fixture.drain_frames();
    fixture
        .inbound(Frame::fin(EPOCH, GENERATION, STREAM_A, 1, 1))
        .await;
    let frames = fixture.drain_frames();
    assert_eq!(acks(&frames), vec![(STREAM_A, 1)]);
    assert_eq!(
        sequenced(&frames),
        vec![(STREAM_A, FrameKind::Fin, 2)],
        "the relay half-closes with the next sequence after its one DATA frame"
    );
    assert!(fixture.stream(STREAM_A).terminal);
    assert_eq!(
        fixture
            .stream(STREAM_A)
            .sequence
            .direction(Direction::ConnectorToRelay)
            .receive_terminal(),
        Some(Terminal::Fin)
    );
    // M6-C86: the connector's FIN leaves a1 unanswered for good, so its
    // waiter fails at once instead of parking until the consumer's deadline.
    assert!(matches!(
        resolved(&mut a1),
        Some(Err(EchoOutcome::Failure {
            code: "DEVICE_CLOSED",
            execution: "unknown",
        }))
    ));

    // One RESET after FIN is accepted and acknowledged, but the relay emits
    // no second terminal in its own direction. The connector still has not
    // acknowledged the relay's FIN (ack 1), which is what keeps the tombstone
    // live for the checks below; before M6-C86 the unresolvable a1 waiter
    // kept it live instead.
    fixture
        .inbound(Frame::reset(EPOCH, GENERATION, STREAM_A, 2, 1, 4_010))
        .await;
    assert!(fixture.session_alive());
    let frames = fixture.drain_frames();
    assert_eq!(acks(&frames), vec![(STREAM_A, 2)]);
    assert!(
        sequenced(&frames).is_empty(),
        "no duplicate terminal after FIN: {frames:?}"
    );
    assert_eq!(
        fixture
            .stream(STREAM_A)
            .sequence
            .direction(Direction::RelayToConnector)
            .send_terminal_sequence(),
        Some(2)
    );
    assert_eq!(
        fixture
            .stream(STREAM_A)
            .sequence
            .direction(Direction::ConnectorToRelay)
            .receive_terminal(),
        Some(Terminal::Reset(4_010))
    );

    // DATA after the connector's terminal is a protocol error: the session
    // fences and the sibling's outstanding record is interrupted.
    fixture
        .inbound(Frame::data(
            EPOCH,
            GENERATION,
            STREAM_A,
            3,
            1,
            record(b"after"),
        ))
        .await;
    assert!(!fixture.session_alive());
    assert_eq!(fixture.close_reason(), Some("INVALID_SEQUENCE"));
    assert!(matches!(
        resolved(&mut b1),
        Some(Err(EchoOutcome::Failure {
            code: "REVERSE_CHANNEL_INTERRUPTED",
            ..
        }))
    ));
}

// ---------------------------------------------------------------------------
// EC-047: error/close frames use the current accepted per-direction
// sequence, with no hard-coded gap and no duplicate terminal result.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn consumer_close_uses_the_next_sequence_after_zero_one_and_many_records() {
    for prior in [0_u64, 1, 3] {
        let mut fixture = LateFixture::new(&format!("close-after-{prior}"));
        let mut waiters = Vec::new();
        for index in 0..prior {
            waiters.push(fixture.write(STREAM_A, format!("a{index}").as_bytes()));
        }
        fixture.drain_frames();
        // The connector answers every record so both directions hold
        // `prior` accepted frames.
        for index in 0..prior {
            fixture
                .inbound(Frame::data(
                    EPOCH,
                    GENERATION,
                    STREAM_A,
                    index + 1,
                    prior,
                    record(format!("r{index}").as_bytes()),
                ))
                .await;
        }
        fixture.drain_frames();
        for (index, waiter) in waiters.iter_mut().enumerate() {
            assert_eq!(
                resolved_ok(waiter),
                Some(record(format!("r{index}").as_bytes()))
            );
        }
        assert_eq!(fixture.relay_last_emitted(STREAM_A), prior);
        assert_eq!(fixture.recv_contiguous(STREAM_A), prior);

        assert!(fixture.close(STREAM_A));
        let frames = fixture.drain_frames();
        assert_eq!(
            sequenced(&frames),
            vec![(STREAM_A, FrameKind::Fin, prior + 1)],
            "prior={prior}: FIN takes exactly the next accepted sequence"
        );
        let fin = frames
            .iter()
            .find(|frame| frame.kind == FrameKind::Fin)
            .expect("FIN");
        assert_eq!(
            fin.ack, prior,
            "prior={prior}: FIN carries the accepted receive cursor"
        );
        assert_eq!(fin.generation, GENERATION);
        assert_eq!(
            fixture
                .stream(STREAM_A)
                .sequence
                .direction(Direction::RelayToConnector)
                .send_terminal_sequence(),
            Some(prior + 1)
        );

        // Closing again is idempotent: no second terminal, no cursor change.
        assert!(fixture.close(STREAM_A));
        assert!(
            fixture.drain_frames().is_empty(),
            "prior={prior}: no duplicate FIN"
        );
        assert_eq!(fixture.relay_last_emitted(STREAM_A), prior + 1);

        // The connector's own FIN completes the stream with one ACK and one
        // FORGET; the relay never emits a second terminal.
        fixture
            .inbound(Frame::fin(
                EPOCH,
                GENERATION,
                STREAM_A,
                prior + 1,
                prior + 1,
            ))
            .await;
        let frames = fixture.drain_frames();
        assert_eq!(acks(&frames), vec![(STREAM_A, prior + 1)]);
        assert!(
            sequenced(&frames).is_empty(),
            "prior={prior}: no terminal after FIN"
        );
        let forgets = fixture
            .drain_control()
            .into_iter()
            .filter(|message| matches!(message, ControlMessage::StreamForget(_)))
            .count();
        assert_eq!(forgets, 1, "prior={prior}: exactly one owner FORGET");
        assert!(!fixture.has_stream(STREAM_A));
        assert!(
            fixture.has_stream(STREAM_B),
            "prior={prior}: the sibling is retained"
        );
        assert!(fixture.session_alive());
    }
}

#[tokio::test]
async fn reciprocal_reset_uses_the_next_sequence_after_zero_one_and_many_records() {
    for prior in [0_u64, 1, 3] {
        let mut fixture = LateFixture::new(&format!("reset-after-{prior}"));
        for index in 0..prior {
            drop(fixture.write(STREAM_A, format!("a{index}").as_bytes()));
        }
        fixture.drain_frames();
        for index in 0..prior {
            fixture
                .inbound(Frame::data(
                    EPOCH,
                    GENERATION,
                    STREAM_A,
                    index + 1,
                    prior,
                    record(format!("r{index}").as_bytes()),
                ))
                .await;
        }
        fixture.drain_frames();
        let reset = Frame::reset(EPOCH, GENERATION, STREAM_A, prior + 1, prior, 4_002);
        fixture.inbound(reset.clone()).await;
        let frames = fixture.drain_frames();
        assert_eq!(acks(&frames), vec![(STREAM_A, prior + 1)]);
        assert_eq!(
            sequenced(&frames),
            vec![(STREAM_A, FrameKind::Reset, prior + 1)],
            "prior={prior}: the reciprocal RESET takes exactly the next accepted sequence"
        );
        let reciprocal = frames
            .iter()
            .find(|frame| frame.kind == FrameKind::Reset)
            .expect("RESET");
        assert_eq!(
            reciprocal.ack,
            prior + 1,
            "prior={prior}: RESET acknowledges the peer RESET"
        );
        assert_eq!(reciprocal.reset_reason().expect("reason"), Some(4_002));
        assert_eq!(fixture.relay_last_emitted(STREAM_A), prior + 1);

        // A duplicate peer RESET is re-acknowledged but never answered twice,
        // and a consumer close after the RESET adds no terminal either.
        fixture.inbound(reset).await;
        let frames = fixture.drain_frames();
        assert_eq!(acks(&frames), vec![(STREAM_A, prior + 1)]);
        assert!(
            sequenced(&frames).is_empty(),
            "prior={prior}: no duplicate RESET"
        );
        assert!(fixture.close(STREAM_A));
        assert!(
            fixture.drain_frames().is_empty(),
            "prior={prior}: no FIN after RESET"
        );
        assert_eq!(fixture.relay_last_emitted(STREAM_A), prior + 1);
        assert!(fixture.session_alive());
        assert!(fixture.has_stream(STREAM_B));
    }
}

#[tokio::test]
async fn late_response_for_an_owner_closed_stream_is_discarded_without_fencing_the_session() {
    // Regression from the queue-saturation gate after EC-045: the owner side
    // closes a stream (the ingress reset the peer request half) while a
    // dispatched record's waiter is still outstanding.  The connector already
    // holds that record and answers it after the close.  That answer is late,
    // not unsolicited: it must be discarded on the tombstone with the cursors
    // and ACK advancing normally, the session must stay alive and the sibling
    // must keep serving.  A second, genuinely unsolicited record on the same
    // closed stream is still a protocol failure.
    let mut fixture = LateFixture::new("orphaned-response");
    let mut a1 = fixture.write(STREAM_A, b"a1");
    let mut b1 = fixture.write(STREAM_B, b"b1");
    assert_eq!(
        sequenced(&fixture.drain_frames()),
        vec![
            (STREAM_A, FrameKind::Data, 1),
            (STREAM_B, FrameKind::Data, 1)
        ]
    );
    assert!(fixture.close(STREAM_A));
    assert!(
        matches!(
            resolved(&mut a1),
            Some(Err(EchoOutcome::Failure {
                code: "REVERSE_CHANNEL_INTERRUPTED",
                execution: "unknown",
            }))
        ),
        "the outstanding waiter is failed with the typed unknown outcome"
    );
    assert_eq!(fixture.stream(STREAM_A).orphaned_response_records, 1);
    assert_eq!(
        sequenced(&fixture.drain_frames()),
        vec![(STREAM_A, FrameKind::Fin, 2)],
        "the owner close takes the next relay sequence"
    );

    // The connector answers the record it received before the close.
    fixture
        .inbound(Frame::data(
            EPOCH,
            GENERATION,
            STREAM_A,
            1,
            2,
            record(b"resp-a1"),
        ))
        .await;
    assert!(
        fixture.session_alive(),
        "a late answer to an owner-closed stream must not fence the session"
    );
    assert_eq!(fixture.close_reason(), None);
    assert_eq!(fixture.recv_contiguous(STREAM_A), 1);
    assert_eq!(acks(&fixture.drain_frames()), vec![(STREAM_A, 1)]);
    let closed = fixture.stream(STREAM_A);
    assert_eq!(closed.orphaned_response_records, 0);
    assert_eq!(closed.late_response_records, 1);
    assert!(closed.response_bytes.is_empty());
    assert!(closed.terminal);

    // The sibling is untouched and still resolves its own record.
    fixture
        .inbound(Frame::data(
            EPOCH,
            GENERATION,
            STREAM_B,
            1,
            1,
            record(b"resp-b1"),
        ))
        .await;
    assert_eq!(resolved_ok(&mut b1), Some(record(b"resp-b1")));
    assert!(fixture.session_alive());

    // Beyond the orphan allowance a record on the closed stream is
    // unsolicited and fences the session exactly as before.
    fixture
        .inbound(Frame::data(
            EPOCH,
            GENERATION,
            STREAM_A,
            2,
            2,
            record(b"unsolicited"),
        ))
        .await;
    assert!(!fixture.session_alive());
    assert_eq!(fixture.close_reason(), Some("INVALID_SEQUENCE"));
}

#[tokio::test]
async fn partial_late_response_keeps_its_framing_across_the_owner_close() {
    // The close must not clear a half-received response record: the
    // remainder arrives after the close and completes the same record, so
    // the length prefix of any later record stays aligned.
    let mut fixture = LateFixture::new("orphaned-partial");
    let mut a1 = fixture.write(STREAM_A, b"a1");
    let _ = fixture.drain_frames();
    let full = record(b"resp-a1-partial");
    let (head, tail) = full.split_at(6);
    fixture
        .inbound(Frame::data(
            EPOCH,
            GENERATION,
            STREAM_A,
            1,
            1,
            head.to_vec(),
        ))
        .await;
    let _ = fixture.drain_frames();
    assert!(resolved(&mut a1).is_none());
    assert_eq!(fixture.stream(STREAM_A).response_bytes, head);

    assert!(fixture.close(STREAM_A));
    assert!(matches!(resolved(&mut a1), Some(Err(_))));
    assert_eq!(
        fixture.stream(STREAM_A).response_bytes,
        head,
        "partial response bytes survive the close"
    );
    let _ = fixture.drain_frames();

    fixture
        .inbound(Frame::data(
            EPOCH,
            GENERATION,
            STREAM_A,
            2,
            2,
            tail.to_vec(),
        ))
        .await;
    assert!(fixture.session_alive());
    assert_eq!(fixture.close_reason(), None);
    let closed = fixture.stream(STREAM_A);
    assert!(closed.response_bytes.is_empty());
    assert_eq!(closed.late_response_records, 1);
    assert_eq!(closed.orphaned_response_records, 0);
    assert_eq!(fixture.recv_contiguous(STREAM_A), 2);
}

#[tokio::test]
async fn connector_terminal_releases_a_partial_response_and_keeps_the_tombstone_reclaimable() {
    // Audit finding on the orphan allowance: a connector that answers the
    // owner's close with its own FIN while a response record is half
    // received must not leave a tombstone that STREAM_FORGET can never
    // reclaim.  The partial bytes and their charge are released on the
    // connector terminal, the late-reply allowance closes, and the stream
    // becomes a FORGET candidate once the relay's FIN is acknowledged.
    let mut fixture = LateFixture::new("orphaned-terminal");
    let mut a1 = fixture.write(STREAM_A, b"a1");
    let _ = fixture.drain_frames();
    let full = record(b"resp-a1-partial");
    let (head, _tail) = full.split_at(6);
    fixture
        .inbound(Frame::data(
            EPOCH,
            GENERATION,
            STREAM_A,
            1,
            1,
            head.to_vec(),
        ))
        .await;
    let _ = fixture.drain_frames();
    assert!(fixture.close(STREAM_A));
    assert!(matches!(resolved(&mut a1), Some(Err(_))));
    let _ = fixture.drain_frames();
    let budget_before = fixture.stream(STREAM_A).budget_bytes;
    assert!(budget_before >= head.len());
    assert_eq!(fixture.stream(STREAM_A).orphaned_response_records, 1);

    // The connector acknowledges the relay's FIN (sequence 2) and ends its
    // own direction without completing the record.
    fixture
        .inbound(Frame::fin(EPOCH, GENERATION, STREAM_A, 2, 2))
        .await;
    assert!(fixture.session_alive());
    assert_eq!(fixture.close_reason(), None);
    // Both terminals are now authenticated and nothing is retained, so the
    // tombstone is reclaimed on this very ACK path: the stream is gone, the
    // sibling is untouched and the session keeps serving.
    assert!(
        !fixture.has_stream(STREAM_A),
        "the tombstone must be reclaimed once both terminals are in and no partial record is retained"
    );
    assert!(fixture.has_stream(STREAM_B));
    let mut b1 = fixture.write(STREAM_B, b"b1");
    let _ = fixture.drain_frames();
    fixture
        .inbound(Frame::data(
            EPOCH,
            GENERATION,
            STREAM_B,
            1,
            1,
            record(b"resp-b1"),
        ))
        .await;
    assert_eq!(resolved_ok(&mut b1), Some(record(b"resp-b1")));
    let _ = budget_before;
}

// ---------------------------------------------------------------------------
// M7-I27: typed first causes for the stream terminal latch.
//
// `StreamTerminalCause` distinguishes the conditions a close can prove for
// itself.  Each regression below produces exactly one condition and asserts
// exactly the cause it proves, with the existing latch semantics unchanged:
// one immutable, payload-free record per stream, captured at the first
// terminal transition and therefore before STREAM_FORGET can reclaim it.
// Nothing here changes when a stream closes, what is emitted, or the
// `STREAM_CLOSED` reason string.
// ---------------------------------------------------------------------------

/// Fill the device carrier's bounded writer queue with barriers so the next
/// terminal frame cannot be handed to a carrier that is still live.
///
/// Barriers carry no queue-budget charge, so this saturates the writer slots
/// exactly, without also draining the byte budget and blurring the two facts.
fn saturate_carrier_slots(fixture: &mut LateFixture) -> Vec<oneshot::Receiver<()>> {
    let data_tx = fixture
        .session_mut()
        .data_tx()
        .cloned()
        .expect("fixture carrier sender");
    let mut held = Vec::new();
    loop {
        let (done, waiter) = oneshot::channel();
        if data_tx.try_send(DataOutbound::Barrier(done)).is_err() {
            break;
        }
        held.push(waiter);
    }
    assert_eq!(
        data_tx.capacity(),
        0,
        "the writer queue must have no free slot"
    );
    assert!(!data_tx.is_closed(), "the carrier itself stays live");
    held
}

/// Smaller than the four-byte length prefix alone, so no complete record
/// can ever fit this absolute window.
const NARROW_SEND_WINDOW: u64 = 4;

/// Give stream A a send window too small for any complete record, so the
/// next write is parked on cumulative send credit and on nothing else.
///
/// Deliberately not "write until the initial window is exhausted": that
/// route also charges the session queue budget, which is the *other* fact
/// the close site reads.  Starting from a narrow window keeps the queue and
/// budget far from full, so the cause under test is the only one available.
fn park_first_write_on_credit(
    fixture: &mut LateFixture,
) -> oneshot::Receiver<Result<Vec<u8>, EchoOutcome>> {
    fixture.stream_mut(STREAM_A).sequence =
        StreamState::new(STREAM_A, NARROW_SEND_WINDOW).expect("narrow credit window");
    let mut parked = fixture.write(STREAM_A, b"needs-credit");
    assert!(
        resolved(&mut parked).is_none(),
        "the record is parked, not refused"
    );
    assert!(
        fixture.stream(STREAM_A).credit_held,
        "the credit decision is what parked it"
    );
    assert_eq!(fixture.stream(STREAM_A).pending_records.len(), 1);
    assert!(
        fixture.drain_frames().is_empty(),
        "no DATA frame is emitted for a record that does not fit the credit"
    );
    assert_eq!(
        fixture.relay_last_emitted(STREAM_A),
        0,
        "a parked record reserves no sequence"
    );
    parked
}

/// The same refused terminal on a carrier that is *gone* is carrier loss,
/// not queue exhaustion, and stays unclassified.
///
/// This is the discriminating case for the liveness half of the close site's
/// classification. It is built on the byte-budget arm deliberately: a sender
/// whose receiver has been dropped reports its buffer as entirely free, so
/// the writer-slot arm can never fire for a lost carrier, while an exhausted
/// data budget looks identical whether the carrier is alive or gone. Without
/// the liveness guard this close would be mislabelled a capacity problem.
#[tokio::test]
async fn terminal_refused_by_a_lost_carrier_is_not_queue_exhaustion() {
    let mut fixture = LateFixture::new("cause-carrier-lost");
    // Drop the connector's receiving end: the carrier is gone.
    let (_unused_tx, unused_rx) = mpsc::channel(1);
    drop(std::mem::replace(&mut fixture.data_rx, unused_rx));
    // And leave the data lane with no byte headroom at all.
    let session = fixture.session_mut();
    while session.queue_budget.reserve_data(1) {}
    let queue_budget = session.queue_budget.clone();
    let data_tx = session
        .data_tx()
        .cloned()
        .expect("carrier sender outlives the receiver");
    assert!(data_tx.is_closed(), "the carrier is gone");
    assert!(
        queue_budget.data_exhausted(),
        "and the data lane has no headroom, which alone would read as exhaustion"
    );

    assert!(fixture.close(STREAM_A));

    assert_eq!(
        fixture.terminal_latch(STREAM_A),
        ("STREAM_CLOSED", None),
        "a terminal refused by a lost carrier is carrier loss, not exhaustion"
    );
    assert!(
        fixture.stream(STREAM_A).terminal_fin_failure,
        "the terminal-FIN failure marker is unchanged by the classification"
    );
    assert!(fixture.session_alive());
}

/// A close whose own terminal frame is refused by a live but full carrier
/// queue is queue exhaustion, and is latched as exactly that.
#[tokio::test]
async fn terminal_refused_by_a_full_live_carrier_latches_queue_exhaustion() {
    let mut fixture = LateFixture::new("cause-queue-exhausted");
    let _held = saturate_carrier_slots(&mut fixture);

    assert!(fixture.close(STREAM_A));

    assert_eq!(
        fixture.terminal_latch(STREAM_A),
        ("STREAM_CLOSED", Some(StreamTerminalCause::QueueExhausted)),
        "a terminal the live carrier queue refused is queue exhaustion"
    );
    assert!(
        fixture.stream(STREAM_A).terminal,
        "the stream still reaches its terminal tombstone"
    );
    assert!(
        fixture.stream(STREAM_A).terminal_fin_failure,
        "and still carries the terminal-FIN failure marker"
    );
    assert_eq!(
        fixture.relay_last_emitted(STREAM_A),
        0,
        "no phantom FIN consumed a sequence number"
    );
    assert!(
        fixture.terminal_events(STREAM_B).is_empty(),
        "the sibling stream is untouched"
    );
    assert!(fixture.session_alive());
}

/// A stream whose head record is still parked for cumulative send credit when
/// it closes is latched as delayed credit, not as a generic close and not as
/// queue exhaustion: its own FIN is queued normally.
#[tokio::test]
async fn terminal_while_the_head_record_waits_for_credit_latches_delayed_credit() {
    let mut fixture = LateFixture::new("cause-delayed-credit");
    let _parked = park_first_write_on_credit(&mut fixture);

    assert!(fixture.close(STREAM_A));

    assert_eq!(
        fixture.terminal_latch(STREAM_A),
        ("STREAM_CLOSED", Some(StreamTerminalCause::DelayedCredit)),
        "a terminal reached while the head record waits on credit is delayed credit"
    );
    let frames = fixture.drain_frames();
    assert_eq!(
        sequenced(&frames),
        vec![(STREAM_A, FrameKind::Fin, 1)],
        "the FIN itself is queued normally: this is not queue exhaustion"
    );
    assert!(
        !fixture.stream(STREAM_A).terminal_fin_failure,
        "and carries no terminal-FIN failure marker"
    );
    assert!(fixture.session_alive());
}

/// Credit that arrives before the close clears the marker, so the same stream
/// then closes unclassified. This is the negative half of the regression
/// above: the marker tracks the credit decision, not queue depth.
#[tokio::test]
async fn credit_that_arrives_before_the_close_leaves_the_terminal_unclassified() {
    let mut fixture = LateFixture::new("cause-credit-released");
    let _parked = park_first_write_on_credit(&mut fixture);

    fixture
        .inbound(Frame::window_update(
            EPOCH,
            GENERATION,
            STREAM_A,
            wire::M2_INITIAL_WINDOW_BYTES as u64,
        ))
        .await;
    assert!(
        !fixture.stream(STREAM_A).credit_held,
        "the admitted record clears the marker"
    );
    assert!(fixture.stream(STREAM_A).pending_records.is_empty());
    fixture.drain_frames();

    assert!(fixture.close(STREAM_A));

    assert_eq!(
        fixture.terminal_latch(STREAM_A),
        ("STREAM_CLOSED", None),
        "a close with nothing to prove stays unclassified"
    );
}

/// A physical public response write that stalls past the relay's own bounded
/// write deadline is a typed physical write timeout, and that cause is latched
/// at the first terminal transition, before STREAM_FORGET removes the stream.
///
/// The stall is real: `send_until` is the relay's own deadline wrapper and it
/// is driven here against a write that never completes, exactly as
/// `physical_write_deadline_remains_a_timeout_before_expiry` does in
/// `consumer_write_diagnostics`.  The deadline is shortened to milliseconds
/// so the regression does not sleep; the production callsite passes the same
/// wrapper its own five-second bound.
#[tokio::test]
async fn a_stalled_physical_write_latches_its_timeout_before_stream_forget() {
    // 1. The physical write stalls past the relay's own deadline.
    let outcome = send_until(
        std::future::pending::<Result<(), ()>>(),
        tokio::time::Instant::now() + StdDuration::from_millis(5),
    )
    .await;
    assert_eq!(
        outcome,
        ConsumerWriteOutcome::TimedOut,
        "the relay's own write deadline, not the consumer's authorization, ended the write"
    );
    assert!(outcome.is_timed_out());
    assert!(!outcome.is_sent());

    // 2. That outcome, and only that outcome, proves the typed cause the
    //    public handler carries into its close.
    let cause = outcome.terminal_cause();
    assert_eq!(cause, Some(StreamTerminalCause::PhysicalWriteTimeout));

    // 3. The close latches it at the first terminal transition.
    let mut fixture = LateFixture::new("cause-physical-write-timeout");
    assert!(fixture.close_with_cause(STREAM_A, cause));
    assert_eq!(
        fixture.terminal_latch(STREAM_A),
        (
            "STREAM_CLOSED",
            Some(StreamTerminalCause::PhysicalWriteTimeout)
        )
    );
    let frames = fixture.drain_frames();
    assert_eq!(sequenced(&frames), vec![(STREAM_A, FrameKind::Fin, 1)]);

    // A second close cannot overwrite or duplicate the latch.
    assert!(fixture.close_with_cause(STREAM_A, Some(StreamTerminalCause::QueueExhausted)));
    assert_eq!(
        fixture.terminal_latch(STREAM_A),
        (
            "STREAM_CLOSED",
            Some(StreamTerminalCause::PhysicalWriteTimeout)
        ),
        "the first terminal latch is immutable"
    );

    // 4. The connector's FIN completes the stream; the owner reclaims it with
    //    exactly one STREAM_FORGET and joins every piece of its state.
    fixture
        .inbound(Frame::fin(EPOCH, GENERATION, STREAM_A, 1, 1))
        .await;
    let forgets = fixture
        .drain_control()
        .into_iter()
        .filter(|message| matches!(message, ControlMessage::StreamForget(_)))
        .count();
    assert_eq!(forgets, 1, "exactly one owner FORGET reclaims the stream");
    assert!(
        !fixture.has_stream(STREAM_A),
        "cleanup joined: no stream state survives the FORGET"
    );
    assert!(
        fixture
            .actor
            .sessions
            .get(&fixture.key.scope())
            .is_some_and(|session| session.terminal_fin_failure_deadline.is_idle()),
        "cleanup joined: no terminal-FIN debt is left armed"
    );

    // 5. The latch outlives the state it describes, with the same cause.
    assert_eq!(
        fixture.terminal_latch(STREAM_A),
        (
            "STREAM_CLOSED",
            Some(StreamTerminalCause::PhysicalWriteTimeout)
        ),
        "the typed cause was latched before STREAM_FORGET and survives it"
    );
    assert!(fixture.session_alive());
}

/// Only the relay's own write deadline proves a physical write timeout. An
/// authorization expiry, a transport failure and a completed write prove
/// nothing and must stay unclassified.
#[test]
fn only_the_write_deadline_proves_a_physical_write_timeout() {
    assert_eq!(
        ConsumerWriteOutcome::TimedOut.terminal_cause(),
        Some(StreamTerminalCause::PhysicalWriteTimeout)
    );
    for outcome in [
        ConsumerWriteOutcome::Sent,
        ConsumerWriteOutcome::Expired,
        ConsumerWriteOutcome::Failed,
    ] {
        assert_eq!(
            outcome.terminal_cause(),
            None,
            "{outcome:?} is not the relay's own physical write deadline"
        );
    }
}

/// An unclaimed admission lease that reaches its absolute deadline is latched
/// as lease expiry by the actor tick that expires it.
#[tokio::test]
async fn an_expired_unclaimed_admission_lease_latches_lease_expiry() {
    let mut fixture = LateFixture::new("cause-admission-lease");
    let now = Instant::now();
    // Stream A's lease is unclaimed and already past its deadline; stream B
    // claimed its lease, so the same tick must leave it alone.
    fixture.stream_mut(STREAM_A).admission_deadline = now - StdDuration::from_secs(1);
    fixture.stream_mut(STREAM_B).open_refusal.claim_admission();
    fixture.stream_mut(STREAM_B).admission_deadline = now - StdDuration::from_secs(1);

    let key = fixture.key.clone();
    fixture.actor.expire_unclaimed_echo_streams(&key, now);

    assert_eq!(
        fixture.terminal_latch(STREAM_A),
        (
            "STREAM_CLOSED",
            Some(StreamTerminalCause::AdmissionLeaseExpired)
        ),
        "the expired unclaimed lease is the cause of this terminal"
    );
    assert!(
        fixture.terminal_events(STREAM_B).is_empty(),
        "a claimed lease is not expired by the same tick"
    );
    assert!(!fixture.stream(STREAM_B).terminal);

    // A repeated tick is idempotent: the latch stays single and immutable.
    fixture.actor.expire_unclaimed_echo_streams(&key, now);
    assert_eq!(
        fixture.terminal_latch(STREAM_A),
        (
            "STREAM_CLOSED",
            Some(StreamTerminalCause::AdmissionLeaseExpired)
        )
    );
    assert!(fixture.session_alive());
}

/// The same expiry on a stream whose OPEN is still pending has no terminal
/// transition yet, so the cause is held on the stream and applied to the
/// deferred terminal once the connector admits it. The latch stays a
/// first-transition record; nothing is published early.
#[tokio::test]
async fn an_expired_lease_on_a_pending_open_defers_its_cause_to_the_real_terminal() {
    let mut fixture = LateFixture::new("cause-admission-lease-pending");
    let now = Instant::now();
    // The fixture builds admitted streams and an admitted stream never
    // becomes pending again, so this one is rebuilt in its initial state.
    fixture.stream_mut(STREAM_A).admission = crate::actor::StreamAdmission::OpenPending;
    fixture.stream_mut(STREAM_A).admission_deadline = now - StdDuration::from_secs(1);

    let key = fixture.key.clone();
    fixture.actor.expire_unclaimed_echo_streams(&key, now);

    assert!(
        fixture.terminal_events(STREAM_A).is_empty(),
        "a pending OPEN has no terminal transition to latch yet"
    );
    assert!(
        !fixture.stream(STREAM_A).terminal,
        "and no terminal tombstone is invented for it"
    );
    assert_eq!(
        fixture.stream(STREAM_A).admission.deferred_terminal_cause(),
        Some(StreamTerminalCause::AdmissionLeaseExpired),
        "the cause is held for the terminal the admitted OPEN will produce"
    );
    assert!(
        fixture.stream(STREAM_A).admission.registration_dropped(),
        "the registration is recorded as dropped, exactly as before"
    );
    assert!(fixture.session_alive());
}

/// A close completed by the shutdown drain is latched as a planned drain, and
/// a cause the closing handler already proved is preserved through it.
#[tokio::test]
async fn a_close_completed_by_the_shutdown_drain_latches_planned_drain() {
    let mut fixture = LateFixture::new("cause-planned-drain");
    let key = fixture.key.clone();
    let (response, mut receiver) = oneshot::channel();
    fixture
        .actor
        .apply_terminal_command_during_drain(Command::CloseEchoStream {
            key: key.clone(),
            stream_id: STREAM_A,
            operation_id: operation_id(STREAM_A),
            cause: None,
            peer_admission: Default::default(),
            response,
        });
    assert_eq!(
        receiver.try_recv().ok(),
        Some(true),
        "the drain completes the close"
    );
    assert_eq!(
        fixture.terminal_latch(STREAM_A),
        ("STREAM_CLOSED", Some(StreamTerminalCause::PlannedDrain)),
        "an otherwise unclassified close on the drain path is a planned drain"
    );
    let frames = fixture.drain_frames();
    assert_eq!(
        sequenced(&frames),
        vec![(STREAM_A, FrameKind::Fin, 1)],
        "the drain still queues the device-facing FIN"
    );

    // A handler that proved its own cause keeps it: the drain never overwrites
    // a cause established at a real close site.
    let (response, mut receiver) = oneshot::channel();
    fixture
        .actor
        .apply_terminal_command_during_drain(Command::CloseEchoStream {
            key,
            stream_id: STREAM_B,
            operation_id: operation_id(STREAM_B),
            cause: Some(StreamTerminalCause::PeerMembershipExpired),
            peer_admission: Default::default(),
            response,
        });
    assert_eq!(receiver.try_recv().ok(), Some(true));
    assert_eq!(
        fixture.terminal_latch(STREAM_B),
        (
            "STREAM_CLOSED",
            Some(StreamTerminalCause::PeerMembershipExpired)
        ),
        "the drain preserves a cause the closing handler proved"
    );
}

// ---------------------------------------------------------------------------
// M6-C86: a connector terminal must fail every response waiter it leaves
// unanswered, promptly, instead of leaving the consumer to its own timeout.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_connector_reset_fails_every_outstanding_response_waiter_at_once() {
    // The connector's stream authorization lapsed (M6-C87): it answered a1,
    // discarded a2 and reset the stream. Before M6-C86 the relay marked the
    // stream terminal and left a2's waiter pending, so the consumer heard
    // nothing until its own 30 s timeout.
    let mut fixture = LateFixture::new("connector-reset-waiters");
    let mut a1 = fixture.write(STREAM_A, b"a1");
    let mut a2 = fixture.write(STREAM_A, b"a2");
    let mut b1 = fixture.write(STREAM_B, b"b1");
    assert_eq!(
        sequenced(&fixture.drain_frames()),
        vec![
            (STREAM_A, FrameKind::Data, 1),
            (STREAM_A, FrameKind::Data, 2),
            (STREAM_B, FrameKind::Data, 1)
        ]
    );
    fixture
        .inbound(Frame::data(
            EPOCH,
            GENERATION,
            STREAM_A,
            1,
            2,
            record(b"resp-a1"),
        ))
        .await;
    fixture
        .inbound(Frame::reset(
            EPOCH,
            GENERATION,
            STREAM_A,
            2,
            2,
            tunnel_protocol::reset_reason::AUTHORIZATION_EXPIRED,
        ))
        .await;
    assert!(
        fixture.session_alive(),
        "a stream RESET is not a session failure"
    );
    assert_eq!(resolved_ok(&mut a1), Some(record(b"resp-a1")));
    assert!(
        matches!(
            resolved(&mut a2),
            Some(Err(EchoOutcome::Failure {
                code: "DEVICE_RESET",
                execution: "unknown",
            }))
        ),
        "the record the connector will never answer fails at once with a typed outcome"
    );
    assert!(fixture.stream(STREAM_A).response_records.is_empty());
    assert!(fixture.stream(STREAM_A).terminal);
    assert!(
        resolved(&mut b1).is_none(),
        "the sibling stream's outstanding record is untouched"
    );
}

#[tokio::test]
async fn a_gap_may_promote_more_than_one_maximum_record_of_valid_responses() {
    let mut fixture = LateFixture::new("coalesced-gap");
    let mut first = fixture.write(STREAM_A, &vec![1; wire::MAX_BODY_BYTES]);
    let mut second = fixture.write(STREAM_A, b"second");
    fixture.drain_frames();
    let sibling = fixture.cursors(STREAM_B);
    let largest = record(&vec![
        1;
        wire::MAX_BODY_BYTES
            + super::MAX_ECHO_RESPONSE_EXTRA_BYTES
    ]);
    let small = record(b"second");
    let mut suffix = largest[tunnel_protocol::MAX_PAYLOAD_LEN..].to_vec();
    suffix.extend_from_slice(&small);
    let prefix = largest[..tunnel_protocol::MAX_PAYLOAD_LEN].to_vec();
    let ack = fixture.relay_last_emitted(STREAM_A);
    assert_eq!(ack, 3);
    let gap = Frame::data(EPOCH, GENERATION, STREAM_A, 2, ack, suffix);
    fixture.inbound(gap.clone()).await;
    assert_eq!(fixture.recv_contiguous(STREAM_A), 0);
    assert!(resolved(&mut first).is_none() && resolved(&mut second).is_none());
    fixture
        .inbound(Frame::data(EPOCH, GENERATION, STREAM_A, 1, ack, prefix))
        .await;
    assert!(fixture.session_alive(), "{:?}", fixture.close_reason());
    assert_eq!(resolved_ok(&mut first), Some(largest));
    assert_eq!(resolved_ok(&mut second), Some(small));
    assert_eq!(fixture.recv_contiguous(STREAM_A), 2);
    fixture.inbound(gap).await;
    assert_eq!(fixture.cursors(STREAM_B), sibling);
    let stream = fixture.stream(STREAM_A);
    assert!(stream.response_bytes.is_empty());
    assert!(stream.response_records.is_empty());
    assert_eq!(stream.budget_bytes, 0);
    assert_eq!(
        stream
            .sequence
            .direction(Direction::ConnectorToRelay)
            .delivered_contiguous(),
        2
    );
}
