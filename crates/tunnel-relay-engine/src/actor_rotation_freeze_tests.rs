//! Deterministic regressions for the relay-side rotation freeze.
//!
//! From `ROTATE_QUIESCE` until the connector's `ROTATE_COMMITTED` (or the
//! final owner `ROTATE_ABORTED`) the relay must not emit sequenced
//! DATA/FIN/RESET on the old carrier, must hold new consumer output bounded
//! against the session queue budget, and must pause new OPEN admission so the
//! immutable roster fixed at QUIESCE cannot drift.  Every scenario drives the
//! real actor handlers with an explicit connector stand-in; there is no socket
//! I/O and no wall-clock waiting.

use std::{
    collections::BTreeSet,
    time::{Duration as StdDuration, Instant},
};

use chrono::{DateTime, Duration, Utc};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{
    AuthenticatedConsumer, DeviceIdentity, GrantSnapshot, OwnerClaim, PermissionSet,
};
use tunnel_protocol::rotation::{RotationConfig, RotationPhase};
use tunnel_protocol::rotation_control::{
    DrainProof, FenceSnapshot, ResumeDirectionState, RotateAborted, RotateCommitted, RotateDrained,
    RotateFrozen, RotateRequest, RotateRetired, RotationAttemptIdentity, StreamAck, StreamFence,
    StreamForget,
};
use tunnel_protocol::{
    ControlMessage, Direction, Frame, FrameKind, Rejected, StreamState, Terminal,
};
use uuid::Uuid;

use super::stream_identity_tests::{
    admitted_control_actor, session_attempt, test_rotation_runtime,
    test_rotation_runtime_with_config,
};
use super::{
    CarrierKey, ControlOutbound, DataCarrier, DataOutbound, DeviceChallenge, DeviceSession,
    DispatchRequest, EchoOutcome, M2Stream, RelayActor, SessionIdentity, SessionKey, runtime, wire,
};

const STREAM_ID: u64 = 7;
const OPERATION_ID: &str = "freeze-operation";
const OPEN_MESSAGE_ID: &str = "freeze-open";
const CONNECTOR_FROZEN_ID: &str = "connector-frozen";
const CONNECTOR_DRAINED_ID: &str = "connector-drained";
const CONNECTOR_COMMITTED_ID: &str = "connector-committed";
const CONNECTOR_RETIRED_ID: &str = "connector-retired";
const CONNECTOR_ABORTED_ID: &str = "connector-aborted";

/// One decoded item taken from a data writer queue.
enum Observed {
    Frame(Frame),
    Barrier(oneshot::Sender<()>),
    Close,
}

fn drain_data(rx: &mut mpsc::Receiver<DataOutbound>) -> Vec<Observed> {
    let mut items = Vec::new();
    while let Ok(item) = rx.try_recv() {
        items.push(match item {
            DataOutbound::Binary(mut bytes) => {
                let frame = Frame::decode(bytes.as_slice()).expect("relay data frame decodes");
                bytes.release();
                Observed::Frame(frame)
            }
            DataOutbound::Barrier(tx) => Observed::Barrier(tx),
            DataOutbound::Close => Observed::Close,
        });
    }
    items
}

fn is_sequenced(frame: &Frame) -> bool {
    matches!(
        frame.kind,
        FrameKind::Data | FrameKind::Fin | FrameKind::Reset
    )
}

/// `(kind, sequence, generation)` for every sequenced frame, in queue order.
fn sequenced(items: &[Observed]) -> Vec<(FrameKind, u64, u64)> {
    items
        .iter()
        .filter_map(|item| match item {
            Observed::Frame(frame) if is_sequenced(frame) => {
                Some((frame.kind, frame.sequence, frame.generation))
            }
            _ => None,
        })
        .collect()
}

fn record_bodies(items: &[Observed]) -> Vec<Vec<u8>> {
    items
        .iter()
        .filter_map(|item| match item {
            Observed::Frame(frame) if frame.kind == FrameKind::Data && frame.payload.len() >= 4 => {
                Some(frame.payload[4..].to_vec())
            }
            _ => None,
        })
        .collect()
}

fn has_close(items: &[Observed]) -> bool {
    items.iter().any(|item| matches!(item, Observed::Close))
}

fn assert_held(receiver: &mut oneshot::Receiver<Result<Vec<u8>, EchoOutcome>>, label: &str) {
    assert!(
        matches!(
            receiver.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ),
        "{label}: a record written while the relay writer is frozen must stay pending"
    );
}

/// The admitted M2 stream the fixture builds, for `stream_id`.
#[allow(clippy::too_many_arguments)]
fn fixture_stream(
    stream_id: u64,
    open_message_id: &str,
    operation_id: &str,
    service_id: Uuid,
    consumer: &AuthenticatedConsumer,
    grant: &GrantSnapshot,
    consumer_expires_at: DateTime<Utc>,
    open_pending: bool,
) -> M2Stream {
    let sequence = StreamState::new(stream_id, wire::M2_INITIAL_WINDOW_BYTES as u64)
        .expect("fixture stream sequence");
    M2Stream {
        credit_held: false,
        open_message_id: open_message_id.to_owned(),
        operation_id: operation_id.to_owned(),
        request_id: None,
        service_id,
        consumer: consumer.clone(),
        grant: crate::actor::grant_digests::GrantDigests::default()
            .bind_stream(grant.clone(), None)
            .0,
        sequence,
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
        consumer_expires_at,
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
        // No fixture drops a registration, so no deferred pre-admission
        // terminal cause applies.
        admission: if open_pending {
            crate::actor::StreamAdmission::OpenPending
        } else {
            crate::actor::StreamAdmission::Admitted
        },
        closed: CancellationToken::new(),
        admission_deadline: Instant::now() + StdDuration::from_secs(60),
        authorization_failure_code: None,
        http: None,
        open_refusal: Default::default(),
    }
}

struct FreezeFixture {
    actor: RelayActor,
    key: SessionKey,
    attempt: RotationAttemptIdentity,
    control_rx: mpsc::Receiver<ControlOutbound>,
    old_rx: mpsc::Receiver<DataOutbound>,
    candidate_rx: mpsc::Receiver<DataOutbound>,
    old_carrier: CarrierKey,
    candidate_carrier: CarrierKey,
    device_id: Uuid,
    service_id: Uuid,
    consumer: AuthenticatedConsumer,
    grant: GrantSnapshot,
    consumer_expires_at: DateTime<Utc>,
    snapshot_id: String,
    quiesce_message_id: String,
    relay_frozen_message_id: String,
    relay_fence: Option<FenceSnapshot>,
    commit_message_id: String,
    retire_message_id: String,
    /// OPENs seen by any control drain, including the drains inside the
    /// phase helpers, so a test can count every OPEN the relay queued.
    opens_drained: usize,
}

impl FreezeFixture {
    /// An M2 session with one authorized stream, an active old carrier and a
    /// ready rotation candidate.  The pure rotation state is `Preparing` with
    /// candidate readiness recorded, so `begin_rotation_quiesce` is the next
    /// real transition.
    fn new(label: &str, open_pending: bool) -> Self {
        Self::with_overlap(label, open_pending, None)
    }

    /// [`Self::new`], with another overlap time for the rotation attempt.
    fn with_overlap(label: &str, open_pending: bool, overlap_ms: Option<u64>) -> Self {
        let now = Utc::now();
        let tenant_id = Uuid::from_u128(7_001);
        let device_id = Uuid::from_u128(7_002);
        let principal_id = Uuid::from_u128(7_003);
        let service_id = Uuid::from_u128(7_004);
        let identity = DeviceIdentity {
            tenant_id,
            device_id,
            owner_user_id: principal_id,
            credential_id: Uuid::from_u128(7_005),
            spki_fingerprint: format!("freeze-{label}-spki"),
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
            session_id: format!("freeze-{label}"),
            epoch: 1,
        });
        let (mut actor, registration) = admitted_control_actor(identity, key.clone());
        let owner_id = runtime::owner_id(
            &actor
                .sessions
                .get(&key.scope())
                .expect("fixture session")
                .owner,
        );
        let attempt = session_attempt(&key, &owner_id, label, 1);
        let capacity = actor.options.limits.max_queue_messages;
        let (old_tx, old_rx) = mpsc::channel(capacity);
        let (candidate_tx, candidate_rx) = mpsc::channel(capacity);
        let old_carrier = CarrierKey {
            session: key.clone(),
            generation: attempt.old_generation,
            connection_id: attempt.old_connection_id.clone(),
        };
        let candidate_carrier = CarrierKey {
            session: key.clone(),
            generation: attempt.new_generation,
            connection_id: attempt.new_connection_id.clone(),
        };
        let now_ms = super::monotonic_millis();
        let mut rotation = match overlap_ms {
            None => test_rotation_runtime(now_ms, attempt.clone(), now_ms + 60_000),
            Some(overlap_ms) => test_rotation_runtime_with_config(
                now_ms,
                attempt.clone(),
                now_ms + overlap_ms,
                RotationConfig::new(300_000, overlap_ms - 1, overlap_ms).expect("rotation policy"),
            ),
        };
        rotation
            .state
            .prepare(attempt.clone(), now_ms)
            .expect("fixture rotation prepares");
        rotation
            .state
            .candidate_ready(&attempt, now_ms)
            .expect("fixture candidate is ready");
        rotation.candidate = Some(DataCarrier {
            disconnecting: Default::default(),
            context: candidate_carrier.context(),
            tx: candidate_tx,
        });
        rotation.old_connection_id = attempt.old_connection_id.clone();
        rotation.prepare_message_id = "relay-prepare".to_owned();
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
        let consumer_expires_at = now + Duration::minutes(10);
        let session = actor
            .sessions
            .get_mut(&key.scope())
            .expect("fixture session");
        session.profile = runtime::RuntimeProfile::M2;
        session.generation = attempt.old_generation;
        session.connection_id = attempt.old_connection_id.clone();
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: old_carrier.context(),
            tx: old_tx,
        });
        session.rotation = Some(rotation);
        session.next_stream_id = STREAM_ID + 1;
        session.streams.insert(
            STREAM_ID,
            Box::new(fixture_stream(
                STREAM_ID,
                OPEN_MESSAGE_ID,
                OPERATION_ID,
                service_id,
                &consumer,
                &grant,
                consumer_expires_at,
                open_pending,
            )),
        );
        Self {
            actor,
            key,
            attempt,
            control_rx: registration.rx,
            old_rx,
            candidate_rx,
            old_carrier,
            candidate_carrier,
            device_id,
            service_id,
            consumer,
            grant,
            consumer_expires_at,
            snapshot_id: String::new(),
            quiesce_message_id: String::new(),
            relay_frozen_message_id: String::new(),
            relay_fence: None,
            commit_message_id: String::new(),
            retire_message_id: String::new(),
            opens_drained: 0,
        }
    }

    fn session(&self) -> &DeviceSession {
        self.actor
            .sessions
            .get(&self.key.scope())
            .expect("fixture session")
    }

    /// Add another admitted stream to the fixture session.
    fn add_stream(&mut self, stream_id: u64) {
        let stream = fixture_stream(
            stream_id,
            &format!("{OPEN_MESSAGE_ID}-{stream_id}"),
            &format!("{OPERATION_ID}-{stream_id}"),
            self.service_id,
            &self.consumer,
            &self.grant,
            self.consumer_expires_at,
            false,
        );
        let session = self
            .actor
            .sessions
            .get_mut(&self.key.scope())
            .expect("fixture session");
        session.next_stream_id = session.next_stream_id.max(stream_id + 1);
        session.streams.insert(stream_id, Box::new(stream));
    }

    fn stream(&self) -> &M2Stream {
        self.session()
            .streams
            .get(&STREAM_ID)
            .expect("fixture stream")
    }

    fn rotation(&self) -> &super::RotationRuntime {
        self.session().rotation.as_ref().expect("fixture rotation")
    }

    fn assert_socket_counts(&self, attached: u64, slots: u64) {
        let metrics = self.actor.metrics_snapshot();
        assert_eq!(
            (metrics.sessions.sockets, metrics.sessions.socket_slots),
            (attached, slots),
            "carrier counts in {:?}",
            self.phase()
        );
        assert_eq!(
            metrics,
            crate::metrics::ActorMetrics::from(&self.actor.snapshot())
        );
    }

    fn phase(&self) -> RotationPhase {
        self.rotation().state.phase()
    }

    fn rotation_status(&self) -> tunnel_protocol::rotation::RotationStatus {
        self.rotation().state.status()
    }

    /// The attempt's absolute overlap deadline.  Deterministic regressions pass
    /// it straight to the relay deadline poll instead of waiting for it.
    fn overlap_deadline_ms(&self) -> u64 {
        self.rotation_status()
            .deadline_ms
            .expect("live attempt has an absolute overlap deadline")
    }

    /// Every retained cursor and credit of the fixture stream, in both
    /// directions.  Recovery must preserve these exactly.
    fn retained_cursors(&self) -> Vec<[u64; 8]> {
        [Direction::RelayToConnector, Direction::ConnectorToRelay]
            .into_iter()
            .map(|direction| {
                let stream = self.stream();
                let state = stream.sequence.direction(direction);
                [
                    state.last_emitted(),
                    state.peer_acked(),
                    state.recv_contiguous(),
                    state.delivered_contiguous(),
                    state.sent_bytes(),
                    state.received_bytes(),
                    state.send_credit(),
                    state.receive_credit(),
                ]
            })
            .collect()
    }

    fn relay_last_emitted(&self) -> u64 {
        self.stream()
            .sequence
            .direction(Direction::RelayToConnector)
            .last_emitted()
    }

    fn budget_used(&self) -> usize {
        self.session().queue_budget.used()
    }

    fn write(&mut self, body: &[u8]) -> oneshot::Receiver<Result<Vec<u8>, EchoOutcome>> {
        let (response, receiver) = oneshot::channel();
        self.actor.write_echo_stream(
            self.key.clone(),
            STREAM_ID,
            OPERATION_ID.to_owned(),
            body.to_vec(),
            response,
        );
        receiver
    }

    fn drain_control(&mut self) -> Vec<ControlMessage> {
        let mut messages = Vec::new();
        while let Ok(item) = self.control_rx.try_recv() {
            match item {
                ControlOutbound::Text(mut queued) => {
                    let message = wire::parse_control(queued.as_bytes())
                        .expect("relay control message decodes");
                    queued.release();
                    if matches!(message, ControlMessage::Open(_)) {
                        self.opens_drained += 1;
                    }
                    messages.push(message);
                }
                ControlOutbound::Close => panic!("relay closed the control socket"),
            }
        }
        messages
    }

    /// Enter `Quiescing` through the real coordinator path and capture the
    /// QUIESCE identity the connector stand-in must reply to.
    fn quiesce(&mut self) {
        self.quiesce_roster(&[STREAM_ID]);
    }

    /// `quiesce` for a roster that also holds finite (unary) echoes.
    fn quiesce_roster(&mut self, roster: &[u64]) {
        self.actor.begin_rotation_quiesce(&self.key);
        assert_eq!(self.phase(), RotationPhase::Quiescing);
        let quiesce = self
            .drain_control()
            .into_iter()
            .find_map(|message| match message {
                ControlMessage::RotateQuiesce(quiesce) => Some(quiesce),
                _ => None,
            })
            .expect("relay queues ROTATE_QUIESCE");
        assert_eq!(quiesce.roster.stream_ids, roster.to_vec());
        self.snapshot_id = quiesce.roster.snapshot_id.clone();
        self.quiesce_message_id = quiesce.message_id.clone();
    }

    /// Complete the old writer barrier and let the coordinator measure its
    /// immutable fence.  Returns the sequenced frames queued before the
    /// barrier and asserts nothing sequenced was queued behind it.
    fn complete_barrier(&mut self) -> Vec<(FrameKind, u64, u64)> {
        let items = drain_data(&mut self.old_rx);
        let mut before = Vec::new();
        let mut barrier = None;
        let mut behind = Vec::new();
        for item in items {
            match item {
                Observed::Barrier(tx) => barrier = Some(tx),
                Observed::Frame(frame) if barrier.is_none() => before.push(Observed::Frame(frame)),
                Observed::Frame(frame) => behind.push(Observed::Frame(frame)),
                Observed::Close => panic!("old carrier closed before the writer barrier"),
            }
        }
        assert!(
            sequenced(&behind).is_empty(),
            "sequenced frames were queued behind the fence barrier: {:?}",
            sequenced(&behind)
        );
        barrier
            .expect("relay queues the writer barrier")
            .send(())
            .expect("barrier receiver is retained by the rotation runtime");
        self.actor.poll_rotation_barrier(&self.key);
        self.relay_fence = self
            .session()
            .rotation
            .as_ref()
            .and_then(|rotation| rotation.fences.own().cloned());
        sequenced(&before)
    }

    /// Drive the writer's actual completion path once the test has drained
    /// any frames that precede the barrier.
    fn signal_barrier(&mut self) {
        let Ok(DataOutbound::Barrier(done)) = self.old_rx.try_recv() else {
            panic!("expected the barrier at the front of the old writer");
        };
        super::signal_writer_barrier(&self.actor.command_tx, &self.old_carrier, done);
    }

    fn relay_fence(&self) -> &FenceSnapshot {
        self.relay_fence
            .as_ref()
            .expect("relay records its own fence after the writer barrier")
    }

    /// The connector reports its fence; the coordinator enters `Draining`
    /// and queues its own FROZEN.
    async fn connector_frozen(&mut self, connector_last_emitted: u64) {
        self.connector_frozen_streams(&[(STREAM_ID, connector_last_emitted)])
            .await;
    }

    /// `connector_frozen` for a roster that also holds finite echoes:
    /// `(stream ID, connector last emitted)` per roster entry.
    async fn connector_frozen_streams(&mut self, fences: &[(u64, u64)]) {
        self.send_connector_fence(fences).await;
        self.receive_relay_fence();
    }

    async fn send_connector_fence(&mut self, fences: &[(u64, u64)]) {
        let snapshot = FenceSnapshot::new(
            self.snapshot_id.clone(),
            fences
                .iter()
                .map(|(stream_id, last_emitted)| {
                    StreamFence::new(*stream_id, Direction::ConnectorToRelay, *last_emitted)
                })
                .collect(),
        );
        self.actor
            .handle_rotate_frozen(
                &self.key,
                RotateFrozen {
                    message_id: CONNECTOR_FROZEN_ID.to_owned(),
                    reply_to: self.quiesce_message_id.clone(),
                    attempt: self.attempt.clone(),
                    snapshot,
                },
            )
            .await;
    }

    fn receive_relay_fence(&mut self) {
        assert_eq!(self.phase(), RotationPhase::Draining);
        let frozen = self
            .drain_control()
            .into_iter()
            .find_map(|message| match message {
                ControlMessage::RotateFrozen(frozen) => Some(frozen),
                _ => None,
            })
            .expect("relay queues its own ROTATE_FROZEN after the connector fence");
        assert_eq!(frozen.reply_to, CONNECTOR_FROZEN_ID);
        assert_eq!(&frozen.snapshot, self.relay_fence());
        self.relay_frozen_message_id = frozen.message_id;
    }

    /// The connector proves receipt through the relay fence; the coordinator
    /// enters `Committing` and queues COMMIT.
    async fn connector_drained(&mut self) {
        self.send_connector_drain_proof().await;
        assert_eq!(self.phase(), RotationPhase::Committing);
        let commit = self
            .drain_control()
            .into_iter()
            .find_map(|message| match message {
                ControlMessage::RotateCommit(commit) => Some(commit),
                _ => None,
            })
            .expect("relay queues ROTATE_COMMIT after both drain proofs");
        self.commit_message_id = commit.message_id;
    }

    async fn send_connector_drain_proof(&mut self) {
        let fence = self.relay_fence().clone();
        let acks = fence
            .entries
            .iter()
            .map(|entry| StreamAck::new(entry.stream_id, entry.last_emitted))
            .collect();
        let proof = DrainProof::new(
            self.snapshot_id.clone(),
            fence.digest().expect("relay fence digest"),
            Direction::RelayToConnector,
            acks,
        );
        self.actor
            .handle_rotate_drained(
                &self.key,
                RotateDrained {
                    message_id: CONNECTOR_DRAINED_ID.to_owned(),
                    reply_to: self.relay_frozen_message_id.clone(),
                    attempt: self.attempt.clone(),
                    proof,
                },
            )
            .await;
    }

    /// The connector activates the candidate; the coordinator switches its
    /// writer and queues RETIRE.
    async fn connector_committed(&mut self) {
        self.send_connector_committed().await;
        assert_eq!(self.phase(), RotationPhase::Retiring);
        let retire = self
            .drain_control()
            .into_iter()
            .find_map(|message| match message {
                ControlMessage::RotateRetire(retire) => Some(retire),
                _ => None,
            })
            .expect("relay queues ROTATE_RETIRE after COMMITTED");
        self.retire_message_id = retire.message_id;
    }

    async fn send_connector_committed(&mut self) {
        self.actor
            .handle_rotate_committed(
                &self.key,
                RotateCommitted {
                    message_id: CONNECTOR_COMMITTED_ID.to_owned(),
                    reply_to: self.commit_message_id.clone(),
                    attempt: self.attempt.clone(),
                    snapshot_id: self.snapshot_id.clone(),
                },
            )
            .await;
    }

    /// The connector attests its own old-transport closure.  The attempt stays
    /// `Retiring` until the relay's physical close event arrives as well.
    async fn connector_retired(&mut self) {
        self.actor
            .handle_rotate_retired(
                &self.key,
                RotateRetired {
                    message_id: CONNECTOR_RETIRED_ID.to_owned(),
                    reply_to: self.retire_message_id.clone(),
                    attempt: self.attempt.clone(),
                    snapshot_id: self.snapshot_id.clone(),
                    closed_connection_id: self.attempt.old_connection_id.clone(),
                },
            )
            .await;
    }

    /// Both endpoints close the old transport and the attempt completes.
    async fn retire_old_carrier(&mut self) {
        self.connector_retired().await;
        self.actor.disconnect_data(self.old_carrier.clone()).await;
        assert_eq!(self.phase(), RotationPhase::Active);
        assert!(
            self.drain_control()
                .iter()
                .any(|message| matches!(message, ControlMessage::RotateComplete(_))),
            "relay queues ROTATE_COMPLETE after both old closures"
        );
    }

    /// Admit one finite (unary) echo through the real HTTP-facing path and
    /// return its stream ID, operation ID, OPEN message ID and response.
    async fn admit_unary_echo(
        &mut self,
        body: &[u8],
    ) -> (u64, String, String, oneshot::Receiver<EchoOutcome>) {
        let (response, receiver) = oneshot::channel();
        self.actor
            .dispatch_echo(DispatchRequest {
                consumer: self.consumer.clone(),
                device_id: self.device_id,
                service_id: self.service_id,
                grant: self.grant.clone(),
                body: body.to_vec(),
                consumer_expires_at: self.consumer_expires_at,
                response,
            })
            .await;
        let open = self
            .drain_control()
            .into_iter()
            .find_map(|message| match message {
                ControlMessage::Open(open) => Some(open),
                _ => None,
            })
            .expect("relay queues the finite echo OPEN");
        assert_eq!(open.operation, "echo");
        (open.stream_id, open.operation_id, open.message_id, receiver)
    }

    /// The connector's authorization challenge for a finite echo succeeds;
    /// the relay applies the result exactly as its authorization task would.
    fn authorize_unary_echo(&mut self, stream_id: u64) {
        let challenge_id = format!("unary-challenge-{stream_id}");
        {
            let pending = self
                .actor
                .sessions
                .get_mut(&self.key.scope())
                .and_then(|session| session.pending.get_mut(&stream_id))
                .expect("finite echo is pending");
            // Rebuilt through the transition (was a direct flag write).
            assert!(
                pending
                    .exchange
                    .apply(crate::actor::UnaryEvent::ChallengeAccepted)
                    .is_ok()
            );
            pending.challenge_id = Some(challenge_id.clone());
        }
        let identity = self.session().identity.clone();
        let owner = self.session().owner.clone();
        let challenge = DeviceChallenge {
            message_id: format!("unary-auth-{stream_id}"),
            stream_id,
            service_id: self.service_id.to_string(),
            challenge_id,
            nonce: format!("unary-nonce-{stream_id}"),
            permission_digest: wire::permission_digest(&self.grant, &self.service_id.to_string()),
            grant_revision: self.grant.revision,
            received_at: Instant::now(),
            lifetime: StdDuration::from_secs(30),
        };
        self.actor.finish_device_challenge(
            self.key.clone(),
            challenge,
            Ok((
                Some(self.grant.clone()),
                Some(OwnerClaim {
                    token: owner,
                    lease_expires_at: Utc::now() + Duration::minutes(1),
                }),
                Some(identity),
                Some(Instant::now() + StdDuration::from_secs(60)),
            )),
        );
    }

    /// One connector->relay frame on the old carrier.
    async fn connector_frame(&mut self, frame: Frame) {
        let bytes = frame.encode().expect("connector frame encodes");
        self.actor
            .inbound_data(self.old_carrier.clone(), bytes)
            .await;
    }

    /// The connector's echo response, DATA then FIN, each carrying `ack` for
    /// the relay->connector direction.
    async fn connector_echo_response(&mut self, stream_id: u64, payload: &[u8], ack: u64) {
        let generation = self.attempt.old_generation;
        self.connector_frame(Frame::data(
            1,
            generation,
            stream_id,
            1,
            ack,
            payload.to_vec(),
        ))
        .await;
        self.connector_frame(Frame::fin(1, generation, stream_id, 2, ack))
            .await;
    }

    fn stream_forgets(messages: &[ControlMessage]) -> Vec<StreamForget> {
        messages
            .iter()
            .filter_map(|message| match message {
                ControlMessage::StreamForget(forget) => Some(forget.clone()),
                _ => None,
            })
            .collect()
    }

    fn fence_of(&self, stream_id: u64) -> Option<u64> {
        self.relay_fence()
            .entries
            .iter()
            .find(|entry| entry.stream_id == stream_id)
            .map(|entry| entry.last_emitted)
    }

    /// Physical candidate loss before commit: the coordinator decides ABORT.
    async fn abort_by_candidate_loss(&mut self) -> String {
        self.actor
            .disconnect_data(self.candidate_carrier.clone())
            .await;
        assert_eq!(self.phase(), RotationPhase::Aborting);
        self.drain_control()
            .into_iter()
            .find_map(|message| match message {
                ControlMessage::RotateAbort(abort) => Some(abort.message_id),
                _ => None,
            })
            .expect("relay queues ROTATE_ABORT after candidate loss")
    }

    /// The connector acknowledges the abort; the coordinator journals its
    /// final ABORTED and may resume the old writer.
    async fn connector_aborted(&mut self, abort_message_id: &str) {
        self.send_connector_aborted(abort_message_id).await;
        assert_eq!(self.phase(), RotationPhase::Active);
        let aborted = self
            .drain_control()
            .into_iter()
            .find_map(|message| match message {
                ControlMessage::RotateAborted(aborted) => Some(aborted),
                _ => None,
            })
            .expect("relay queues its final ROTATE_ABORTED");
        assert_eq!(aborted.reply_to, CONNECTOR_ABORTED_ID);
    }

    async fn send_connector_aborted(&mut self, abort_message_id: &str) {
        self.actor
            .handle_rotate_aborted(
                &self.key,
                RotateAborted {
                    message_id: CONNECTOR_ABORTED_ID.to_owned(),
                    reply_to: abort_message_id.to_owned(),
                    attempt: self.attempt.clone(),
                    reason: "candidate transport lost".to_owned(),
                    closed_connection_id: self.attempt.new_connection_id.clone(),
                },
            )
            .await;
    }
}

#[tokio::test]
async fn socket_counts_follow_attachment_through_commit_retirement_and_abort() {
    let mut fixture = FreezeFixture::new("metric-commit", false);
    fixture.assert_socket_counts(3, 3);
    let _active = fixture.write(b"active");
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 1);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    fixture.assert_socket_counts(3, 3);
    fixture.connector_frozen(0).await;
    fixture.assert_socket_counts(3, 3);
    fixture.connector_drained().await;
    fixture.assert_socket_counts(3, 3);
    fixture.connector_committed().await;
    // The retired writer is no longer attached. Its slot remains live
    // until both sides prove that the old transport has closed.
    fixture.assert_socket_counts(2, 3);
    fixture.retire_old_carrier().await;
    fixture.assert_socket_counts(2, 2);

    let mut aborted = FreezeFixture::new("metric-abort", false);
    let message = aborted.abort_by_candidate_loss().await;
    aborted.assert_socket_counts(2, 3);
    aborted.connector_aborted(&message).await;
    aborted.assert_socket_counts(2, 2);
}

/// Build a retained-recovery attempt with a real attached candidate after the
/// active carrier has been lost.  The returned receiver keeps the candidate's
/// data sender live until the test reports its loss.
async fn recovery_candidate_fixture(
    label: &str,
) -> (FreezeFixture, CarrierKey, mpsc::Receiver<DataOutbound>) {
    let mut fixture = FreezeFixture::new(label, false);
    let _active = fixture.write(b"recovery-anchor");
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 1);
    fixture.quiesce();
    let _ = fixture.complete_barrier();
    fixture.connector_frozen(2).await;
    fixture
        .actor
        .disconnect_data(fixture.old_carrier.clone())
        .await;
    assert_eq!(fixture.phase(), RotationPhase::Recovering);
    fixture.drain_control();

    fixture.assert_socket_counts(1, 1);
    let recovery_attempt = fixture.rotation_status().attempt.expect("recovery attempt");
    let candidate = CarrierKey {
        session: fixture.key.clone(),
        generation: recovery_attempt.new_generation,
        connection_id: recovery_attempt.new_connection_id.clone(),
    };
    let (candidate_tx, candidate_rx) =
        mpsc::channel(fixture.actor.options.limits.max_queue_messages);
    let session = fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("recovery session");
    let rotation = session.rotation.as_mut().expect("recovery rotation");
    rotation
        .state
        .reserve_recovery_socket(super::monotonic_millis())
        .expect("recovery candidate socket");
    rotation
        .recovery
        .as_mut()
        .expect("recovery runtime")
        .progress
        .attach_candidate_for_test();
    rotation.candidate = Some(DataCarrier {
        disconnecting: Default::default(),
        context: candidate.context(),
        tx: candidate_tx,
    });
    fixture.assert_socket_counts(2, 2);
    (fixture, candidate, candidate_rx)
}

/// Charge one recovery-held DATA frame and put it in the queue selected by the
/// test.  `Frame::into()` intentionally leaves the concrete held-frame type to
/// `RecoveryRuntime`, so this remains valid for both the payload-carrying and
/// payload-free held representations.
fn queue_recovery_hold(fixture: &mut FreezeFixture, candidate: &CarrierKey, unclassified: bool) {
    let frame = Frame::data(
        fixture.key.epoch,
        candidate.generation,
        STREAM_ID,
        1,
        0,
        vec![0; 4],
    );
    let charged = frame.payload.len();
    let session = fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("recovery session");
    let stream = session
        .streams
        .get_mut(&STREAM_ID)
        .expect("recovery stream");
    assert!(super::reserve_m2_inbound_bytes(
        &session.queue_budget,
        stream,
        FrameKind::Data,
        charged,
    ));
    let recovery = session
        .rotation
        .as_mut()
        .and_then(|rotation| rotation.recovery.as_mut())
        .expect("recovery runtime");
    if unclassified {
        recovery
            .unclassified_frames
            .push_back((candidate.clone(), frame.into(), charged));
    } else {
        recovery.deferred_bytes = recovery.deferred_bytes.saturating_add(charged);
        recovery
            .deferred_frames
            .push_back((candidate.clone(), frame.into(), charged));
    }
}

async fn assert_candidate_retry_releases_recovery_hold(unclassified: bool, label: &str) {
    let (mut fixture, candidate, _candidate_rx) = recovery_candidate_fixture(label).await;
    let budget_before = fixture.budget_used();
    let stream_budget_before = fixture.stream().budget_bytes;
    let cursors_before = fixture.retained_cursors();
    queue_recovery_hold(&mut fixture, &candidate, unclassified);
    assert!(fixture.budget_used() > budget_before);
    assert!(fixture.stream().budget_bytes > stream_budget_before);

    fixture.actor.disconnect_data(candidate.clone()).await;
    assert!(
        fixture.session_alive(),
        "candidate loss keeps recovery alive"
    );
    assert!(fixture.actor.retry_recovery_after_candidate_loss(
        &fixture.key,
        &candidate.connection_id,
        super::CandidateLoss::Attached,
    ));
    fixture.assert_socket_counts(1, 1);
    // Release the newly queued control messages before observing the data
    // budget; the cleanup under test is the only remaining charge.
    fixture.drain_control();

    let session = fixture.session();
    let recovery = session
        .rotation
        .as_ref()
        .and_then(|rotation| rotation.recovery.as_ref())
        .expect("replacement recovery runtime");
    assert!(recovery.deferred_frames.is_empty());
    assert_eq!(recovery.deferred_bytes, 0);
    assert!(recovery.unclassified_frames.is_empty());
    assert_eq!(fixture.budget_used(), budget_before);
    assert_eq!(fixture.stream().budget_bytes, stream_budget_before);
    assert_eq!(fixture.retained_cursors(), cursors_before);
}

#[tokio::test]
async fn recovery_candidate_retry_releases_deferred_hold_budget() {
    assert_candidate_retry_releases_recovery_hold(false, "retry-deferred-hold").await;
}

#[tokio::test]
async fn recovery_candidate_retry_releases_unclassified_hold_budget() {
    assert_candidate_retry_releases_recovery_hold(true, "retry-unclassified-hold").await;
}

#[tokio::test]
async fn writer_barrier_wake_progresses_either_fence_order_without_a_tick() {
    for peer_first in [false, true] {
        let mut fixture = FreezeFixture::new("barrier-order", false);
        let _active = fixture.write(b"active");
        assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 1);
        fixture.quiesce();
        let mut held = fixture.write(b"held");
        if peer_first {
            fixture.send_connector_fence(&[(STREAM_ID, 0)]).await;
            assert_eq!(fixture.phase(), RotationPhase::Quiescing);
            assert!(fixture.drain_control().is_empty());
        }
        fixture.signal_barrier();
        let command = fixture.actor.rx.try_recv().expect("writer wakes the actor");
        assert_eq!(
            command.http_maintenance_scope(),
            super::HttpMaintenanceScope::Session(fixture.key.scope())
        );
        fixture.actor.handle(command).await;
        fixture.relay_fence = fixture.rotation().fences.own().cloned();
        assert_eq!(fixture.relay_fence().entries[0].last_emitted, 1);
        if peer_first {
            fixture.receive_relay_fence();
        } else {
            assert_eq!(fixture.phase(), RotationPhase::Quiescing);
            fixture.connector_frozen(0).await;
        }
        // A duplicate never takes the place of a drain proof.
        fixture
            .actor
            .handle(super::Command::PollWriterBarrier(
                fixture.old_carrier.clone(),
            ))
            .await;
        assert_eq!(fixture.phase(), RotationPhase::Draining);
        assert!(fixture.drain_control().is_empty());
        assert_held(&mut held, "waiting for drain");
        fixture.connector_drained().await;
        assert!(sequenced(&drain_data(&mut fixture.old_rx)).is_empty());
        assert!(sequenced(&drain_data(&mut fixture.candidate_rx)).is_empty());
        fixture.connector_committed().await;
        assert_eq!(
            sequenced(&drain_data(&mut fixture.candidate_rx)),
            vec![(FrameKind::Data, 2, fixture.attempt.new_generation)]
        );
        assert_held(&mut held, "transport commit cannot complete an operation");
    }
}

#[tokio::test]
async fn writer_barrier_wake_requires_matching_carrier_and_pending_one_shot() {
    let mut fixture = FreezeFixture::new("barrier-stale", false);
    fixture.quiesce();
    let active = fixture.old_carrier.clone();
    fixture
        .actor
        .handle(super::Command::PollWriterBarrier(active.clone()))
        .await;
    assert!(fixture.rotation().fences.own().is_none());
    fixture.signal_barrier();
    for alter in 0..6 {
        let mut stale = active.clone();
        match alter {
            0 => std::sync::Arc::make_mut(&mut stale.session).tenant_id = Uuid::nil(),
            1 => std::sync::Arc::make_mut(&mut stale.session).device_id = Uuid::nil(),
            2 => std::sync::Arc::make_mut(&mut stale.session)
                .session_id
                .push('x'),
            3 => std::sync::Arc::make_mut(&mut stale.session).epoch += 1,
            4 => stale.generation += 1,
            _ => stale.connection_id.push('x'),
        }
        fixture
            .actor
            .handle(super::Command::PollWriterBarrier(stale))
            .await;
        assert!(fixture.rotation().barrier_rx.is_some());
    }
    let command = fixture
        .actor
        .rx
        .try_recv()
        .expect("real completion is queued");
    fixture.actor.handle(command).await;
    assert!(fixture.rotation().fences.own().is_some());
}

#[tokio::test]
async fn writer_barrier_wake_keeps_tick_fallback_when_mailbox_is_full() {
    let mut fixture = FreezeFixture::new("barrier-full", false);
    fixture.quiesce();
    let tx = fixture.actor.command_tx.clone();
    let permits = tx
        .try_reserve_many(tx.max_capacity())
        .expect("empty mailbox");
    fixture.signal_barrier();
    drop(permits);
    assert!(fixture.actor.rx.try_recv().is_err());
    assert!(fixture.rotation().fences.own().is_none());
    fixture.actor.tick().await;
    assert!(fixture.rotation().fences.own().is_some());
}

#[tokio::test]
async fn writer_barrier_wake_cannot_prove_a_flush_when_the_writer_dropped_the_barrier() {
    let mut fixture = FreezeFixture::new("barrier-drop", false);
    fixture.quiesce();
    let Ok(DataOutbound::Barrier(done)) = fixture.old_rx.try_recv() else {
        panic!("writer must have a barrier");
    };
    drop(done);
    fixture.send_connector_fence(&[(STREAM_ID, 0)]).await;
    fixture
        .actor
        .handle(super::Command::PollWriterBarrier(
            fixture.old_carrier.clone(),
        ))
        .await;
    assert!(fixture.rotation().fences.own().is_none());
    assert!(fixture.drain_control().is_empty());
    assert_eq!(fixture.phase(), RotationPhase::Quiescing);
}

#[tokio::test]
async fn writer_barrier_wake_crossing_candidate_loss_does_not_release_the_old_writer() {
    let mut fixture = FreezeFixture::new("barrier-abort", false);
    fixture.quiesce();
    let mut held = fixture.write(b"waiting");
    let abort_id = fixture.abort_by_candidate_loss().await;
    fixture.signal_barrier();
    let wake = fixture.actor.rx.try_recv().expect("late writer wake");
    fixture.actor.handle(wake).await;
    assert_eq!(fixture.phase(), RotationPhase::Aborting);
    assert!(fixture.rotation().barrier_rx.is_none());
    assert!(fixture.rotation().fences.own().is_none());
    assert!(fixture.drain_control().is_empty());
    assert!(sequenced(&drain_data(&mut fixture.old_rx)).is_empty());
    assert_held(&mut held, "waiting for abort");
    fixture.connector_aborted(&abort_id).await;
    assert_eq!(
        sequenced(&drain_data(&mut fixture.old_rx)),
        vec![(FrameKind::Data, 1, fixture.attempt.old_generation)]
    );
}

#[tokio::test]
async fn writer_barrier_wake_skips_cancelled_attempt_and_cannot_extend_deadline() {
    let mut fixture = FreezeFixture::new("barrier-cancel", false);
    fixture.quiesce();
    fixture
        .actor
        .session_mut(&fixture.key)
        .expect("session")
        .rotation
        .as_mut()
        .expect("rotation")
        .barrier_rx = None;
    fixture.signal_barrier();
    assert!(fixture.actor.rx.try_recv().is_err());

    let mut fixture = FreezeFixture::new("barrier-expired", false);
    fixture.quiesce();
    let deadline = fixture.overlap_deadline_ms();
    fixture.signal_barrier();
    fixture
        .actor
        .writer_barrier_wake_at(&fixture.old_carrier, deadline)
        .await;
    assert!(fixture.actor.session_for(&fixture.key).is_none());
    assert_eq!(
        fixture.actor.session_terminal_events.back().unwrap().reason,
        "ROTATION_DEADLINE_EXPIRED"
    );
}

#[tokio::test]
async fn frozen_relay_writer_holds_consumer_records_until_committed() {
    let mut fixture = FreezeFixture::new("hold-records", false);
    let _active = fixture.write(b"active-record");
    assert_eq!(
        sequenced(&drain_data(&mut fixture.old_rx)),
        vec![(FrameKind::Data, 1, fixture.attempt.old_generation)]
    );

    fixture.quiesce();
    // A write that lands between QUIESCE and the flushed barrier must not
    // enter the old writer either: the fence is measured after the barrier.
    let used_before = fixture.budget_used();
    let mut held_pre_barrier = fixture.write(b"pre-barrier-record");
    assert_held(&mut held_pre_barrier, "pre-barrier");
    assert_eq!(fixture.relay_last_emitted(), 1);
    assert!(fixture.complete_barrier().is_empty());
    assert_eq!(fixture.relay_fence().entries.len(), 1);
    assert_eq!(fixture.relay_fence().entries[0].last_emitted, 1);

    let mut held_quiescing = fixture.write(b"quiescing-record");
    assert_held(&mut held_quiescing, "quiescing");
    assert_eq!(
        fixture.relay_last_emitted(),
        1,
        "a frozen writer must not assign a sequence past its immutable fence"
    );
    assert!(
        sequenced(&drain_data(&mut fixture.old_rx)).is_empty(),
        "no sequenced frame may follow the fence on the old carrier"
    );
    assert_eq!(fixture.stream().pending_records.len(), 2);
    assert_eq!(
        fixture.budget_used() - used_before,
        b"pre-barrier-record".len() + b"quiescing-record".len(),
        "held bytes are charged to the session queue budget"
    );

    fixture.connector_frozen(0).await;
    let mut held_draining = fixture.write(b"draining-record");
    assert_held(&mut held_draining, "draining");
    assert_eq!(fixture.relay_last_emitted(), 1);
    assert!(sequenced(&drain_data(&mut fixture.old_rx)).is_empty());

    fixture.connector_drained().await;
    // COMMIT is in flight; the connector may already have retired the old
    // carrier, so this write must not be lost on it.
    let mut held_committing = fixture.write(b"committing-record");
    assert_held(&mut held_committing, "committing");
    assert_eq!(fixture.relay_last_emitted(), 1);
    assert!(sequenced(&drain_data(&mut fixture.old_rx)).is_empty());
    assert_eq!(fixture.stream().pending_records.len(), 4);

    fixture.connector_committed().await;
    let candidate = drain_data(&mut fixture.candidate_rx);
    let new_generation = fixture.attempt.new_generation;
    assert_eq!(
        sequenced(&candidate),
        vec![
            (FrameKind::Data, 2, new_generation),
            (FrameKind::Data, 3, new_generation),
            (FrameKind::Data, 4, new_generation),
            (FrameKind::Data, 5, new_generation),
        ],
        "held records continue the sequence space on the activated carrier"
    );
    assert_eq!(
        record_bodies(&candidate),
        vec![
            b"pre-barrier-record".to_vec(),
            b"quiescing-record".to_vec(),
            b"draining-record".to_vec(),
            b"committing-record".to_vec(),
        ],
        "held records keep their FIFO order"
    );
    let old = drain_data(&mut fixture.old_rx);
    assert!(
        sequenced(&old).is_empty(),
        "the retired carrier never receives a post-fence frame"
    );
    assert!(has_close(&old));
    assert_eq!(fixture.relay_last_emitted(), 5);
    assert!(fixture.stream().pending_records.is_empty());
    assert_eq!(fixture.stream().pending_record_bytes, 0);
    for held in [
        &mut held_pre_barrier,
        &mut held_quiescing,
        &mut held_draining,
        &mut held_committing,
    ] {
        assert_held(
            held,
            "dispatched record still awaits its connector response",
        );
    }
}

#[tokio::test]
async fn frozen_relay_writer_bounds_held_records_with_typed_refusal() {
    let mut fixture = FreezeFixture::new("bounded-hold", false);
    fixture.actor.options.limits.max_pending_operations = 1;
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());

    let used_before = fixture.budget_used();
    let mut held = fixture.write(b"held");
    assert_held(&mut held, "held");
    let mut refused = fixture.write(b"refused");
    match refused.try_recv() {
        Ok(Err(EchoOutcome::Failure { code, execution })) => {
            assert_eq!(code, "RESOURCE_EXHAUSTED");
            assert_eq!(execution, "not_dispatched");
        }
        Ok(Ok(_)) => panic!("a refused record must not complete"),
        Ok(Err(EchoOutcome::Success(_))) => panic!("a refused record must not succeed"),
        Err(_) => panic!("the bounded hold must refuse the record synchronously"),
    }
    assert_eq!(fixture.stream().pending_records.len(), 1);
    assert_eq!(fixture.budget_used() - used_before, b"held".len());

    fixture.actor.options.limits.max_pending_operations = 64;
    fixture.actor.options.limits.max_queue_bytes = b"held".len();
    let mut refused_bytes = fixture.write(b"x");
    match refused_bytes.try_recv() {
        Ok(Err(EchoOutcome::Failure { code, execution })) => {
            assert_eq!(code, "RESOURCE_EXHAUSTED");
            assert_eq!(execution, "not_dispatched");
        }
        _ => panic!("the byte bound must refuse the record synchronously"),
    }
    assert_eq!(fixture.stream().pending_records.len(), 1);
    assert_eq!(fixture.budget_used() - used_before, b"held".len());
    assert_eq!(fixture.relay_last_emitted(), 0);
    assert!(
        sequenced(&drain_data(&mut fixture.old_rx)).is_empty(),
        "neither the held nor the refused record may reach the old carrier"
    );
}

#[tokio::test]
async fn frozen_relay_writer_defers_consumer_fin_until_committed() {
    let mut fixture = FreezeFixture::new("consumer-fin", false);
    let _active = fixture.write(b"active-record");
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 1);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    fixture.connector_frozen(0).await;

    assert!(
        fixture
            .actor
            .close_echo_stream(&fixture.key, STREAM_ID, OPERATION_ID)
    );
    assert!(
        sequenced(&drain_data(&mut fixture.old_rx)).is_empty(),
        "FIN must not be emitted on the frozen old carrier"
    );
    assert_eq!(fixture.relay_last_emitted(), 1);
    assert!(fixture.stream().terminal);
    assert!(
        !fixture.stream().terminal_fin_failure,
        "a deferred FIN is bounded backpressure, not a publication failure"
    );
    assert!(fixture.session().terminal_fin_failure_deadline.is_idle());

    fixture.connector_drained().await;
    fixture.connector_committed().await;
    assert_eq!(
        sequenced(&drain_data(&mut fixture.candidate_rx)),
        vec![(FrameKind::Fin, 2, fixture.attempt.new_generation)],
        "the deferred FIN follows the fence on the activated carrier"
    );
    assert_eq!(
        fixture
            .stream()
            .sequence
            .direction(Direction::RelayToConnector)
            .send_terminal(),
        Some(Terminal::Fin)
    );
    assert!(!fixture.stream().terminal_fin_failure);
    assert!(fixture.session().terminal_fin_failure_deadline.is_idle());
}

#[tokio::test]
async fn frozen_relay_writer_defers_peer_terminal_reply_until_committed() {
    let mut fixture = FreezeFixture::new("peer-fin", false);
    let _active = fixture.write(b"active-record");
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 1);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    // The connector's fence covers its FIN at sequence 1, which is still in
    // flight on the old carrier when FROZEN arrives.
    fixture.connector_frozen(1).await;

    let epoch = fixture.key.epoch;
    let old_generation = fixture.attempt.old_generation;
    fixture
        .actor
        .inbound_m2_stream_data(
            fixture.old_carrier.clone(),
            Frame::fin(epoch, old_generation, STREAM_ID, 1, 1),
            false,
        )
        .await;
    let old = drain_data(&mut fixture.old_rx);
    assert!(
        sequenced(&old).is_empty(),
        "the relay's terminal reply must be held while its writer is frozen"
    );
    assert!(
        old.iter().any(|item| matches!(
            item,
            Observed::Frame(frame) if frame.kind == FrameKind::Ack && frame.ack == 1
        )),
        "ACK housekeeping stays responsive during drain"
    );
    assert_eq!(fixture.relay_last_emitted(), 1);
    assert!(fixture.stream().terminal);
    assert!(!fixture.stream().terminal_fin_failure);
    assert!(fixture.session().terminal_fin_failure_deadline.is_idle());
    assert!(
        fixture
            .drain_control()
            .iter()
            .any(|message| matches!(message, ControlMessage::RotateDrained(_))),
        "the relay proves its own drain once the connector fence is covered"
    );

    fixture.connector_drained().await;
    fixture.connector_committed().await;
    assert_eq!(
        sequenced(&drain_data(&mut fixture.candidate_rx)),
        vec![(FrameKind::Fin, 2, fixture.attempt.new_generation)],
        "the deferred terminal reply follows the fence on the activated carrier"
    );
    assert!(!fixture.stream().terminal_fin_failure);
}

#[tokio::test]
async fn open_admission_pauses_during_quiesce_and_roster_stays_matched() {
    let mut fixture = FreezeFixture::new("open-pause", false);
    fixture.quiesce();

    let (response, mut receiver) = oneshot::channel();
    fixture.actor.open_echo_stream(
        fixture.consumer.clone(),
        fixture.device_id,
        fixture.service_id,
        fixture.grant.clone(),
        fixture.consumer_expires_at,
        response,
    );
    // M3-15: the OPEN is held, not refused, and nothing reaches the device
    // while admission is paused.
    match receiver.try_recv() {
        Err(oneshot::error::TryRecvError::Empty) => {}
        Ok(Err(other)) => panic!("OPEN during quiesce must be held, got {other}"),
        Ok(Ok(_)) => panic!("OPEN must not be admitted while the roster is frozen"),
        Err(oneshot::error::TryRecvError::Closed) => panic!("held OPEN dropped unanswered"),
    }
    assert!(
        fixture
            .drain_control()
            .iter()
            .all(|message| !matches!(message, ControlMessage::Open(_))),
        "no OPEN may reach the connector while admission is paused"
    );
    assert_eq!(fixture.session().streams.len(), 1);

    assert!(fixture.complete_barrier().is_empty());
    assert_eq!(
        fixture
            .relay_fence()
            .entries
            .iter()
            .map(|entry| entry.stream_id)
            .collect::<Vec<_>>(),
        vec![STREAM_ID],
        "the relay fence matches the roster fixed at QUIESCE"
    );
    assert!(
        fixture
            .session()
            .rotation
            .as_ref()
            .expect("fixture rotation")
            .state
            .status()
            .writers_frozen[0]
    );
    fixture.connector_frozen(0).await;
    fixture.connector_drained().await;
    fixture.connector_committed().await;
    // The held OPEN is admitted once the candidate is active.
    match receiver.try_recv() {
        Ok(Ok(registration)) => assert_eq!(registration.stream_id, STREAM_ID + 1),
        Ok(Err(error)) => panic!("held OPEN must be admitted after COMMITTED, got {error}"),
        Err(error) => panic!("held OPEN must be answered at COMMITTED, got {error:?}"),
    }
    assert_eq!(fixture.session().streams.len(), 2);

    // Admission resumes once the candidate is active.
    let (response, mut receiver) = oneshot::channel();
    fixture.actor.open_echo_stream(
        fixture.consumer.clone(),
        fixture.device_id,
        fixture.service_id,
        fixture.grant.clone(),
        fixture.consumer_expires_at,
        response,
    );
    match receiver.try_recv() {
        Ok(Ok(registration)) => assert_eq!(registration.stream_id, STREAM_ID + 2),
        Ok(Err(error)) => panic!("OPEN after activation must be admitted, got {error}"),
        Err(_) => panic!("OPEN admission must answer synchronously"),
    }
    let _ = fixture.drain_control();
    assert_eq!(fixture.opens_drained, 2, "the held OPEN, then the new one");
    assert_eq!(fixture.session().streams.len(), 3);
}

#[tokio::test]
async fn finite_echo_dispatch_pauses_during_quiesce() {
    let mut fixture = FreezeFixture::new("dispatch-pause", false);
    fixture.quiesce();

    let (response, mut receiver) = oneshot::channel();
    fixture
        .actor
        .dispatch_echo(DispatchRequest {
            consumer: fixture.consumer.clone(),
            device_id: fixture.device_id,
            service_id: fixture.service_id,
            grant: fixture.grant.clone(),
            body: b"finite-echo".to_vec(),
            consumer_expires_at: fixture.consumer_expires_at,
            response,
        })
        .await;
    // M3-15: the finite echo is held (not answered) and stays out of the
    // frozen roster; `freeze_hold_tests` follows it to its outcome.
    assert!(
        matches!(
            receiver.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ),
        "a finite echo in a freeze is held, not refused"
    );
    assert!(
        fixture.session().pending.is_empty(),
        "a held finite echo must not join the frozen roster"
    );
    assert!(
        fixture
            .drain_control()
            .iter()
            .all(|message| !matches!(message, ControlMessage::Open(_)))
    );
}

#[tokio::test]
async fn coordinated_abort_resumes_old_writer_without_gap() {
    let mut fixture = FreezeFixture::new("abort-resume", false);
    let _active = fixture.write(b"active-record");
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 1);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());

    let mut held_quiescing = fixture.write(b"held-quiescing");
    assert_held(&mut held_quiescing, "quiescing");
    let abort_message_id = fixture.abort_by_candidate_loss().await;
    let mut held_aborting = fixture.write(b"held-aborting");
    assert_held(&mut held_aborting, "aborting");
    assert_eq!(fixture.relay_last_emitted(), 1);
    assert!(
        sequenced(&drain_data(&mut fixture.old_rx)).is_empty(),
        "old writes stay frozen until the final owner ABORTED is journaled"
    );

    fixture.connector_aborted(&abort_message_id).await;
    let old = drain_data(&mut fixture.old_rx);
    let old_generation = fixture.attempt.old_generation;
    assert_eq!(
        sequenced(&old),
        vec![
            (FrameKind::Data, 2, old_generation),
            (FrameKind::Data, 3, old_generation),
        ],
        "the old writer resumes in the same sequence space with no gap"
    );
    assert_eq!(
        record_bodies(&old),
        vec![b"held-quiescing".to_vec(), b"held-aborting".to_vec()]
    );
    assert!(!has_close(&old));
    assert_eq!(fixture.relay_last_emitted(), 3);
    assert!(fixture.stream().pending_records.is_empty());
    assert!(
        sequenced(&drain_data(&mut fixture.candidate_rx)).is_empty(),
        "an abandoned candidate never carries sequenced frames"
    );
}

#[tokio::test]
async fn rejected_open_during_quiesce_keeps_roster_until_attempt_completes() {
    let mut fixture = FreezeFixture::new("rejected-roster", true);
    fixture.quiesce();

    fixture
        .actor
        .inbound_control(
            fixture.key.clone(),
            ControlMessage::Rejected(Rejected::new(
                "connector-rejected",
                OPEN_MESSAGE_ID,
                fixture.key.session_id.clone(),
                fixture.key.epoch,
                STREAM_ID,
                OPERATION_ID,
                "GOAWAY",
                "connector is draining",
            )),
        )
        .await;
    assert!(
        fixture.session().streams.contains_key(&STREAM_ID),
        "a REJECTED landing after QUIESCE must not shrink the immutable roster"
    );
    assert!(
        fixture
            .drain_control()
            .iter()
            .all(|message| !matches!(message, ControlMessage::StreamForget(_))),
        "STREAM_FORGET is serialized after the attempt, never inside it"
    );

    assert!(fixture.complete_barrier().is_empty());
    assert_eq!(
        fixture
            .relay_fence()
            .entries
            .iter()
            .map(|entry| entry.stream_id)
            .collect::<Vec<_>>(),
        vec![STREAM_ID]
    );
    fixture.connector_frozen(0).await;
    fixture.connector_drained().await;
    fixture.connector_committed().await;
    fixture.retire_old_carrier().await;

    // The attempt is complete; the deferred reclamation publishes now.
    assert!(fixture.actor.flush_owner_stream_forgets(&fixture.key));
    assert!(
        fixture.drain_control().iter().any(|message| matches!(
            message,
            ControlMessage::StreamForget(forget) if forget.stream_id == STREAM_ID
        )),
        "the rejected OPEN is reclaimed once the roster is released"
    );
    assert!(!fixture.session().streams.contains_key(&STREAM_ID));
}

#[tokio::test]
async fn recovering_session_defers_consumer_fin_without_failure_deadline() {
    let mut fixture = FreezeFixture::new("recovery-fin", false);
    {
        let now_ms = super::monotonic_millis();
        let mut rotation = test_rotation_runtime(now_ms, fixture.attempt.clone(), now_ms + 60_000);
        rotation.attempt = None;
        fixture
            .actor
            .sessions
            .get_mut(&fixture.key.scope())
            .expect("fixture session")
            .rotation = Some(rotation);
    }
    let _active = fixture.write(b"active-record");
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 1);

    // Losing the active carrier enters retained-state recovery.
    fixture
        .actor
        .disconnect_data(fixture.old_carrier.clone())
        .await;
    assert_eq!(fixture.phase(), RotationPhase::Recovering);
    assert!(fixture.session().data_tx().is_none());
    assert!(
        fixture
            .drain_control()
            .iter()
            .any(|message| matches!(message, ControlMessage::RecoveryBegin(_)))
    );

    let mut held = fixture.write(b"recovering-record");
    assert_held(&mut held, "recovering");
    assert!(
        fixture
            .actor
            .close_echo_stream(&fixture.key, STREAM_ID, OPERATION_ID)
    );
    assert!(fixture.stream().terminal);
    assert!(
        !fixture.stream().terminal_fin_failure,
        "a FIN deferred by recovery is not a publication failure"
    );
    assert!(fixture.session().terminal_fin_failure_deadline.is_idle());
    assert_eq!(fixture.relay_last_emitted(), 1);
}

/// E1-33: a consumer close that arrives after the data carrier died but
/// before the actor has processed that loss finds no writable carrier and no
/// freeze yet.  The FIN is a publication failure at that instant and arms the
/// fail-closed window, but the recovery episode that begins a moment later
/// freezes the writer, so nothing could publish it for the rest of the
/// episode: measured against three real relays, the window ended a session
/// 5 seconds into a 30 second episode (`TERMINAL_FIN_TIMEOUT`).  The terminal
/// is now retained for the successor carrier and the window does not close a
/// session inside its episode.  It is not cleared or extended: once the
/// episode is over it applies exactly as before.
async fn lost_carrier_fin_episode(successor: bool) {
    let mut fixture = FreezeFixture::new("lost-carrier-fin", false);
    {
        let now_ms = super::monotonic_millis();
        let mut rotation = test_rotation_runtime(now_ms, fixture.attempt.clone(), now_ms + 60_000);
        rotation.attempt = None;
        fixture
            .actor
            .sessions
            .get_mut(&fixture.key.scope())
            .expect("fixture session")
            .rotation = Some(rotation);
    }
    let _active = fixture.write(b"active-record");
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 1);

    // The carrier's socket task is gone; the actor has not been told yet.
    let (_unused_tx, unused_rx) = mpsc::channel(1);
    drop(std::mem::replace(&mut fixture.old_rx, unused_rx));
    assert_ne!(fixture.phase(), RotationPhase::Recovering);
    assert!(
        fixture
            .actor
            .close_echo_stream(&fixture.key, STREAM_ID, OPERATION_ID)
    );
    assert!(fixture.stream().terminal);
    assert!(fixture.stream().terminal_fin_failure);
    assert_eq!(
        fixture.stream().pending_terminal,
        Some(Terminal::Fin),
        "the refused FIN is retained for the successor carrier"
    );
    assert!(fixture.session().terminal_fin_failure_deadline.is_armed());
    assert!(
        fixture
            .session()
            .terminal_fin_failed_at
            .contains_key(&STREAM_ID),
        "the close itself records which stream the successor must finish"
    );
    assert_eq!(fixture.relay_last_emitted(), 1, "no phantom FIN sequence");

    // Now the loss is processed and the recovery episode begins.
    fixture
        .actor
        .disconnect_data(fixture.old_carrier.clone())
        .await;
    assert_eq!(fixture.phase(), RotationPhase::Recovering);

    // The window runs out while the episode is still running.
    let key = fixture.key.clone();
    if let Some(session) = fixture.actor.sessions.get_mut(&key.scope()) {
        session
            .terminal_fin_failure_deadline
            .set(Some(Instant::now()));
    }
    fixture.actor.tick().await;
    assert!(
        fixture.session_alive(),
        "an unpublishable FIN must not end a session inside its recovery episode"
    );
    assert_eq!(fixture.phase(), RotationPhase::Recovering);
    assert_eq!(fixture.stream().pending_terminal, Some(Terminal::Fin));
    assert!(
        fixture.session().terminal_fin_failure_deadline.is_armed(),
        "the window is neither cleared nor extended by the episode"
    );

    // The wait is bounded absolutely: one recovery timeout past the armed
    // window, whatever episode is running then.
    let recovery_timeout = StdDuration::from_millis(
        fixture
            .session()
            .rotation
            .as_ref()
            .expect("rotation")
            .state
            .config()
            .recovery_timeout_ms,
    );
    let armed = fixture
        .session()
        .terminal_fin_failure_deadline
        .deadline()
        .expect("armed");
    assert!(super::RelayActor::terminal_fin_window_waits_for_recovery(
        fixture.session(),
        armed + recovery_timeout - StdDuration::from_millis(1)
    ));
    assert!(!super::RelayActor::terminal_fin_window_waits_for_recovery(
        fixture.session(),
        armed + recovery_timeout
    ));

    if successor {
        // The episode ends with a successor carrier.  The retained FIN is
        // published on it with the continuing sequence: record 1 went out on
        // the lost carrier, so the FIN is 2, with no gap and no repeat.
        let (successor_tx, mut successor_rx) = mpsc::channel(8);
        if let Some(session) = fixture.actor.sessions.get_mut(&key.scope()) {
            session.rotation = None;
            session.attach_data_for_test(successor_tx);
        }
        // The production call site of the ordered retry: the actor's tick.
        fixture.actor.tick().await;
        assert_eq!(
            sequenced(&drain_data(&mut successor_rx))
                .into_iter()
                .map(|(kind, sequence, _)| (kind, sequence))
                .collect::<Vec<_>>(),
            vec![(FrameKind::Fin, 2)],
            "the retained FIN reaches the successor carrier, in order"
        );
        assert!(fixture.stream().pending_terminal.is_none());
        assert!(!fixture.stream().terminal_fin_failure);
        assert!(fixture.session().terminal_fin_failed_at.is_empty());
        assert!(fixture.session().terminal_fin_failure_deadline.is_idle());
        fixture.actor.tick().await;
        assert!(fixture.session_alive());
        return;
    }

    // Once the episode is over and the FIN is still unpublished, the same
    // window fails the session closed on the next tick.
    if let Some(session) = fixture.actor.sessions.get_mut(&key.scope()) {
        session.rotation = None;
    }
    fixture.actor.tick().await;
    assert!(!fixture.session_alive());
    assert_eq!(
        fixture
            .actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some("TERMINAL_FIN_TIMEOUT")
    );
}

#[tokio::test]
async fn e1_33_a_fin_refused_by_a_lost_carrier_waits_for_the_recovery_episode() {
    lost_carrier_fin_episode(false).await;
}

/// What the successor half proves: a FIN retained through the episode is
/// published by the actor's tick (the production call site of
/// `retry_failed_terminals`) on whatever carrier the session then has, with
/// the continuing sequence, and clears the fail-closed window.
///
/// NOT EXERCISED: how the session gets that carrier.  The test ends the
/// episode by hand (`session.rotation = None`) and attaches a channel as the
/// data carrier (`attach_data_for_test`); it does not drive a real recovery
/// candidate through authentication, fence exchange and commit.  No gate
/// drives a retained FIN across a real recovery activation:
/// `verify-e1-33-held-cut-recovery` recovers a real carrier with a record in
/// flight across the cut, not a FIN.
#[tokio::test]
async fn e1_33_a_fin_retained_through_recovery_reaches_the_successor_in_order() {
    lost_carrier_fin_episode(true).await;
}

/// E1-33: a FIN refused by a LIVE carrier whose writer queue is full is not
/// retained (nothing owes it to a successor), and its fail-closed window is
/// not suspended by a recovery episode that begins afterwards: the session
/// closes `TERMINAL_FIN_TIMEOUT` at the window, during the episode.
#[tokio::test]
async fn e1_33_a_fin_refused_by_a_full_live_carrier_is_not_retained_or_suspended() {
    let mut fixture = FreezeFixture::new("live-carrier-fin", false);
    {
        let now_ms = super::monotonic_millis();
        let mut rotation = test_rotation_runtime(now_ms, fixture.attempt.clone(), now_ms + 60_000);
        rotation.attempt = None;
        fixture
            .actor
            .sessions
            .get_mut(&fixture.key.scope())
            .expect("fixture session")
            .rotation = Some(rotation);
    }
    let _active = fixture.write(b"active-record");
    // The carrier is alive and its bounded writer queue is full.
    let data_tx = fixture
        .session()
        .data_tx()
        .cloned()
        .expect("fixture data writer");
    while data_tx.try_send(super::DataOutbound::Close).is_ok() {}
    assert!(!data_tx.is_closed(), "control: the carrier is live");
    assert_ne!(fixture.phase(), RotationPhase::Recovering);
    let _ = fixture
        .actor
        .close_echo_stream(&fixture.key, STREAM_ID, OPERATION_ID);
    assert!(fixture.stream().terminal);
    assert!(fixture.stream().terminal_fin_failure);
    assert_eq!(
        fixture.stream().pending_terminal,
        None,
        "a queue-exhausted refusal on a live carrier is not retained"
    );
    assert!(fixture.session().terminal_fin_failure_deadline.is_armed());

    // The carrier is then lost and a recovery episode begins.
    fixture
        .actor
        .disconnect_data(fixture.old_carrier.clone())
        .await;
    assert_eq!(fixture.phase(), RotationPhase::Recovering);
    let key = fixture.key.clone();
    if let Some(session) = fixture.actor.sessions.get_mut(&key.scope()) {
        session
            .terminal_fin_failure_deadline
            .set(Some(Instant::now()));
    }
    fixture.actor.tick().await;
    assert!(
        !fixture.session_alive(),
        "an unretained terminal's window was suspended by the recovery episode"
    );
    assert_eq!(
        fixture
            .actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some("TERMINAL_FIN_TIMEOUT")
    );
}

/// protocol.md, "Abort, deadline and loss during handover": "Old transport
/// fails before drain completes: do not declare a successful drain or discard
/// an unacknowledged prefix. Close failed/candidate transports as needed to
/// preserve the socket bound and enter retained-state recovery with a fresh
/// greater generation. The original overlap deadline still retires the
/// abandoned attempt."  The state diagram's `Draining --> Recovering: old
/// transport lost` edge is the same contract.  Here the old carrier disappears
/// while the attempt is `Draining` with an unacknowledged relay prefix and an
/// unreachable connector fence, so no drain proof is possible.
#[tokio::test]
async fn old_carrier_loss_while_draining_enters_retained_recovery() {
    let mut fixture = FreezeFixture::new("draining-old-loss", false);
    let _active = fixture.write(b"active-record");
    assert_eq!(
        sequenced(&drain_data(&mut fixture.old_rx)),
        vec![(FrameKind::Data, 1, fixture.attempt.old_generation)],
        "one unacknowledged relay record is outstanding on the old carrier"
    );
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    // The connector's fence advertises a sequence the relay has not received,
    // so the relay owes a receive cursor it can never reach on this carrier.
    fixture.connector_frozen(2).await;
    assert_eq!(fixture.phase(), RotationPhase::Draining);
    let retained_before = fixture.retained_cursors();
    let abandoned_candidate_generation = fixture.attempt.new_generation;
    let overlap_deadline_ms = fixture.overlap_deadline_ms();
    let _ = fixture.drain_control();

    fixture
        .actor
        .disconnect_data(fixture.old_carrier.clone())
        .await;

    assert!(
        fixture.actor.sessions.contains_key(&fixture.key.scope()),
        "losing the old carrier while draining must not close the session"
    );
    assert_eq!(fixture.phase(), RotationPhase::Recovering);
    assert!(fixture.session().data_tx().is_none());
    assert!(fixture.session().active_carrier.is_none());
    let rotation = fixture
        .session()
        .rotation
        .as_ref()
        .expect("rotation state retained");
    assert!(rotation.recovery.is_some(), "a recovery episode is owned");
    assert!(
        rotation.candidate.is_none(),
        "the abandoned candidate transport is released"
    );
    let status = fixture.rotation_status();
    assert_eq!(
        status.recovery_reason,
        Some(tunnel_protocol::rotation::RecoveryReason::OldTransportLost)
    );
    // Neither abandoned carrier can be promoted: the episode anchors on the
    // retained old generation and allocates a fresh greater one.
    assert_eq!(status.active_generation, fixture.attempt.old_generation);
    assert_eq!(
        status.active_connection_id,
        fixture.attempt.old_connection_id
    );
    let recovery_attempt = status.attempt.clone().expect("recovery attempt identity");
    assert_eq!(
        recovery_attempt.old_generation,
        fixture.attempt.old_generation
    );
    assert!(
        recovery_attempt.new_generation > abandoned_candidate_generation,
        "recovery must use a fresh greater generation, got {} after candidate {}",
        recovery_attempt.new_generation,
        abandoned_candidate_generation
    );
    assert!(
        status.socket_count <= 3,
        "recovery exceeded the one-control/two-data bound: {}",
        status.socket_count
    );
    assert_eq!(
        fixture.retained_cursors(),
        retained_before,
        "recovery preserves every retained cursor and credit"
    );

    // Both abandoned data transports are released immediately, which retires
    // the abandoned attempt well inside its original overlap deadline.
    assert!(
        has_close(&drain_data(&mut fixture.candidate_rx)),
        "the candidate transport is closed to preserve the socket bound"
    );
    assert!(
        super::monotonic_millis() < overlap_deadline_ms,
        "the abandoned attempt is retired before its original overlap deadline"
    );
    let control = fixture.drain_control();
    assert!(
        control
            .iter()
            .any(|message| matches!(message, ControlMessage::RecoveryBegin(_))),
        "the coordinator begins the retained-state episode"
    );
    let closed = control
        .iter()
        .find_map(|message| match message {
            ControlMessage::RecoveryClosed(closed) => Some(closed),
            _ => None,
        })
        .expect("the coordinator attests its closure delta");
    let mut expected_closed = vec![
        fixture.attempt.old_connection_id.clone(),
        fixture.attempt.new_connection_id.clone(),
    ];
    expected_closed.sort();
    assert_eq!(
        closed.closed_connection_ids, expected_closed,
        "both abandoned carriers are named in the closure delta"
    );

    // The writer stays frozen and nothing is resumed on either abandoned
    // carrier while the episode runs.
    let mut held = fixture.write(b"recovering-record");
    assert_held(&mut held, "recovering after old-carrier loss");
    assert_eq!(fixture.relay_last_emitted(), 1);
    assert!(sequenced(&drain_data(&mut fixture.old_rx)).is_empty());
    assert!(sequenced(&drain_data(&mut fixture.candidate_rx)).is_empty());
}

/// The same contract at the commit-uncertain boundary.  protocol.md: "Commit
/// uncertain: a connector timeout is not permission to resume old writes. If
/// COMMIT may be in flight or the control connection is unavailable, remain
/// quiesced and enter recovery", with the state diagram's
/// `Committing --> Recovering: failure or uncertain commit`.  COMMIT has been
/// queued but no COMMITTED has been accepted, so the episode may promote
/// neither the candidate generation nor the old one.
#[tokio::test]
async fn old_carrier_loss_while_committing_enters_recovery_without_promoting_either_carrier() {
    let mut fixture = FreezeFixture::new("committing-old-loss", false);
    let _active = fixture.write(b"active-record");
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 1);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    fixture.connector_frozen(0).await;
    fixture.connector_drained().await;
    assert_eq!(fixture.phase(), RotationPhase::Committing);
    let retained_before = fixture.retained_cursors();
    let candidate_generation = fixture.attempt.new_generation;
    let _ = fixture.drain_control();

    fixture
        .actor
        .disconnect_data(fixture.old_carrier.clone())
        .await;

    assert!(
        fixture.actor.sessions.contains_key(&fixture.key.scope()),
        "an uncertain commit must enter recovery rather than close the session"
    );
    let status = fixture.rotation_status();
    assert_eq!(status.phase, RotationPhase::Recovering);
    assert_eq!(
        status.recovery_reason,
        Some(tunnel_protocol::rotation::RecoveryReason::OldTransportLost)
    );
    // No commit was accepted, so the episode anchors on the retained old
    // generation; the candidate generation is never promoted in its place.
    assert_eq!(status.active_generation, fixture.attempt.old_generation);
    assert_eq!(
        status.active_connection_id,
        fixture.attempt.old_connection_id
    );
    assert_eq!(fixture.session().generation, fixture.attempt.old_generation);
    assert!(
        fixture.session().data_tx().is_none(),
        "neither abandoned carrier remains writable"
    );
    let recovery_attempt = status.attempt.clone().expect("recovery attempt identity");
    assert!(
        recovery_attempt.new_generation > candidate_generation,
        "recovery allocates a fresh greater generation, got {} after candidate {}",
        recovery_attempt.new_generation,
        candidate_generation
    );
    assert!(status.socket_count <= 3);
    assert_eq!(fixture.retained_cursors(), retained_before);
    assert!(
        fixture
            .session()
            .rotation
            .as_ref()
            .is_some_and(|rotation| rotation.candidate.is_none()),
        "the uncommitted candidate transport is released"
    );
    assert!(has_close(&drain_data(&mut fixture.candidate_rx)));

    // The writer stays frozen until the episode reaches READY; neither
    // abandoned carrier receives a sequenced frame.
    let mut held = fixture.write(b"committing-loss-record");
    assert_held(&mut held, "recovering after an uncertain commit");
    assert_eq!(fixture.relay_last_emitted(), 1);
    assert!(sequenced(&drain_data(&mut fixture.old_rx)).is_empty());
    assert!(sequenced(&drain_data(&mut fixture.candidate_rx)).is_empty());
}

/// protocol.md, "Abort, deadline and loss during handover": "Absolute overlap
/// deadline: after commit, forcibly close any old transport still lingering",
/// and the retire step: "`ROTATE_COMPLETE` ends the attempt after retirement
/// evidence; deadline-forced closure is recorded distinctly."  The committed
/// candidate is already serving the retained streams, and the state diagram has
/// no `Retiring --> Recovering` edge, so the deadline must not tear the session
/// down.
#[tokio::test]
async fn overlap_deadline_while_retiring_forces_retirement_and_keeps_serving() {
    let mut fixture = FreezeFixture::new("retiring-deadline", false);
    let _active = fixture.write(b"active-record");
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 1);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    fixture.connector_frozen(0).await;
    fixture.connector_drained().await;
    fixture.connector_committed().await;
    assert_eq!(fixture.phase(), RotationPhase::Retiring);
    // The connector attests its own old-transport closure; the relay's own
    // physical close event never arrives, so the old transport lingers.
    fixture.connector_retired().await;
    assert_eq!(fixture.phase(), RotationPhase::Retiring);
    let new_generation = fixture.attempt.new_generation;
    let overlap_deadline_ms = fixture.overlap_deadline_ms();
    let retained_before = fixture.retained_cursors();
    let _ = fixture.drain_control();

    assert!(
        !fixture
            .actor
            .poll_rotation_deadline_at(&fixture.key, overlap_deadline_ms),
        "the overlap deadline must not tear down a committed handover"
    );

    assert!(
        fixture.actor.sessions.contains_key(&fixture.key.scope()),
        "the session keeps serving its retained streams on the new generation"
    );
    let status = fixture.rotation_status();
    assert_eq!(status.phase, RotationPhase::Active);
    assert_eq!(
        status.active_generation, new_generation,
        "the attempt completes on the committed candidate"
    );
    assert_eq!(
        status.active_connection_id,
        fixture.attempt.new_connection_id
    );
    assert!(
        status.deadline_forced_retirement,
        "the forced closure is recorded distinctly"
    );
    assert_eq!(
        status.socket_count, 2,
        "one control plus the committed data socket remain"
    );
    assert_eq!(fixture.retained_cursors(), retained_before);
    let forced = fixture
        .drain_control()
        .into_iter()
        .find_map(|message| match message {
            ControlMessage::RotateComplete(complete) => Some(complete),
            _ => None,
        })
        .expect("the forced retirement still ends the attempt with ROTATE_COMPLETE");
    assert!(forced.forced, "ROTATE_COMPLETE records the forced closure");
    assert_eq!(
        forced.reason.as_deref(),
        Some("overlap deadline forced retirement")
    );
    assert_eq!(forced.attempt.new_generation, new_generation);
    let event = fixture
        .actor
        .rotation_deadline_events
        .iter()
        .find(|event| event.session_id == fixture.key.session_id)
        .expect("a payload-free forced-retirement record is latched");
    assert_eq!(event.reason, "forced_retirement");
    assert_eq!(event.deadline_ms, overlap_deadline_ms);
    assert!(event.fired_at_ms >= overlap_deadline_ms);

    // The retained stream keeps serving on the committed candidate, and the
    // old carrier never receives another sequenced frame.
    let mut served = fixture.write(b"post-retirement-record");
    assert_held(&mut served, "served after forced retirement");
    assert_eq!(
        sequenced(&drain_data(&mut fixture.candidate_rx)),
        vec![(FrameKind::Data, 2, new_generation)],
        "retained streams continue their sequence space on the new generation"
    );
    let old = drain_data(&mut fixture.old_rx);
    assert!(
        sequenced(&old).is_empty(),
        "no path resumes writes on the old carrier after a commit"
    );
}

/// M7-C44.  protocol.md, "Abort, deadline and loss during handover": only a
/// "Known uncommitted attempt, old healthy" may coordinate `ROTATE_ABORT`, and
/// the state diagram's `Aborting --> Recovering: deadline or decision
/// uncertain` edge covers the moment the old carrier disappears while that
/// abort is still in flight.  The abort can no longer complete (its final
/// owner ABORTED would resume old writes on a carrier that is gone), so the
/// decision is uncertain: the candidate is closed, both abandoned identifiers
/// are recorded, cursors and credits are retained and no write ever resumes
/// on the old carrier.  A late connector ROTATE_ABORTED for the abandoned
/// attempt is rejected deterministically once the episode has begun.
#[tokio::test]
async fn old_carrier_loss_while_aborting_enters_retained_recovery_and_fences_the_abort() {
    let mut fixture = FreezeFixture::new("aborting-old-loss", false);
    let _active = fixture.write(b"active-record");
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 1);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    fixture.connector_frozen(0).await;
    assert_eq!(fixture.phase(), RotationPhase::Draining);
    let abort_message_id = fixture.abort_by_candidate_loss().await;
    assert_eq!(fixture.phase(), RotationPhase::Aborting);
    let retained_before = fixture.retained_cursors();
    let abandoned_candidate_generation = fixture.attempt.new_generation;
    let overlap_deadline_ms = fixture.overlap_deadline_ms();
    let _ = fixture.drain_control();

    fixture
        .actor
        .disconnect_data(fixture.old_carrier.clone())
        .await;

    assert!(
        fixture.actor.sessions.contains_key(&fixture.key.scope()),
        "losing the old carrier while an abort is in flight must not close the session"
    );
    let status = fixture.rotation_status();
    assert_eq!(status.phase, RotationPhase::Recovering);
    assert_eq!(
        status.recovery_reason,
        Some(tunnel_protocol::rotation::RecoveryReason::OldTransportLost)
    );
    assert_eq!(status.active_generation, fixture.attempt.old_generation);
    assert_eq!(
        status.active_connection_id,
        fixture.attempt.old_connection_id
    );
    let recovery_attempt = status.attempt.clone().expect("recovery attempt identity");
    assert!(
        recovery_attempt.new_generation > abandoned_candidate_generation,
        "recovery must use a fresh greater generation, got {} after candidate {}",
        recovery_attempt.new_generation,
        abandoned_candidate_generation
    );
    assert!(status.socket_count <= 3);
    assert_eq!(fixture.retained_cursors(), retained_before);
    assert!(fixture.session().data_tx().is_none());
    assert!(fixture.session().active_carrier.is_none());
    {
        let rotation = fixture
            .session()
            .rotation
            .as_ref()
            .expect("rotation state retained");
        assert!(rotation.recovery.is_some(), "a recovery episode is owned");
        assert!(rotation.candidate.is_none());
        assert!(
            !rotation.abort.is_sent(),
            "the in-flight abort is fenced by the episode"
        );
        assert!(rotation.abort.pending_ack().is_none());
    }
    assert!(
        super::monotonic_millis() < overlap_deadline_ms,
        "the abandoned attempt is retired before its original overlap deadline"
    );
    let control = fixture.drain_control();
    assert!(
        control
            .iter()
            .any(|message| matches!(message, ControlMessage::RecoveryBegin(_))),
        "the coordinator begins the retained-state episode"
    );
    assert!(
        !control
            .iter()
            .any(|message| matches!(message, ControlMessage::RotateAborted(_))),
        "no final ABORTED is emitted once the decision became uncertain"
    );
    let closed = control
        .iter()
        .find_map(|message| match message {
            ControlMessage::RecoveryClosed(closed) => Some(closed),
            _ => None,
        })
        .expect("the coordinator attests its closure delta");
    let mut expected_closed = vec![
        fixture.attempt.old_connection_id.clone(),
        fixture.attempt.new_connection_id.clone(),
    ];
    expected_closed.sort();
    assert_eq!(closed.closed_connection_ids, expected_closed);

    // The connector's ROTATE_ABORTED for the abandoned attempt may still be
    // in flight.  Delivered through the authenticated inbound path and
    // directly to the handler, it is rejected without closing the session,
    // without a final owner ABORTED and without touching the episode.
    let late_aborted = RotateAborted {
        message_id: CONNECTOR_ABORTED_ID.to_owned(),
        reply_to: abort_message_id,
        attempt: fixture.attempt.clone(),
        reason: "candidate transport lost".to_owned(),
        closed_connection_id: fixture.attempt.new_connection_id.clone(),
    };
    fixture
        .actor
        .inbound_control(
            fixture.key.clone(),
            ControlMessage::RotateAborted(late_aborted.clone()),
        )
        .await;
    fixture
        .actor
        .handle_rotate_aborted(&fixture.key, late_aborted)
        .await;
    assert!(fixture.actor.sessions.contains_key(&fixture.key.scope()));
    let status = fixture.rotation_status();
    assert_eq!(status.phase, RotationPhase::Recovering);
    assert_eq!(status.attempt.as_ref(), Some(&recovery_attempt));
    assert!(
        !fixture
            .drain_control()
            .iter()
            .any(|message| matches!(message, ControlMessage::RotateAborted(_))),
        "a late connector ABORTED cannot revive the abandoned abort"
    );

    // The writer stays frozen and nothing is resumed on either abandoned
    // carrier while the episode runs.
    let mut held = fixture.write(b"recovering-record");
    assert_held(&mut held, "recovering after old-carrier loss during abort");
    assert_eq!(fixture.relay_last_emitted(), 1);
    assert!(sequenced(&drain_data(&mut fixture.old_rx)).is_empty());
    assert!(sequenced(&drain_data(&mut fixture.candidate_rx)).is_empty());
}

/// The same contract when the abort is half resolved: the connector has
/// already acknowledged with ROTATE_ABORTED and only the owner's own candidate
/// closure is outstanding.  The old carrier is lost before that closure, so
/// the final owner ABORTED (which would resume old writes) is never sent; the
/// pending acknowledgement is discarded and recovery begins instead.
#[tokio::test]
async fn old_carrier_loss_after_connector_aborted_but_before_owner_closure_enters_recovery() {
    let mut fixture = FreezeFixture::new("aborting-acked-old-loss", false);
    let _active = fixture.write(b"active-record");
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 1);
    // The coordinator decides ABORT (as it does at the candidate handshake
    // deadline) while the candidate transport is still attached, so the
    // owner-side closure proof stays outstanding until its physical close.
    fixture
        .actor
        .with_rotation_mut(&fixture.key, |_session, rotation| {
            let attempt = rotation.attempt.clone().expect("fixture attempt");
            rotation.state.abort(
                &attempt,
                super::monotonic_millis(),
                tunnel_protocol::rotation::RecoveryReason::CandidateTransportLost,
            )
        })
        .expect("known uncommitted attempt aborts");
    fixture
        .actor
        .emit_rotation_abort(&fixture.key, "candidate handshake timeout");
    assert_eq!(fixture.phase(), RotationPhase::Aborting);
    let abort_message_id = fixture
        .drain_control()
        .into_iter()
        .find_map(|message| match message {
            ControlMessage::RotateAbort(abort) => Some(abort.message_id),
            _ => None,
        })
        .expect("relay queues ROTATE_ABORT for the attached candidate");
    assert!(
        has_close(&drain_data(&mut fixture.candidate_rx)),
        "the coordinator asks the attached candidate to close"
    );
    assert!(
        fixture
            .session()
            .rotation
            .as_ref()
            .is_some_and(|rotation| rotation.candidate.is_some()),
        "the candidate transport is still attached until its physical close"
    );
    fixture
        .actor
        .handle_rotate_aborted(
            &fixture.key,
            RotateAborted {
                message_id: CONNECTOR_ABORTED_ID.to_owned(),
                reply_to: abort_message_id,
                attempt: fixture.attempt.clone(),
                reason: "candidate handshake timeout".to_owned(),
                closed_connection_id: fixture.attempt.new_connection_id.clone(),
            },
        )
        .await;
    assert_eq!(
        fixture.phase(),
        RotationPhase::Aborting,
        "the owner's own candidate closure is still outstanding"
    );
    assert!(
        fixture
            .session()
            .rotation
            .as_ref()
            .is_some_and(|rotation| rotation.abort.pending_ack().is_some()),
        "the connector acknowledgement is pending the owner closure"
    );
    let retained_before = fixture.retained_cursors();
    let candidate_generation = fixture.attempt.new_generation;
    let _ = fixture.drain_control();

    fixture
        .actor
        .disconnect_data(fixture.old_carrier.clone())
        .await;

    assert!(fixture.actor.sessions.contains_key(&fixture.key.scope()));
    let status = fixture.rotation_status();
    assert_eq!(status.phase, RotationPhase::Recovering);
    assert_eq!(status.active_generation, fixture.attempt.old_generation);
    let recovery_attempt = status.attempt.clone().expect("recovery attempt identity");
    assert!(recovery_attempt.new_generation > candidate_generation);
    assert!(status.socket_count <= 3);
    assert_eq!(fixture.retained_cursors(), retained_before);
    {
        let rotation = fixture
            .session()
            .rotation
            .as_ref()
            .expect("rotation state retained");
        assert!(rotation.recovery.is_some());
        assert!(rotation.candidate.is_none());
        assert!(rotation.abort.pending_ack().is_none());
        assert!(!rotation.abort.is_sent());
    }
    let control = fixture.drain_control();
    assert!(
        !control
            .iter()
            .any(|message| matches!(message, ControlMessage::RotateAborted(_))),
        "the final owner ABORTED is never sent after the old carrier is gone"
    );
    let closed = control
        .iter()
        .find_map(|message| match message {
            ControlMessage::RecoveryClosed(closed) => Some(closed),
            _ => None,
        })
        .expect("closure delta");
    let mut expected_closed = vec![
        fixture.attempt.old_connection_id.clone(),
        fixture.attempt.new_connection_id.clone(),
    ];
    expected_closed.sort();
    assert_eq!(closed.closed_connection_ids, expected_closed);

    // A late physical close of the already-abandoned candidate is absorbed.
    fixture
        .actor
        .disconnect_data(fixture.candidate_carrier.clone())
        .await;
    assert!(fixture.actor.sessions.contains_key(&fixture.key.scope()));
    assert_eq!(fixture.phase(), RotationPhase::Recovering);

    let mut held = fixture.write(b"recovering-record");
    assert_held(
        &mut held,
        "recovering after old-carrier loss during acked abort",
    );
    assert_eq!(fixture.relay_last_emitted(), 1);
    assert!(sequenced(&drain_data(&mut fixture.old_rx)).is_empty());
    assert!(sequenced(&drain_data(&mut fixture.candidate_rx)).is_empty());
}

/// The overlap budget can elapse before the maintenance tick observes it, and
/// a candidate carrier's physical close can be processed inside that window.
/// protocol.md scopes the recover-or-fail rule at the absolute deadline to "an
/// unfinished abort or drain", and the tick's own path is to latch the typed
/// deadline event and end the attempt with `ROTATION_DEADLINE_EXPIRED`.  A
/// close that lands first must take exactly that path; it must not be
/// misclassified as a fresh candidate failure with the deadline event lost.
/// The drain is stalled the way the M7 timing sweep stalled it: the
/// connector's fence advertises a sequence the relay never received, so the
/// relay owes a receive cursor it cannot reach before the budget runs out.
#[tokio::test]
async fn candidate_loss_after_overlap_deadline_takes_the_deadline_path() {
    let mut fixture = FreezeFixture::new("post-deadline-candidate-loss", false);
    let _active = fixture.write(b"active-record");
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 1);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    fixture.connector_frozen(2).await;
    assert_eq!(fixture.phase(), RotationPhase::Draining);
    let candidate_generation = fixture.attempt.new_generation;
    let overlap_deadline_ms = fixture.overlap_deadline_ms();
    let _ = fixture.drain_control();

    fixture
        .actor
        .disconnect_data_at(fixture.candidate_carrier.clone(), overlap_deadline_ms)
        .await;

    assert!(
        !fixture.actor.sessions.contains_key(&fixture.key.scope()),
        "an expired overlap budget ends the unfinished drain"
    );
    let terminal = fixture
        .actor
        .session_terminal_events
        .iter()
        .rev()
        .find(|event| {
            event.session_id == fixture.key.session_id && event.epoch == fixture.key.epoch
        })
        .expect("the session records its typed terminal cause");
    assert_eq!(
        terminal.reason, "ROTATION_DEADLINE_EXPIRED",
        "a post-deadline candidate close is the deadline outcome, not a candidate failure"
    );
    assert_eq!(terminal.candidate_generation, Some(candidate_generation));
    let event = fixture
        .actor
        .rotation_deadline_events
        .iter()
        .find(|event| event.session_id == fixture.key.session_id)
        .expect("the typed deadline event is latched exactly as the tick would latch it");
    assert_eq!(event.reason, "deadline");
    assert_eq!(event.deadline_ms, overlap_deadline_ms);
    assert_eq!(event.fired_at_ms, overlap_deadline_ms);
    assert_eq!(event.candidate_generation, candidate_generation);
}

/// The same close one millisecond inside the budget is still an ordinary
/// candidate transport loss: the owner queues a bounded `ROTATE_ABORT` with
/// the remaining budget, the session stays up in `Aborting`, and neither a
/// terminal cause nor a deadline event is recorded.  This pins that the
/// post-deadline path above does not widen into the in-budget case.
#[tokio::test]
async fn candidate_loss_with_budget_remaining_keeps_the_bounded_abort() {
    let mut fixture = FreezeFixture::new("in-budget-candidate-loss", false);
    let _active = fixture.write(b"active-record");
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 1);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    fixture.connector_frozen(2).await;
    assert_eq!(fixture.phase(), RotationPhase::Draining);
    let overlap_deadline_ms = fixture.overlap_deadline_ms();
    let _ = fixture.drain_control();

    fixture
        .actor
        .disconnect_data_at(fixture.candidate_carrier.clone(), overlap_deadline_ms - 1)
        .await;

    assert!(
        fixture.actor.sessions.contains_key(&fixture.key.scope()),
        "a candidate loss inside the budget never ends the session by itself"
    );
    assert_eq!(fixture.phase(), RotationPhase::Aborting);
    let abort = fixture
        .drain_control()
        .into_iter()
        .find_map(|message| match message {
            ControlMessage::RotateAbort(abort) => Some(abort),
            _ => None,
        })
        .expect("the owner queues a bounded ROTATE_ABORT after in-budget candidate loss");
    assert_eq!(
        abort.remaining_ms, 1,
        "the abort carries exactly the budget that was left"
    );
    assert!(
        !fixture
            .actor
            .session_terminal_events
            .iter()
            .any(|event| event.session_id == fixture.key.session_id),
        "no terminal cause is recorded while the budget remains"
    );
    assert!(
        !fixture
            .actor
            .rotation_deadline_events
            .iter()
            .any(|event| event.session_id == fixture.key.session_id),
        "no deadline event is latched while the budget remains"
    );
}

/// M7-C45.  A connector that never sends `ROTATE_RETIRED` after a committed
/// handover.  protocol.md: "Absolute overlap deadline: after commit, forcibly
/// close any old transport still lingering" and "`ROTATE_COMPLETE` ends the
/// attempt after retirement evidence; deadline-forced closure is recorded
/// distinctly."  The forced closure is the owner's evidence: after one
/// bounded post-deadline grace (the handshake budget) the attempt completes
/// on the committed candidate with the missing attestation recorded
/// distinctly, a later RETIRED is stale, and the session can rotate again.
/// The stall is driven with an explicit clock; nothing waits and nothing
/// hangs.
#[tokio::test]
async fn missing_connector_retirement_completes_after_bounded_grace_and_rotates_again() {
    let mut fixture = FreezeFixture::new("retiring-missing-retired", false);
    let _active = fixture.write(b"active-record");
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 1);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    fixture.connector_frozen(0).await;
    fixture.connector_drained().await;
    fixture.connector_committed().await;
    assert_eq!(fixture.phase(), RotationPhase::Retiring);
    // The relay's own old transport closes; the connector never attests.
    fixture
        .actor
        .disconnect_data(fixture.old_carrier.clone())
        .await;
    assert_eq!(fixture.phase(), RotationPhase::Retiring);
    let new_generation = fixture.attempt.new_generation;
    let overlap_deadline_ms = fixture.overlap_deadline_ms();
    let grace_ms = fixture
        .session()
        .rotation
        .as_ref()
        .expect("rotation")
        .state
        .config()
        .handshake_timeout_ms;
    let retained_before = fixture.retained_cursors();
    let _ = fixture.drain_control();

    // At the deadline the forced closure is latched but the attestation is
    // still awaited; the session keeps serving on the committed candidate.
    assert!(
        !fixture
            .actor
            .poll_rotation_deadline_at(&fixture.key, overlap_deadline_ms)
    );
    assert!(fixture.actor.sessions.contains_key(&fixture.key.scope()));
    assert_eq!(fixture.phase(), RotationPhase::Retiring);
    assert!(fixture.rotation_status().deadline_forced_retirement);
    assert!(
        !fixture
            .drain_control()
            .iter()
            .any(|message| matches!(message, ControlMessage::RotateComplete(_))),
        "no COMPLETE before the bounded grace elapses"
    );
    assert!(
        !fixture
            .actor
            .poll_rotation_deadline_at(&fixture.key, overlap_deadline_ms + grace_ms - 1)
    );
    assert_eq!(fixture.phase(), RotationPhase::Retiring);

    // The grace elapses with no RETIRED: the attempt completes on the forced
    // closure alone and the missing attestation is recorded distinctly.
    assert!(
        !fixture
            .actor
            .poll_rotation_deadline_at(&fixture.key, overlap_deadline_ms + grace_ms)
    );
    assert!(fixture.actor.sessions.contains_key(&fixture.key.scope()));
    let status = fixture.rotation_status();
    assert_eq!(status.phase, RotationPhase::Active);
    assert_eq!(status.active_generation, new_generation);
    assert_eq!(
        status.active_connection_id,
        fixture.attempt.new_connection_id
    );
    assert!(status.deadline_forced_retirement);
    assert!(
        status.connector_retirement_missing,
        "the missing connector attestation is recorded distinctly"
    );
    assert!(status.attempt.is_none(), "the attempt is complete");
    assert_eq!(status.socket_count, 2);
    assert_eq!(fixture.retained_cursors(), retained_before);
    let complete = fixture
        .drain_control()
        .into_iter()
        .find_map(|message| match message {
            ControlMessage::RotateComplete(complete) => Some(complete),
            _ => None,
        })
        .expect("the forced closure ends the attempt with ROTATE_COMPLETE");
    assert!(complete.forced);
    assert!(
        complete.reply_to.is_empty(),
        "there is no connector RETIRED to correlate to"
    );
    assert_eq!(
        complete.reason.as_deref(),
        Some("overlap deadline forced retirement without connector retirement evidence")
    );
    assert_eq!(complete.attempt, fixture.attempt);
    let event = fixture
        .actor
        .rotation_deadline_events
        .iter()
        .find(|event| {
            event.session_id == fixture.key.session_id
                && event.reason == "missing_connector_retirement"
        })
        .expect("a payload-free missing-retirement record is latched");
    assert_eq!(event.deadline_ms, overlap_deadline_ms);
    assert!(event.fired_at_ms >= overlap_deadline_ms + grace_ms);

    // A later RETIRED for the completed attempt is stale: absorbed through the
    // authenticated inbound path and by the handler, with no second COMPLETE.
    let stale = RotateRetired {
        message_id: CONNECTOR_RETIRED_ID.to_owned(),
        reply_to: fixture.retire_message_id.clone(),
        attempt: fixture.attempt.clone(),
        snapshot_id: fixture.snapshot_id.clone(),
        closed_connection_id: fixture.attempt.old_connection_id.clone(),
    };
    fixture
        .actor
        .inbound_control(
            fixture.key.clone(),
            ControlMessage::RotateRetired(stale.clone()),
        )
        .await;
    fixture
        .actor
        .handle_rotate_retired(&fixture.key, stale)
        .await;
    assert!(fixture.actor.sessions.contains_key(&fixture.key.scope()));
    assert_eq!(fixture.phase(), RotationPhase::Active);
    assert!(
        !fixture
            .drain_control()
            .iter()
            .any(|message| matches!(message, ControlMessage::RotateComplete(_))),
        "a stale RETIRED cannot produce a second COMPLETE"
    );

    // Retained streams keep serving on the committed candidate and the old
    // carrier never receives another sequenced frame.
    let mut served = fixture.write(b"post-grace-record");
    assert_held(
        &mut served,
        "served after the missing-retirement completion",
    );
    assert_eq!(
        sequenced(&drain_data(&mut fixture.candidate_rx)),
        vec![(FrameKind::Data, 2, new_generation)]
    );
    assert!(sequenced(&drain_data(&mut fixture.old_rx)).is_empty());

    // The session can rotate again: the next scheduled attempt allocates a
    // fresh greater generation on top of the committed carrier, and its
    // status no longer carries the previous attempt's forced markers.
    let started = fixture.actor.start_rotation_local_at(
        &fixture.key,
        None,
        "timer",
        overlap_deadline_ms + grace_ms + 1,
    );
    assert!(
        matches!(started, super::RotationStart::Started(_)),
        "a completed forced retirement must not leave the session unable to rotate"
    );
    let next = fixture.rotation_status();
    assert_eq!(next.phase, RotationPhase::Preparing);
    let next_attempt = next.attempt.expect("next scheduled attempt");
    assert_eq!(next_attempt.old_generation, new_generation);
    assert!(next_attempt.new_generation > new_generation);
    assert_ne!(
        next_attempt.new_connection_id, fixture.attempt.old_connection_id,
        "the force-retired carrier identifier is never reused"
    );
    assert!(!next.deadline_forced_retirement);
    assert!(!next.connector_retirement_missing);
    assert!(
        fixture
            .drain_control()
            .iter()
            .any(|message| matches!(message, ControlMessage::RotatePrepare(_))),
        "the next attempt's PREPARE is queued"
    );
}

/// EC-044 post-drain rejection on the retiring carrier.  Once the connector
/// has attested its immutable fence, a sequenced frame beyond that fence on
/// the old carrier is a protocol violation: accepting it would move the
/// relay's receive cursor above the fence and make its own DRAIN proof
/// unprovable (`AckAboveFence`).  The validator must fence the session
/// instead of admitting the frame into stream state.
#[tokio::test]
async fn beyond_fence_frame_on_the_old_carrier_after_frozen_fails_closed() {
    let mut fixture = FreezeFixture::new("beyond-fence", false);
    let _pending = fixture.write(b"before-fence");
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 1);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    // The connector's fence covers exactly one in-flight frame.
    fixture.connector_frozen(1).await;
    let epoch = fixture.key.epoch;
    let old_generation = fixture.attempt.old_generation;
    let mut payload = 7_u32.to_be_bytes().to_vec();
    payload.extend_from_slice(b"in-fenc");
    fixture
        .actor
        .inbound_m2_stream_data(
            fixture.old_carrier.clone(),
            Frame::data(epoch, old_generation, STREAM_ID, 1, 1, payload.clone()),
            false,
        )
        .await;
    let old = drain_data(&mut fixture.old_rx);
    assert!(
        old.iter().any(|item| matches!(
            item,
            Observed::Frame(frame) if frame.kind == FrameKind::Ack && frame.ack == 1
        )),
        "the frame inside the fence is accepted and acknowledged"
    );
    assert!(
        fixture
            .drain_control()
            .iter()
            .any(|message| matches!(message, ControlMessage::RotateDrained(_))),
        "the relay proves its drain exactly at the connector fence"
    );
    assert_eq!(fixture.phase(), RotationPhase::Draining);

    // A second sequenced frame on the old carrier is beyond the attested
    // fence: it must never advance the receive cursor past the fence.  The
    // payload is a record prefix without its body, so nothing downstream of
    // the sequence validator (record parsing, waiter matching) can reject it
    // by accident: only the fence rule can.
    fixture
        .actor
        .inbound_data(
            fixture.old_carrier.clone(),
            Frame::data(
                epoch,
                old_generation,
                STREAM_ID,
                2,
                1,
                32_u32.to_be_bytes().to_vec(),
            )
            .encode()
            .expect("beyond-fence frame encodes"),
        )
        .await;
    assert!(
        !fixture.actor.sessions.contains_key(&fixture.key.scope()),
        "a frame beyond the connector's own fence on the retiring carrier fails closed"
    );
    assert_eq!(
        fixture
            .actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some("FENCE_VIOLATION")
    );
    assert!(
        drain_data(&mut fixture.old_rx)
            .iter()
            .all(|item| !matches!(item, Observed::Frame(frame) if frame.kind == FrameKind::Ack)),
        "the beyond-fence frame is never acknowledged"
    );
}

fn carrier_errors(epoch: u64, generation: u64) -> [(&'static str, Vec<u8>); 4] {
    let fin = |epoch, generation| {
        Frame::fin(epoch, generation, STREAM_ID, 1, 0)
            .encode()
            .unwrap()
    };
    [
        ("INVALID_FRAME", vec![1; 7]),
        ("FRAME_LIMIT", vec![0; tunnel_protocol::MAX_FRAME_LEN + 1]),
        ("STALE_DATA", fin(epoch + 1, generation)),
        ("STALE_DATA", fin(epoch, generation + 1)),
    ]
}

/// The replacement is still a live candidate while waiting for COMMITTED.
/// Its framing and context errors must keep their original classification.
#[tokio::test]
async fn live_candidate_errors_before_commit_still_fence_the_session() {
    let seed = FreezeFixture::new("candidate-errors", false);
    let candidate = seed.candidate_carrier;
    for (expected, bytes) in carrier_errors(candidate.session.epoch, candidate.generation) {
        let mut fixture = FreezeFixture::new("candidate-errors", false);
        fixture.quiesce();
        assert!(fixture.complete_barrier().is_empty());
        fixture.connector_frozen(0).await;
        fixture.connector_drained().await;
        assert_eq!(fixture.phase(), RotationPhase::Committing);
        fixture
            .actor
            .inbound_data(fixture.candidate_carrier.clone(), bytes)
            .await;
        assert!(!fixture.actor.sessions.contains_key(&fixture.key.scope()));
        assert_eq!(
            fixture
                .actor
                .session_terminal_events
                .back()
                .map(|event| event.reason),
            Some(expected)
        );
    }
}

/// EC-044 post-drain rejection after commit: delayed bytes on the retired
/// generation are dropped at the carrier boundary and cannot reach stream
/// state, acknowledge, or disturb the activated carrier.
#[tokio::test]
async fn retired_carrier_frames_after_commit_are_dropped_without_touching_stream_state() {
    let mut fixture = FreezeFixture::new("retired-late", false);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    fixture.connector_frozen(0).await;
    fixture.connector_drained().await;
    fixture.connector_committed().await;
    assert_eq!(fixture.phase(), RotationPhase::Retiring);
    let cursors = fixture.retained_cursors();
    let epoch = fixture.key.epoch;
    let old_generation = fixture.attempt.old_generation;
    let mut payload = 4_u32.to_be_bytes().to_vec();
    payload.extend_from_slice(b"late");
    let mut large = (16_u32 * 1024).to_be_bytes().to_vec();
    large.resize(4 + 16 * 1024, 0xa5);
    for late in [
        Frame::data(epoch, old_generation, STREAM_ID, 1, 0, payload),
        Frame::data(epoch, old_generation, STREAM_ID, 1, 0, large),
        Frame::fin(epoch, old_generation, STREAM_ID, 1, 0),
        Frame::reset(epoch, old_generation, STREAM_ID, 1, 0, 4_002),
        Frame::window_update(epoch, old_generation, STREAM_ID, u64::MAX / 2),
    ] {
        fixture
            .actor
            .inbound_data(
                fixture.old_carrier.clone(),
                late.encode().expect("late frame encodes"),
            )
            .await;
        assert!(fixture.actor.sessions.contains_key(&fixture.key.scope()));
    }
    let events = fixture.actor.session_terminal_events.len();
    for (reason, bytes) in carrier_errors(epoch, old_generation) {
        fixture
            .actor
            .inbound_data(fixture.old_carrier.clone(), bytes)
            .await;
        assert!(
            fixture.actor.sessions.contains_key(&fixture.key.scope()),
            "{reason} from a retired carrier must not end the replacement session"
        );
        assert_eq!(fixture.actor.session_terminal_events.len(), events);
    }
    assert_eq!(
        fixture.retained_cursors(),
        cursors,
        "late frames on the retired generation never reach stream state"
    );
    assert!(!fixture.stream().terminal);
    assert!(
        sequenced(&drain_data(&mut fixture.old_rx)).is_empty()
            && drain_data(&mut fixture.candidate_rx).is_empty(),
        "nothing is acknowledged or emitted for a retired-generation frame"
    );
    assert_eq!(fixture.phase(), RotationPhase::Retiring);

    // The old generation on the activated connection is stale data, not a
    // late event: it fails closed.
    fixture
        .actor
        .inbound_data(
            fixture.candidate_carrier.clone(),
            Frame::fin(epoch, old_generation, STREAM_ID, 1, 0)
                .encode()
                .expect("stale frame encodes"),
        )
        .await;
    assert!(!fixture.actor.sessions.contains_key(&fixture.key.scope()));
    assert_eq!(
        fixture
            .actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some("STALE_DATA")
    );
}

/// M7-C66: a beyond-fence frame that races ahead of FROZEN must fail closed.
///
/// The forward check added with M7-C65 is anchored on the processed FROZEN, so
/// it can only refuse a frame that arrives after the fence is known. A frame
/// beyond the fence that arrives first is admitted and advances the receive
/// cursor, and the relay then accepts an attestation that contradicts its own
/// state, leaving the drain proof unprovable. The check is retroactive: when
/// FROZEN arrives, a settled receive cursor above the attested fence fails the
/// session closed.
#[tokio::test]
async fn beyond_fence_frame_before_frozen_fails_closed_when_the_fence_arrives() {
    let mut fixture = FreezeFixture::new("beyond-fence-early", false);
    // Two outstanding records, so two inbound responses are both solicited and
    // the scenario turns on the fence rather than on an unsolicited reply.
    let _first = fixture.write(b"before-fence-1");
    let _second = fixture.write(b"before-fence-2");
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 2);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());

    // The connector will attest a fence of 1, but this frame at sequence 2
    // arrives while the relay still has no fence to compare against.
    let epoch = fixture.key.epoch;
    let old_generation = fixture.attempt.old_generation;
    let mut payload = 7_u32.to_be_bytes().to_vec();
    payload.extend_from_slice(b"beyond!");
    fixture
        .actor
        .inbound_m2_stream_data(
            fixture.old_carrier.clone(),
            Frame::data(epoch, old_generation, STREAM_ID, 1, 1, payload.clone()),
            false,
        )
        .await;
    fixture
        .actor
        .inbound_m2_stream_data(
            fixture.old_carrier.clone(),
            Frame::data(epoch, old_generation, STREAM_ID, 2, 1, payload),
            false,
        )
        .await;
    let _ = drain_data(&mut fixture.old_rx);
    assert!(
        fixture.actor.sessions.contains_key(&fixture.key.scope()),
        "the frame is admitted before the fence exists; nothing can reject it yet (closed with {:?})",
        fixture
            .actor
            .session_terminal_events
            .back()
            .map(|event| event.reason)
    );

    // The attestation now contradicts the relay's own receive cursor. Drive the
    // handler directly: the `connector_frozen` helper asserts the rotation
    // reaches Draining, which is exactly what must not happen here.
    let snapshot = FenceSnapshot::new(
        fixture.snapshot_id.clone(),
        vec![StreamFence::new(STREAM_ID, Direction::ConnectorToRelay, 1)],
    );
    fixture
        .actor
        .handle_rotate_frozen(
            &fixture.key,
            RotateFrozen {
                message_id: CONNECTOR_FROZEN_ID.to_owned(),
                reply_to: fixture.quiesce_message_id.clone(),
                attempt: fixture.attempt.clone(),
                snapshot,
            },
        )
        .await;
    assert!(
        !fixture.actor.sessions.contains_key(&fixture.key.scope()),
        "an attested fence below the settled receive cursor must fail the session closed"
    );
    assert_eq!(
        fixture
            .actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some("FENCE_VIOLATION")
    );
}

/// Companion negative: the in-flight frames the drain exists to receive must
/// still be admitted.
///
/// A connector flushes frames queued before its own freeze, and those are valid
/// right up to the fence it is about to attest. If anyone later tightens the
/// check above into a forward bound anchored on the relay's cursor at quiesce,
/// this test fails loudly rather than the rejection showing up as a stalled
/// rotation in production.
#[tokio::test]
async fn in_flight_frames_before_frozen_within_the_fence_are_admitted() {
    let mut fixture = FreezeFixture::new("within-fence-early", false);
    let _first = fixture.write(b"before-fence-1");
    let _second = fixture.write(b"before-fence-2");
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 2);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());

    let epoch = fixture.key.epoch;
    let old_generation = fixture.attempt.old_generation;
    let mut payload = 7_u32.to_be_bytes().to_vec();
    payload.extend_from_slice(b"in-flig");
    fixture
        .actor
        .inbound_m2_stream_data(
            fixture.old_carrier.clone(),
            Frame::data(epoch, old_generation, STREAM_ID, 1, 1, payload.clone()),
            false,
        )
        .await;
    fixture
        .actor
        .inbound_m2_stream_data(
            fixture.old_carrier.clone(),
            Frame::data(epoch, old_generation, STREAM_ID, 2, 1, payload),
            false,
        )
        .await;
    let _ = drain_data(&mut fixture.old_rx);

    // The connector attests exactly what it sent, so both frames are inside
    // the fence and the rotation proceeds.
    fixture.connector_frozen(2).await;
    assert!(
        fixture.actor.sessions.contains_key(&fixture.key.scope()),
        "frames flushed before the connector's freeze are legitimate up to the attested fence"
    );
    assert_ne!(
        fixture
            .actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some("FENCE_VIOLATION")
    );
    assert_eq!(fixture.phase(), RotationPhase::Draining);
}

/// Turn the fixture stream into an admitted `http-forward/1` stream.
fn attach_http(fixture: &mut FreezeFixture) -> super::http_stream::HttpStreamWatchers {
    attach_http_stream(fixture, STREAM_ID, super::HTTP_FORWARD_STREAM_OPERATION)
}

fn attach_http_stream(
    fixture: &mut FreezeFixture,
    stream_id: u64,
    operation: &str,
) -> super::http_stream::HttpStreamWatchers {
    let frozen = super::RelayActor::rotation_frozen(fixture.session());
    let (state, watchers) =
        super::HttpStreamState::new(frozen, super::wire::M2_INITIAL_WINDOW_BYTES, operation);
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("fixture session")
        .streams
        .get_mut(&stream_id)
        .expect("fixture stream")
        .http = Some(state);
    watchers
}

fn submit_http(
    fixture: &mut FreezeFixture,
    body: Vec<u8>,
) -> oneshot::Receiver<Result<super::HttpWrite, EchoOutcome>> {
    let (response, rx) = oneshot::channel();
    fixture.actor.write_echo_stream(
        fixture.key.clone(),
        STREAM_ID,
        OPERATION_ID.to_owned(),
        body,
        super::StreamWriteReply::Http(response),
    );
    rx
}

fn pump_for_fixture(
    fixture: &FreezeFixture,
) -> (
    crate::http::forward::ActorWriter,
    mpsc::Receiver<super::Command>,
) {
    let mut handle = super::RelayHandle::spawn(
        fixture.actor.options.clone(),
        std::sync::Arc::new(tunnel_catalog::MemoryCatalog::new()),
    );
    let (tx, rx) = mpsc::channel(4);
    handle.tx = tx;
    handle.actor_completion = super::ActorCompletion::default();
    let writer = crate::http::forward::ActorWriter::for_large_proxy_upload_test(
        handle,
        fixture.key.clone(),
        STREAM_ID,
        OPERATION_ID.to_owned(),
    );
    (writer, rx)
}

#[tokio::test]
async fn http_budget_wait_pump_keeps_handoff_credit_and_can_still_reset() {
    use tunnel_http_bridge::{
        Execution, HttpErrorCode, OutboundEnd, ResetDetail, channel, pump_outbound,
    };
    for close_stream in [false, true] {
        let mut fixture = FreezeFixture::new("http-pump-cancel", false);
        let _watchers = attach_http(&mut fixture);
        let (writer, mut commands) = pump_for_fixture(&fixture);
        let (bridge, rx, stats) = channel(128);
        let budget = fixture.session().queue_budget.clone();
        let held = budget.data_limit() - budget.used();
        assert!(budget.reserve_data(held));
        let wait_bytes = || {
            budget
                .usage
                .waiting_http_bytes
                .load(super::Ordering::Acquire)
        };
        bridge.send_data(vec![1; 128].into()).await.unwrap();
        let pump = pump_outbound(rx, writer);
        tokio::pin!(pump);
        assert!(futures_util::poll!(pump.as_mut()).is_pending());
        fixture.actor.handle(commands.try_recv().unwrap()).await;
        assert!(futures_util::poll!(pump.as_mut()).is_pending());
        assert_eq!(fixture.relay_last_emitted(), 0);
        assert_eq!(wait_bytes(), 128);
        assert_eq!(stats.queued(), 128);
        assert_eq!(bridge.available_credit(), 0);
        assert!(futures_util::poll!(Box::pin(bridge.send_data(vec![2; 1].into()))).is_pending());
        let reset = ResetDetail {
            code: HttpErrorCode::Cancelled,
            execution: Execution::Unknown,
        };
        let expected = if close_stream {
            fixture.stream().closed.cancel();
            OutboundEnd::CarrierClosed
        } else {
            assert!(bridge.reset(reset));
            OutboundEnd::Reset(reset)
        };
        assert!(futures_util::poll!(pump.as_mut()).is_pending());
        assert_eq!(wait_bytes(), 0);
        let command = commands.try_recv().unwrap();
        assert!(matches!(command, super::Command::ResetHttpStream { .. }));
        fixture.actor.handle(command).await;
        assert_eq!(pump.await, expected);
        assert!(commands.is_empty());
        assert_eq!(stats.queued(), 0);
        assert_eq!(bridge.available_credit(), 128);
        assert_eq!(fixture.stream().send_bytes, 0);
        assert!(fixture.stream().pending_records.is_empty());
        // A full data lane defers the ordered RESET. Explicit cancellation
        // also sends one immediate CANCEL. A carrier failure stays unknown.
        assert_eq!(fixture.relay_last_emitted(), 0);
        assert!(fixture.old_rx.is_empty());
        let control = fixture.drain_control();
        if close_stream {
            assert!(control.is_empty());
            assert_eq!(
                fixture.stream().pending_terminal,
                Some(Terminal::Reset(
                    tunnel_protocol::reset_reason::ADAPTER_FAILURE
                ))
            );
        } else {
            assert!(matches!(control.as_slice(),
                [ControlMessage::Cancel(cancel)] if cancel.stream_id == STREAM_ID));
            assert_eq!(
                fixture.stream().pending_terminal,
                Some(Terminal::Reset(tunnel_protocol::reset_reason::CANCELLED))
            );
        }
        budget.release(held);
        fixture.actor.retry_failed_terminals(&fixture.key);
        fixture.actor.retry_failed_terminals(&fixture.key);
        assert!(fixture.drain_control().is_empty());
        assert_eq!(
            sequenced(&drain_data(&mut fixture.old_rx)),
            vec![(FrameKind::Reset, 1, fixture.attempt.old_generation)],
        );
    }
}

#[tokio::test]
async fn http_budget_wait_pump_retries_only_uncommitted_data_across_rotation() {
    use tunnel_http_bridge::{OutboundEnd, channel, pump_outbound};
    let mut fixture = FreezeFixture::new("http-pump-rotate", false);
    let _watchers = attach_http(&mut fixture);
    let (writer, mut commands) = pump_for_fixture(&fixture);
    let (bridge, rx, stats) = channel(128);
    let budget = fixture.session().queue_budget.clone();
    let held = budget.data_limit() - budget.used();
    assert!(budget.reserve_data(held));
    // Four ready fragments form one write. Losing the race for room must
    // never let a fragment cross the old fence or consume a new sequence.
    let original: Vec<u8> = (0..128).collect();
    for part in original.chunks(32) {
        bridge.send_data(part.to_vec().into()).await.unwrap();
    }
    let pump = pump_outbound(rx, writer);
    tokio::pin!(pump);
    assert!(futures_util::poll!(pump.as_mut()).is_pending());
    fixture.actor.handle(commands.try_recv().unwrap()).await;
    assert!(futures_util::poll!(pump.as_mut()).is_pending());
    budget.release(held);
    assert!(futures_util::poll!(pump.as_mut()).is_pending());
    // Another stream consumes the space between wake and actor admission.
    assert!(budget.reserve_data(held));
    fixture.actor.handle(commands.try_recv().unwrap()).await;
    assert!(futures_util::poll!(pump.as_mut()).is_pending());
    assert_eq!(stats.queued(), 128);
    assert!(commands.is_empty());
    assert_eq!(fixture.relay_last_emitted(), 0);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    assert_eq!(fixture.relay_fence().entries[0].last_emitted, 0);
    budget.release(held);
    assert!(futures_util::poll!(pump.as_mut()).is_pending());
    fixture.actor.handle(commands.try_recv().unwrap()).await;
    assert_eq!(fixture.stream().pending_record_bytes, 128);
    fixture.connector_frozen(0).await;
    fixture.connector_drained().await;
    assert!(sequenced(&drain_data(&mut fixture.old_rx)).is_empty());
    assert_eq!(fixture.relay_last_emitted(), 0);
    assert!(futures_util::poll!(pump.as_mut()).is_pending());
    fixture.connector_committed().await;
    assert!(futures_util::poll!(pump.as_mut()).is_pending());
    assert_eq!(stats.queued(), 0);
    assert_eq!(fixture.stream().send_bytes, 128);
    let candidate = drain_data(&mut fixture.candidate_rx);
    assert_eq!(
        sequenced(&candidate),
        vec![(FrameKind::Data, 1, fixture.attempt.new_generation)]
    );
    assert!(candidate.iter().any(|item| matches!(
        item,
        Observed::Frame(frame) if frame.kind == FrameKind::Data && frame.payload == original
    )));
    assert!(sequenced(&drain_data(&mut fixture.old_rx)).is_empty());
    assert!(commands.is_empty());
    bridge.finish().unwrap();
    drop(bridge);
    assert!(futures_util::poll!(pump.as_mut()).is_pending());
    fixture.actor.handle(commands.try_recv().unwrap()).await;
    assert_eq!(pump.await, OutboundEnd::Finished);
    assert_eq!(
        sequenced(&drain_data(&mut fixture.candidate_rx)),
        vec![(FrameKind::Fin, 2, fixture.attempt.new_generation)]
    );
}

#[tokio::test]
async fn http_budget_wait_preserves_payload_sequence_and_control_headroom() {
    let mut fixture = FreezeFixture::new("http-budget-pressure", false);
    let _watchers = attach_http(&mut fixture);
    let budget = fixture.session().queue_budget.clone();
    let initial = budget.used();
    let held = budget.data_limit() - initial;
    assert!(budget.reserve_data(held));
    let body = vec![9; wire::MAX_BODY_BYTES];
    let ptr = body.as_ptr();
    let needed = body.len() * 2 + tunnel_protocol::HEADER_LEN;
    let before = fixture.stream().sequence.snapshot();
    let Ok(Ok(super::HttpWrite::Waiting(wait))) = submit_http(&mut fixture, body).try_recv() else {
        panic!("expected a pre-commit wait")
    };
    assert_eq!(wait.body.as_ptr(), ptr);
    assert_eq!(wait.key, fixture.key);
    assert_eq!(wait.operation_id, OPERATION_ID);
    assert!(fixture.stream().pending_records.is_empty());
    assert_eq!(fixture.stream().sequence.snapshot(), before);
    assert!(fixture.old_rx.is_empty());
    assert_eq!(budget.used(), budget.data_limit());
    {
        let writable = wait.writable();
        tokio::pin!(writable);
        assert!(futures_util::poll!(writable.as_mut()).is_pending());
        assert!(budget.reserve_control(budget.control_reserved()));
        budget.release(budget.control_reserved() + needed - 1);
        assert!(futures_util::poll!(writable.as_mut()).is_pending());
        budget.release(1);
        assert!(writable.await);
    }
    // Another exchange may win the race for room. Retrying admission
    // returns the identical unsequenced allocation again.
    assert!(budget.reserve_data(needed));
    let Ok(Ok(super::HttpWrite::Waiting(wait))) = submit_http(&mut fixture, wait.body).try_recv()
    else {
        panic!("room is never promised by a wake")
    };
    assert_eq!(wait.body.as_ptr(), ptr);
    assert_eq!(fixture.stream().sequence.snapshot(), before);
    budget.release(held);
    assert!(wait.writable().await, "release before first poll");
    assert!(matches!(
        submit_http(&mut fixture, wait.body).try_recv(),
        Ok(Ok(super::HttpWrite::Accepted))
    ));
    assert_eq!(budget.used(), initial + needed);
    let frames = drain_data(&mut fixture.old_rx);
    let [Observed::Frame(frame)] = frames.as_slice() else {
        panic!("expected exactly one frame")
    };
    assert_eq!(frame.sequence, 1);
    assert_eq!(frame.payload, vec![9; wire::MAX_BODY_BYTES]);
    assert_eq!(budget.used(), initial + wire::MAX_BODY_BYTES);
}

#[tokio::test]
async fn http_budget_wait_is_bounded_and_cancelled_with_the_stream() {
    use std::sync::atomic::Ordering;
    let mut fixture = FreezeFixture::new("http-budget-closed", false);
    let _watchers = attach_http(&mut fixture);
    let budget = fixture.session().queue_budget.clone();
    let held = budget.data_limit() - budget.used();
    assert!(budget.reserve_data(held));
    let waiting = || budget.usage.waiting_http_bytes.load(Ordering::Acquire);
    let Ok(Ok(super::HttpWrite::Waiting(wait))) =
        submit_http(&mut fixture, vec![1; 256]).try_recv()
    else {
        panic!("temporary pressure should be recoverable")
    };
    assert_eq!(waiting(), 256);
    // A cancelled bridge can also drop its reply before reading it.
    drop(submit_http(&mut fixture, vec![1; 512]));
    assert_eq!(waiting(), 256);
    {
        let writable = wait.writable();
        tokio::pin!(writable);
        assert!(futures_util::poll!(writable.as_mut()).is_pending());
        fixture.stream().closed.cancel();
        assert!(!writable.await);
    }
    drop(wait);
    assert_eq!(waiting(), 0);
    assert_eq!(fixture.relay_last_emitted(), 0);
    assert!(fixture.old_rx.is_empty());
    budget.release(held);
    let small = super::QueueBudget::with_control_reserve(1024, 128);
    assert!(!super::http_stream::temporarily_full(&small, 512, 0));
    let acquire = || {
        super::HttpWrite::wait(
            fixture.key.clone(),
            OPERATION_ID.to_owned(),
            vec![2; 400],
            small.clone(),
            CancellationToken::new(),
        )
    };
    let first = acquire().unwrap();
    let _second = acquire().unwrap();
    assert!(matches!(
        acquire(),
        Err(EchoOutcome::Failure {
            code: "RESOURCE_EXHAUSTED",
            ..
        })
    ));
    drop(first);
    assert!(acquire().is_ok());
}

/// A piece of an upload waits at its call while enough of it is queued for
/// the exit; a small write of any call goes on (M6-C948).
#[tokio::test]
async fn an_upload_leaves_the_way_to_the_exit_free_for_small_writes() {
    use super::http_stream::BULK_QUEUE_BYTES;
    let mut fixture = FreezeFixture::new("http-upload-queue", false);
    let _watchers = attach_http(&mut fixture);
    let budget = fixture.session().queue_budget.clone();
    // What uploads have queued for the exit's data socket.
    let queued = |bytes| super::QueuedBytes::for_test(vec![0; bytes], &budget);
    let mut ahead = queued(BULK_QUEUE_BYTES);
    let piece = vec![9; 32 * 1024];
    let Ok(Ok(super::HttpWrite::Waiting(wait))) =
        submit_http(&mut fixture, piece.clone()).try_recv()
    else {
        panic!("a piece of an upload waits")
    };
    assert!(fixture.old_rx.is_empty());
    assert!(matches!(
        submit_http(&mut fixture, vec![1; 100]).try_recv(),
        Ok(Ok(super::HttpWrite::Accepted))
    ));
    {
        let writable = wait.writable();
        tokio::pin!(writable);
        assert!(futures_util::poll!(writable.as_mut()).is_pending());
        // The socket has written a frame: the upload goes on.
        ahead.release();
        assert!(futures_util::poll!(writable.as_mut()).is_ready());
    }
    assert!(matches!(
        submit_http(&mut fixture, wait.body).try_recv(),
        Ok(Ok(super::HttpWrite::Accepted))
    ));
    let sizes: Vec<_> = drain_data(&mut fixture.old_rx)
        .into_iter()
        .map(|item| match item {
            Observed::Frame(frame) => frame.payload.len(),
            _ => panic!("only frames"),
        })
        .collect();
    assert_eq!(sizes, [100, piece.len()]);

    // Waiting is never a reason to refuse: with much waiting already, the
    // piece is queued as it always was.
    let _ahead = queued(BULK_QUEUE_BYTES);
    let limit = budget.data_limit().min(4 * 1024 * 1024);
    budget
        .usage
        .waiting_http_bytes
        .store(limit / 2, std::sync::atomic::Ordering::Release);
    assert!(matches!(
        submit_http(&mut fixture, piece).try_recv(),
        Ok(Ok(super::HttpWrite::Accepted))
    ));
}

#[tokio::test]
async fn http_budget_wait_rechecks_expiry_before_dispatch() {
    let mut fixture = FreezeFixture::new("http-budget-expiry", false);
    let _watchers = attach_http(&mut fixture);
    let budget = fixture.session().queue_budget.clone();
    let held = budget.data_limit() - budget.used();
    assert!(budget.reserve_data(held));
    let Ok(Ok(super::HttpWrite::Waiting(wait))) = submit_http(&mut fixture, vec![1; 64]).try_recv()
    else {
        panic!("expected pressure before expiry")
    };
    fixture
        .actor
        .session_mut(&fixture.key)
        .unwrap()
        .streams
        .get_mut(&STREAM_ID)
        .unwrap()
        .consumer_expires_at = Utc::now() - Duration::seconds(1);
    budget.release(held);
    assert!(wait.writable().await);
    assert!(matches!(
        submit_http(&mut fixture, wait.body).try_recv(),
        Ok(Err(EchoOutcome::Failure {
            code: "AUTHORIZATION_EXPIRED",
            execution: "not_dispatched"
        }))
    ));
    assert_eq!(fixture.relay_last_emitted(), 0);
    assert!(fixture.old_rx.is_empty());
}

#[tokio::test]
async fn http_budget_wait_keeps_a_parked_head_charged_ahead_of_fin() {
    let mut fixture = FreezeFixture::new("http-budget-fifo", false);
    let _watchers = attach_http(&mut fixture);
    let key = fixture.key.clone();
    let budget = fixture.session().queue_budget.clone();
    let tx = fixture.session().data_tx().unwrap().clone();
    while tx.try_send(DataOutbound::Close).is_ok() {}
    let mut rx = submit_http(&mut fixture, vec![2; 128]);
    assert!(
        fixture
            .actor
            .finish_http_stream(&key, STREAM_ID, OPERATION_ID)
    );
    let _ = drain_data(&mut fixture.old_rx);
    let held = budget.data_limit() - budget.used();
    assert!(budget.reserve_data(held));
    fixture.actor.retry_writer_held_http();
    assert!(matches!(
        rx.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert_eq!(fixture.stream().pending_record_bytes, 128);
    assert_eq!(fixture.stream().pending_terminal, Some(Terminal::Fin));
    assert_eq!(budget.used(), budget.data_limit());
    assert!(fixture.old_rx.is_empty());
    budget.release(held);
    fixture.actor.retry_writer_held_http();
    assert!(matches!(rx.try_recv(), Ok(Ok(super::HttpWrite::Accepted))));
    let generation = fixture.attempt.old_generation;
    assert_eq!(
        sequenced(&drain_data(&mut fixture.old_rx)),
        vec![
            (FrameKind::Data, 1, generation),
            (FrameKind::Fin, 2, generation),
        ]
    );
    assert!(fixture.actor.http_maintenance.writer_held.is_empty());
}

/// Gate-4 review item 1: the post-command HTTP maintenance must not visit
/// every device's streams for every command.  Per-frame commands name their
/// session, and a session's streams are visited only when its writer-freeze
/// state actually changes.
#[tokio::test]
async fn http_freeze_is_republished_only_on_its_own_sessions_transition() {
    use super::HttpMaintenanceScope;
    let mut fixture = FreezeFixture::new("http-maintenance", false);
    let watchers = attach_http(&mut fixture);
    let scope = fixture.key.scope();
    let unrelated = super::DeviceScope::new(Uuid::from_u128(9_001), Uuid::from_u128(9_002));

    let inbound = super::Command::InboundData {
        carrier: fixture.old_carrier.clone().into(),
        prepared: super::prepare_carrier_data([]),
    };
    assert_eq!(
        inbound.http_maintenance_scope(),
        HttpMaintenanceScope::Session(scope.clone()),
        "a data frame names its own session"
    );

    for _ in 0..16 {
        fixture
            .actor
            .after_command_http_maintenance(HttpMaintenanceScope::Session(scope.clone()))
            .await;
        fixture
            .actor
            .after_command_http_maintenance(HttpMaintenanceScope::All)
            .await;
    }
    assert_eq!(
        fixture.actor.http_maintenance.freeze_stream_scans, 0,
        "no stream is visited while the freeze state is unchanged"
    );
    assert!(!watchers.freeze.is_paused());

    fixture.quiesce();
    fixture
        .actor
        .after_command_http_maintenance(HttpMaintenanceScope::Session(unrelated))
        .await;
    assert_eq!(fixture.actor.http_maintenance.freeze_stream_scans, 0);
    assert!(
        !watchers.freeze.is_paused(),
        "another session's command does not touch this session"
    );

    fixture
        .actor
        .after_command_http_maintenance(HttpMaintenanceScope::Session(scope.clone()))
        .await;
    assert!(
        watchers.freeze.is_paused(),
        "the freeze transition is published"
    );
    for _ in 0..16 {
        fixture
            .actor
            .after_command_http_maintenance(HttpMaintenanceScope::Session(scope.clone()))
            .await;
        fixture
            .actor
            .after_command_http_maintenance(HttpMaintenanceScope::All)
            .await;
    }
    assert_eq!(
        fixture.actor.http_maintenance.freeze_stream_scans, 1,
        "exactly one visit for exactly one transition"
    );
}

#[tokio::test]
async fn tick_updates_http_freeze_once_without_a_post_command_fleet_pass() {
    let mut fixture = FreezeFixture::new("http-maintenance-tick", false);
    let watchers = attach_http(&mut fixture);
    assert!(!watchers.freeze.is_paused());

    fixture.quiesce();
    fixture.actor.tick().await;
    assert!(watchers.freeze.is_paused());
    assert_eq!(fixture.actor.http_maintenance.freeze_stream_scans, 1);
    fixture.actor.tick().await;
    assert!(watchers.freeze.is_paused());
    assert_eq!(fixture.actor.http_maintenance.freeze_stream_scans, 1);
}

/// Capture why an out-of-band CANCEL failed before the session is
/// removed and the writer releases its reservations.
#[tokio::test]
async fn refused_http_cancel_records_the_cause_and_fences_the_session() {
    for (cause, expected) in [
        (super::QueueRefusal::Budget, [0, 1, 0, 0]),
        (super::QueueRefusal::Full, [0, 0, 1, 0]),
        (super::QueueRefusal::Closed, [0, 0, 0, 1]),
    ] {
        let mut fixture = FreezeFixture::new("http-cancel-refused", false);
        let _watchers = attach_http(&mut fixture);
        let key = fixture.key.clone();
        let tx = fixture.session().data_tx().unwrap().clone();
        while tx.try_send(super::DataOutbound::Close).is_ok() {}
        let budget = fixture.session().queue_budget.clone();
        let remaining = budget.limit() - budget.used();
        match cause {
            super::QueueRefusal::Budget => assert!(budget.reserve_control(remaining)),
            super::QueueRefusal::Full => {
                while fixture
                    .session()
                    .control_tx
                    .try_send(ControlOutbound::Close)
                    .is_ok()
                {}
            }
            super::QueueRefusal::Closed => fixture.control_rx.close(),
        }
        let outcome = fixture.actor.reset_http_stream(
            &key,
            STREAM_ID,
            OPERATION_ID,
            tunnel_protocol::reset_reason::CANCELLED,
        );
        assert!(outcome.accepted);
        if cause == super::QueueRefusal::Budget {
            budget.release(remaining);
        }
        assert!(fixture.stream().http.as_ref().unwrap().cancel_needed());
        assert_eq!(
            fixture.actor.snapshot().http_cancel_refusals,
            expected,
            "{cause:?}"
        );
        fixture
            .actor
            .after_command_http_maintenance(super::HttpMaintenanceScope::Session(key.scope()))
            .await;
        assert!(!fixture.session_alive());
        assert_eq!(
            fixture
                .actor
                .session_terminal_events
                .back()
                .map(|event| event.reason),
            Some(super::CANCEL_UNDELIVERABLE)
        );
        assert_eq!(fixture.actor.snapshot().http_cancel_refusals, expected);
    }
}

/// Gate-4 review item 4: a RESET the writer queue refuses outside a freeze
/// is kept for an ordered retry, and the device learns of the cancellation
/// out of band meanwhile.
#[tokio::test]
async fn refused_http_reset_is_retried_in_order_and_cancels_out_of_band() {
    let mut fixture = FreezeFixture::new("http-reset-refused", false);
    let _watchers = attach_http(&mut fixture);
    let data_tx = fixture
        .session()
        .data_tx()
        .cloned()
        .expect("fixture data writer");
    while data_tx.try_send(super::DataOutbound::Close).is_ok() {}
    let outcome = fixture.actor.reset_http_stream(
        &fixture.key,
        STREAM_ID,
        OPERATION_ID,
        tunnel_protocol::reset_reason::CANCELLED,
    );
    assert!(outcome.accepted);
    assert_eq!(
        fixture.stream().pending_terminal,
        Some(Terminal::Reset(tunnel_protocol::reset_reason::CANCELLED)),
        "the refused RESET stays pending"
    );
    assert!(fixture.stream().terminal_fin_failure);
    assert!(fixture.session().terminal_fin_failure_deadline.is_armed());
    assert!(
        fixture
            .drain_control()
            .iter()
            .any(|message| matches!(message, ControlMessage::Cancel(cancel) if cancel.stream_id == STREAM_ID)),
        "the device is cancelled out of band"
    );
    assert!(!fixture.stream().http.as_ref().unwrap().cancel_needed());
    assert_eq!(fixture.actor.snapshot().http_cancel_refusals, [0; 4]);

    // The writer drains; the next tick retries the RESET in order.
    let _ = drain_data(&mut fixture.old_rx);
    fixture.actor.retry_failed_terminals(&fixture.key);
    assert_eq!(
        sequenced(&drain_data(&mut fixture.old_rx)),
        vec![(FrameKind::Reset, 1, fixture.attempt.old_generation)]
    );
    assert!(fixture.stream().pending_terminal.is_none());
    assert!(!fixture.stream().terminal_fin_failure);
    assert!(fixture.session().terminal_fin_failure_deadline.is_idle());
}

/// M6-C151: a FIN that a momentarily full writer queue refuses is kept for
/// the ordered retry, like a refused RESET, so the burst that filled the
/// queue is survived instead of ending the device session.
///
/// Measured on hosted `ubuntu-latest` (m6-soak load, 32 MCP workers): the
/// relay's 128-slot data channel was full for a moment, `finish_http_stream`
/// marked the FIN failed with nothing pending, the tick had nothing to retry,
/// and 5 s later the session closed `TERMINAL_FIN_TIMEOUT` with the queue
/// empty -- every consumer of the device then saw `DEVICE_OFFLINE`.
#[tokio::test]
async fn m6c151_refused_http_fin_is_retried_and_the_session_survives() {
    let mut fixture = FreezeFixture::new("http-fin-refused", false);
    let _watchers = attach_http(&mut fixture);
    let key = fixture.key.clone();
    let generation = fixture.attempt.old_generation;
    let data_tx = fixture
        .session()
        .data_tx()
        .cloned()
        .expect("fixture data writer");
    while data_tx.try_send(super::DataOutbound::Close).is_ok() {}
    assert!(
        !fixture
            .actor
            .finish_http_stream(&key, STREAM_ID, OPERATION_ID),
        "the full writer queue refuses the FIN"
    );
    assert_eq!(
        fixture.stream().pending_terminal,
        Some(Terminal::Fin),
        "the refused FIN stays pending for the ordered retry"
    );
    assert!(fixture.stream().terminal_fin_failure);
    assert!(fixture.session().terminal_fin_failure_deadline.is_armed());

    // The writer drains; the tick's retry publishes the FIN in order.
    // (The retry is the tick's `retry_failed_terminals` step, called on its
    // own because this fixture's tick would also start its prepared QUIESCE.)
    let _ = drain_data(&mut fixture.old_rx);
    fixture.actor.retry_failed_terminals(&key);
    assert!(fixture.session_alive());
    assert_eq!(
        sequenced(&drain_data(&mut fixture.old_rx)),
        vec![(FrameKind::Fin, 1, generation)],
        "the retry publishes the retained FIN"
    );
    assert!(fixture.stream().pending_terminal.is_none());
    assert!(!fixture.stream().terminal_fin_failure);
    assert!(fixture.session().terminal_fin_failure_deadline.is_idle());

    // The next deadline check therefore has nothing to fail closed on.
    fixture.actor.tick().await;
    assert!(fixture.session_alive());
}

/// ACK and WINDOW_UPDATE queued after the barrier can both vanish with
/// the old transport. The next reply needs replay space as well as credit.
#[tokio::test]
async fn scheduled_commit_reissues_credit_consumed_during_drain() {
    for operation in [
        super::FS_STREAM_OPERATION,
        super::HTTP_FORWARD_STREAM_OPERATION,
    ] {
        for (full, read_before_tick) in [(false, false), (true, false), (true, true)] {
            let mut fixture = FreezeFixture::new("drain-credit", false);
            let _watchers = attach_http_stream(&mut fixture, STREAM_ID, operation);
            let prior = fixture
                .stream()
                .sequence
                .direction(Direction::ConnectorToRelay)
                .receive_credit();
            fixture.quiesce();
            assert!(fixture.complete_barrier().is_empty());
            fixture.connector_frozen(1).await;
            let old = fixture.attempt.old_generation;
            let new = fixture.attempt.new_generation;
            let payload = vec![5; 4096];
            fixture
                .connector_frame(Frame::data(1, old, STREAM_ID, 1, 0, payload.clone()))
                .await;
            let (tx, mut rx) = oneshot::channel();
            fixture
                .actor
                .read_http_stream(&fixture.key, STREAM_ID, OPERATION_ID, tx);
            assert!(matches!(rx.try_recv(), Ok(super::HttpRead::Data(body)) if body == payload));
            let mut expected = prior + payload.len() as u64;
            // The old writer accepted both messages but delivered neither.
            let old_frames = drain_data(&mut fixture.old_rx);
            assert!(old_frames.iter().any(|item| matches!(item,
                Observed::Frame(frame) if frame.kind == FrameKind::Ack && frame.ack == 1
                && frame.stream_id == STREAM_ID && frame.generation == old
            )));
            assert!(fixture.session().owed_acks.is_empty());
            assert!(old_frames.iter().any(|item| matches!(item,
                Observed::Frame(frame) if frame.kind == FrameKind::WindowUpdate
                && frame.stream_id == STREAM_ID && frame.generation == old && frame.window == expected
            )));
            fixture.connector_drained().await;
            let mut before = fixture.retained_cursors();
            let candidate = fixture
                .rotation()
                .candidate
                .as_ref()
                .expect("candidate")
                .tx
                .clone();
            let held = full.then(|| {
                candidate
                    .try_reserve_many(candidate.max_capacity())
                    .expect("unused candidate")
            });
            fixture.connector_committed().await;
            assert_eq!(fixture.stream().credit_reissue_pending, full);
            assert_eq!(fixture.session().owed_acks.contains_key(&STREAM_ID), full);
            drop(held);
            if read_before_tick {
                // Another read can get there first. Its newer limit also
                // covers the lost one, with no follow-up update due.
                fixture
                    .actor
                    .inbound_data(
                        fixture.candidate_carrier.clone(),
                        Frame::data(1, new, STREAM_ID, 2, 0, payload.clone())
                            .encode()
                            .unwrap(),
                    )
                    .await;
                let acks = drain_data(&mut fixture.candidate_rx);
                assert!(acks.iter().all(|item| matches!(item,
                    Observed::Frame(frame) if frame.kind == FrameKind::Ack
                    && frame.stream_id == STREAM_ID && frame.generation == new
                )));
                assert!(matches!(acks.last(), Some(Observed::Frame(frame)) if frame.ack == 2));
                let (tx, mut rx) = oneshot::channel();
                fixture
                    .actor
                    .read_http_stream(&fixture.key, STREAM_ID, OPERATION_ID, tx);
                assert!(
                    matches!(rx.try_recv(), Ok(super::HttpRead::Data(body)) if body == payload)
                );
                expected += payload.len() as u64;
                before = fixture.retained_cursors();
            } else if full {
                assert!(fixture.candidate_rx.is_empty());
                fixture.actor.tick().await;
            }
            assert!(!fixture.stream().credit_reissue_pending);
            assert!(fixture.session().owed_acks.is_empty());
            assert!(fixture.session().flow_control_owed_deadline.is_idle());
            let frames = drain_data(&mut fixture.candidate_rx);
            // Both controls are cumulative. The tick can queue them in
            // the opposite order from activation.
            assert_eq!(frames.len(), if read_before_tick { 1 } else { 2 });
            if !read_before_tick {
                assert!(
                    frames
                        .iter()
                        .any(|item| matches!(item, Observed::Frame(frame)
                    if frame.kind == FrameKind::Ack && frame.ack == 1
                    && frame.generation == new && frame.stream_id == STREAM_ID))
                );
            }
            assert!(
                frames
                    .iter()
                    .any(|item| matches!(item, Observed::Frame(frame)
                if frame.kind == FrameKind::WindowUpdate && frame.window == expected
                && frame.generation == new && frame.stream_id == STREAM_ID))
            );
            assert_eq!(
                fixture.retained_cursors(),
                before,
                "reissue never adds credit or sequences"
            );
            fixture.actor.tick().await;
            assert!(fixture.candidate_rx.is_empty());
        }
    }
}

#[tokio::test]
async fn credit_update_needs_a_slot_and_a_valid_sequence_before_commit() {
    let (tx, mut rx) = mpsc::channel(1);
    let budget = super::QueueBudget::with_control_reserve(
        tunnel_protocol::HEADER_LEN,
        tunnel_protocol::HEADER_LEN,
    );
    let mut state = StreamState::new(STREAM_ID, 1024).unwrap();
    let before = state.snapshot();
    let update = Frame::window_update(1, 1, STREAM_ID, 2048);
    tx.try_send(DataOutbound::Close).unwrap();
    assert!(!super::queue_sequence_update(
        &tx,
        &budget,
        &mut state,
        update.clone(),
        true
    ));
    assert_eq!(state.snapshot(), before);
    assert_eq!(budget.used(), 0);
    assert!(matches!(rx.try_recv(), Ok(DataOutbound::Close)));
    let wrong = Frame::window_update(1, 1, STREAM_ID + 1, 4096);
    assert!(!super::queue_sequence_update(
        &tx, &budget, &mut state, wrong, true
    ));
    assert_eq!(state.snapshot(), before);
    assert_eq!(tx.capacity(), 1);
    assert_eq!(budget.used(), 0);
    assert!(super::queue_sequence_update(
        &tx,
        &budget,
        &mut state,
        update.clone(),
        true
    ));
    assert_eq!(
        state
            .direction(Direction::ConnectorToRelay)
            .receive_credit(),
        2048
    );
    assert_eq!(budget.used(), tunnel_protocol::HEADER_LEN);
    assert!(matches!(drain_data(&mut rx).as_slice(), [Observed::Frame(sent)] if *sent == update));
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn http_single_frame_commit_reserves_both_charges_and_rolls_back_refusals() {
    use super::http_stream::{HttpQueueError, enqueue_http_chunk};

    let mut fixture = FreezeFixture::new("http-single-commit", false);
    let _watchers = attach_http(&mut fixture);
    let epoch = fixture.key.epoch;
    let generation = fixture.attempt.old_generation;
    let stream = fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .unwrap()
        .streams
        .get_mut(&STREAM_ID)
        .unwrap();
    let payload = tunnel_protocol::MAX_PAYLOAD_LEN;
    let total = 2 * payload + tunnel_protocol::HEADER_LEN;
    let before = stream.sequence.snapshot();
    let original = stream.budget_bytes;
    let (tx, mut rx) = mpsc::channel(1);
    let short = super::QueueBudget::with_control_reserve(total - 1, 0);
    assert!(matches!(
        enqueue_http_chunk(stream, epoch, generation, &tx, &short, vec![5; payload]),
        Err(HttpQueueError::Refused("RESOURCE_EXHAUSTED"))
    ));
    assert_eq!(short.used(), 0);
    assert_eq!(tx.capacity(), 1);
    let budget = super::QueueBudget::with_control_reserve(total, 0);
    tx.try_send(DataOutbound::Close).unwrap();
    let body = vec![7; payload];
    let ptr = body.as_ptr();
    let Err(HttpQueueError::WriterFull(body)) =
        enqueue_http_chunk(stream, epoch, generation, &tx, &budget, body)
    else {
        panic!("writer pressure must return the unsequenced payload")
    };
    assert_eq!(body.as_ptr(), ptr);
    assert_eq!(budget.used(), 0);
    assert_eq!(stream.budget_bytes, original);
    assert_eq!(stream.sequence.snapshot(), before);
    assert!(matches!(rx.try_recv(), Ok(DataOutbound::Close)));
    assert!(enqueue_http_chunk(stream, epoch, generation, &tx, &budget, body).is_ok());
    assert_eq!(budget.used(), total);
    assert_eq!(stream.budget_bytes, original + payload);
    let frames = drain_data(&mut rx);
    let [Observed::Frame(frame)] = frames.as_slice() else {
        panic!("expected one DATA frame")
    };
    assert_eq!(frame.sequence, 1);
    assert_eq!(frame.payload, vec![7; payload]);
    assert_eq!(budget.used(), payload);
    assert_eq!(
        stream
            .sequence
            .retained_replay(Direction::RelayToConnector, 1, 1)
            .unwrap(),
        vec![frame.clone()]
    );
    let committed = stream.sequence.snapshot();
    drop(rx);
    assert!(matches!(
        enqueue_http_chunk(stream, epoch, generation, &tx, &budget, vec![1]),
        Err(HttpQueueError::WriterClosed(body)) if body == [1]
    ));
    assert_eq!(budget.used(), payload);
    assert_eq!(stream.sequence.snapshot(), committed);
}

/// M6-C190: an HTTP DATA chunk that a momentarily full writer queue refuses
/// parks at the head of the stream's FIFO instead of failing the write, and
/// is sequenced in order -- with the chunk queued behind it and the FIN
/// deferred behind both -- once the writer drains.
///
/// Measured on hosted `ubuntu-latest` (m6-soak load, 32 -- 128 MCP workers
/// over 8 sessions) and reproduced locally: the relay's 128-slot data channel
/// filled for a moment during a burst of new exchanges, the write failed
/// `REVERSE_CHANNEL_UNAVAILABLE`, the ingress's outbound pump ended without
/// telling the device, and the device waited out its 10 s first-HEAD or
/// record budget, or its 30 s operation deadline, so the consumer got
/// `HTTP_DEADLINE_EXCEEDED` after 10 -- 30 s, some of them `dispatched`.
#[tokio::test]
async fn m6c190_http_data_refused_by_a_full_writer_parks_and_is_sequenced_in_order() {
    let mut fixture = FreezeFixture::new("http-data-writer-full", false);
    let _watchers = attach_http(&mut fixture);
    let key = fixture.key.clone();
    let generation = fixture.attempt.old_generation;
    let data_tx = fixture
        .session()
        .data_tx()
        .cloned()
        .expect("fixture data writer");
    while data_tx.try_send(super::DataOutbound::Close).is_ok() {}

    let (head_tx, mut head) = oneshot::channel();
    fixture.actor.write_echo_stream(
        key.clone(),
        STREAM_ID,
        OPERATION_ID.to_owned(),
        b"synthetic-head".to_vec(),
        head_tx,
    );
    assert!(
        matches!(head.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
        "a chunk the full writer refuses is parked, not failed"
    );
    let (body_tx, mut body) = oneshot::channel();
    fixture.actor.write_echo_stream(
        key.clone(),
        STREAM_ID,
        OPERATION_ID.to_owned(),
        b"synthetic-body".to_vec(),
        body_tx,
    );
    assert!(matches!(
        body.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    assert!(
        fixture
            .actor
            .finish_http_stream(&key, STREAM_ID, OPERATION_ID),
        "the FIN is accepted behind the parked chunks"
    );
    assert_eq!(fixture.stream().pending_records.len(), 2);
    assert_eq!(fixture.stream().pending_terminal, Some(Terminal::Fin));

    // A retry while the writer is still full keeps both parked, in order,
    // without spinning -- whether it comes after a command or from a
    // WINDOW_UPDATE, which retries the stream's held records directly.
    fixture.actor.retry_writer_held_http();
    fixture
        .actor
        .inbound_data(
            fixture.old_carrier.clone(),
            Frame::window_update(key.epoch, generation, STREAM_ID, 1 << 20)
                .encode()
                .expect("window update encodes"),
        )
        .await;
    assert_eq!(fixture.stream().pending_records.len(), 2);
    let snapshot = fixture.actor.snapshot();
    assert_eq!(
        snapshot.http_writer_parks, 1,
        "one chunk parked; the queued-behind chunk and the retry are not parks"
    );
    assert_eq!(
        snapshot.http_writer_reparks, 0,
        "the retry checks the writer's room before popping, so it re-parks nothing"
    );
    assert!(
        fixture
            .actor
            .http_maintenance
            .is_writer_held(&key, STREAM_ID),
        "the stream is still tracked for the next retry"
    );
    assert!(matches!(
        head.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    // The writer drains; the next command's retry sequences everything in
    // order.
    let _ = drain_data(&mut fixture.old_rx);
    fixture.actor.retry_writer_held_http();
    assert!(
        matches!(head.try_recv(), Ok(Ok(_))),
        "the head chunk was sequenced"
    );
    assert!(
        matches!(body.try_recv(), Ok(Ok(_))),
        "the body chunk was sequenced"
    );
    assert_eq!(
        sequenced(&drain_data(&mut fixture.old_rx)),
        vec![
            (FrameKind::Data, 1, generation),
            (FrameKind::Data, 2, generation),
            (FrameKind::Fin, 3, generation),
        ]
    );
    assert!(fixture.stream().pending_records.is_empty());
    assert!(fixture.stream().pending_terminal.is_none());
    assert!(
        fixture.actor.http_maintenance.writer_held.is_empty(),
        "a sequenced stream is no longer tracked"
    );
    assert_eq!(fixture.actor.snapshot().http_writer_reparks, 0);
    assert!(fixture.session_alive());
}

/// MPATH-06: an echo record waits for a momentarily full writer as an HTTP
/// chunk does, and a later record and the FIN wait behind it.  It used to be
/// refused `REVERSE_CHANNEL_UNAVAILABLE`, which closed the consumer's stream.
#[tokio::test]
async fn mpath06_an_echo_record_waits_for_a_full_writer_and_keeps_its_order() {
    for closed in [false, true] {
        let mut fixture = FreezeFixture::new("echo-writer-full", false);
        let key = fixture.key.clone();
        let generation = fixture.attempt.old_generation;
        let data_tx = fixture
            .session()
            .data_tx()
            .cloned()
            .expect("fixture data writer");
        while data_tx.try_send(super::DataOutbound::Close).is_ok() {}
        if closed {
            fixture.old_rx.close();
        }
        let mut replies = Vec::new();
        for body in [b"first".to_vec(), b"second".to_vec()] {
            let (tx, rx) = oneshot::channel();
            fixture.actor.write_echo_stream(
                key.clone(),
                STREAM_ID,
                OPERATION_ID.to_owned(),
                body,
                tx,
            );
            replies.push(rx);
        }
        if closed {
            // A carrier that is gone still refuses at once.
            for mut reply in replies {
                assert!(matches!(
                    reply.try_recv(),
                    Ok(Err(super::EchoOutcome::Failure {
                        code: "REVERSE_CHANNEL_UNAVAILABLE",
                        execution: "not_dispatched",
                    }))
                ));
            }
            assert!(fixture.stream().pending_records.is_empty());
            continue;
        }
        for reply in &mut replies {
            assert!(matches!(
                reply.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
        }
        assert_eq!(fixture.stream().pending_records.len(), 2);
        fixture.actor.retry_writer_held_http();
        assert_eq!(fixture.stream().pending_records.len(), 2, "still full");
        assert!(
            fixture
                .actor
                .http_maintenance
                .is_writer_held(&key, STREAM_ID)
        );

        let _ = drain_data(&mut fixture.old_rx);
        fixture.actor.retry_writer_held_http();
        assert_eq!(
            sequenced(&drain_data(&mut fixture.old_rx)),
            vec![
                (FrameKind::Data, 1, generation),
                (FrameKind::Data, 2, generation),
            ]
        );
        assert!(fixture.stream().pending_records.is_empty());
        assert_eq!(fixture.stream().response_records.len(), 2);
        assert!(fixture.actor.http_maintenance.writer_held.is_empty());
        assert!(fixture.session_alive());
    }
}

/// M6-C190 review: a parked chunk must not take the slot an owed ACK needs.
/// On a writer that drains one slot at a time, the owed ACK goes first, so
/// the session's owed-ACK fence (`OWNER_FORGET_FAILURE_TIMEOUT`, 5 s) is
/// disarmed although the writer never has room for both at once.
#[tokio::test]
async fn m6c190_an_owed_ack_is_sent_before_a_parked_chunk_on_a_slow_writer() {
    let mut fixture = FreezeFixture::new("http-parked-owed-ack", false);
    let _watchers = attach_http(&mut fixture);
    let key = fixture.key.clone();
    let generation = fixture.attempt.old_generation;
    let data_tx = fixture
        .session()
        .data_tx()
        .cloned()
        .expect("fixture data writer");
    while data_tx.try_send(super::DataOutbound::Close).is_ok() {}
    let (head_tx, mut head) = oneshot::channel();
    fixture.actor.write_echo_stream(
        key.clone(),
        STREAM_ID,
        OPERATION_ID.to_owned(),
        b"synthetic-head".to_vec(),
        head_tx,
    );
    {
        let session = fixture
            .actor
            .sessions
            .get_mut(&key.scope())
            .expect("fixture session");
        session.owed_acks.insert(
            STREAM_ID,
            super::OwedAck {
                tx: data_tx.clone(),
                generation,
                sequence: 1,
            },
        );
        session
            .flow_control_owed_deadline
            .set(Some(Instant::now() + super::OWNER_FORGET_FAILURE_TIMEOUT));
    }

    // One slot frees: the owed ACK takes it and the fence is disarmed.
    let _ = fixture.old_rx.try_recv().expect("one queued item");
    fixture.actor.retry_writer_held_http();
    assert!(
        fixture.session().owed_acks.is_empty(),
        "the owed ACK is sent first"
    );
    assert!(fixture.session().flow_control_owed_deadline.is_idle());
    assert!(
        matches!(head.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
        "the parked chunk waits for the next free slot"
    );

    // The next slot is the chunk's.
    let _ = fixture.old_rx.try_recv().expect("one queued item");
    fixture.actor.retry_writer_held_http();
    assert!(matches!(head.try_recv(), Ok(Ok(_))));
    assert!(fixture.session_alive());
}

/// M6-C191: an HTTP chunk parked for send credit before the owner's FIN is
/// still sequenced ahead of that FIN once credit arrives.  Before this the
/// retry found the stream locally finished and refused the parked chunk as
/// `STREAM_NOT_FOUND`, so the device received a FIN after a truncated
/// request.
#[tokio::test]
async fn m6c191_a_credit_parked_chunk_is_sequenced_before_the_owners_fin() {
    let mut fixture = FreezeFixture::new("http-credit-then-fin", false);
    let _watchers = attach_http(&mut fixture);
    let key = fixture.key.clone();
    let epoch = key.epoch;
    let generation = fixture.attempt.old_generation;
    let chunk = vec![b's'; super::wire::MAX_BODY_BYTES];
    let mut waiters = Vec::new();
    // Write until the initial window is spent and one chunk parks.
    while !fixture.stream().credit_held {
        assert!(waiters.len() < 64, "the window must run out");
        let (tx, rx) = oneshot::channel();
        fixture.actor.write_echo_stream(
            key.clone(),
            STREAM_ID,
            OPERATION_ID.to_owned(),
            chunk.clone(),
            tx,
        );
        waiters.push(rx);
    }
    let mut parked = waiters.pop().expect("the parked chunk's waiter");
    for mut sent in waiters {
        assert!(matches!(sent.try_recv(), Ok(Ok(_))));
    }
    let before = sequenced(&drain_data(&mut fixture.old_rx)).len() as u64;
    assert!(
        fixture
            .actor
            .finish_http_stream(&key, STREAM_ID, OPERATION_ID),
        "the FIN waits behind the parked chunk"
    );
    assert!(matches!(
        parked.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    fixture
        .actor
        .inbound_data(
            fixture.old_carrier.clone(),
            Frame::window_update(epoch, generation, STREAM_ID, 1 << 20)
                .encode()
                .expect("window update encodes"),
        )
        .await;
    assert!(
        matches!(parked.try_recv(), Ok(Ok(_))),
        "the parked chunk is sequenced, not refused, after the FIN was requested"
    );
    assert_eq!(
        sequenced(&drain_data(&mut fixture.old_rx)),
        vec![
            (FrameKind::Data, before + 1, generation),
            (FrameKind::Fin, before + 2, generation),
        ]
    );
    assert!(fixture.session_alive());
}

/// M6-C151, the other half: a FIN the writer keeps refusing for the whole
/// failure window still fails the session closed.  The retry narrows the
/// fence to a writer that is really stuck; it does not remove it.
#[tokio::test]
async fn m6c151_a_fin_refused_for_the_whole_window_still_fails_closed() {
    let mut fixture = FreezeFixture::new("http-fin-stuck", false);
    let _watchers = attach_http(&mut fixture);
    let key = fixture.key.clone();
    let data_tx = fixture
        .session()
        .data_tx()
        .cloned()
        .expect("fixture data writer");
    while data_tx.try_send(super::DataOutbound::Close).is_ok() {}
    assert!(
        !fixture
            .actor
            .finish_http_stream(&key, STREAM_ID, OPERATION_ID)
    );
    fixture.actor.tick().await;
    assert!(fixture.session_alive(), "inside the window the FIN waits");
    assert_eq!(fixture.stream().pending_terminal, Some(Terminal::Fin));
    if let Some(session) = fixture.actor.sessions.get_mut(&key.scope()) {
        session
            .terminal_fin_failure_deadline
            .set(Some(Instant::now()));
    }
    fixture.actor.tick().await;
    assert!(!fixture.session_alive());
    assert_eq!(
        fixture
            .actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some("TERMINAL_FIN_TIMEOUT")
    );
}

/// M6-C151: the relay's reply to a connector terminal, refused by a full
/// writer queue, is retained and retried by the tick the same way.
#[tokio::test]
async fn m6c151_refused_peer_terminal_reply_is_retried_by_the_tick() {
    let mut fixture = FreezeFixture::new("peer-reply-refused", false);
    let key = fixture.key.clone();
    let generation = fixture.attempt.old_generation;
    let data_tx = fixture
        .session()
        .data_tx()
        .cloned()
        .expect("fixture data writer");
    while data_tx.try_send(super::DataOutbound::Close).is_ok() {}
    assert!(
        !fixture
            .actor
            .queue_peer_terminal_reply(&key, STREAM_ID, Terminal::Fin)
    );
    assert_eq!(fixture.stream().pending_terminal, Some(Terminal::Fin));
    assert!(fixture.session().terminal_fin_failure_deadline.is_armed());
    let _ = drain_data(&mut fixture.old_rx);
    fixture.actor.retry_failed_terminals(&key);
    assert_eq!(
        sequenced(&drain_data(&mut fixture.old_rx)),
        vec![(FrameKind::Fin, 1, generation)]
    );
    assert!(fixture.session().terminal_fin_failure_deadline.is_idle());
    fixture.actor.tick().await;
    assert!(fixture.session_alive());
}

/// Review item 9: an HTTP stream whose RESET is still deferred behind a
/// freeze defers its owner-stream record to reclamation; a session that ends
/// first must still record it, exactly once.
#[tokio::test]
async fn session_teardown_records_an_http_stream_with_a_deferred_terminal() {
    let mut fixture = FreezeFixture::new("http-teardown-record", false);
    let _watchers = attach_http(&mut fixture);
    fixture.quiesce();
    assert!(
        fixture
            .actor
            .close_echo_stream(&fixture.key, STREAM_ID, OPERATION_ID)
    );
    assert!(fixture.stream().pending_terminal.is_some());
    let recorded = |fixture: &FreezeFixture| {
        fixture
            .actor
            .http_forward_diagnostics
            .snapshot(&fixture.actor.http_owner_records)
            .owner_streams
            .iter()
            .filter(|record| record.stream_id == STREAM_ID)
            .cloned()
            .collect::<Vec<_>>()
    };
    assert!(recorded(&fixture).is_empty(), "deferred to reclamation");

    let key = fixture.key.clone();
    fixture.actor.close_session(&key, "TEST_TEARDOWN").await;
    let records = recorded(&fixture);
    assert_eq!(records.len(), 1, "recorded exactly once at teardown");
    assert!(records[0].reset_deferred_by_freeze);
    assert_eq!(records[0].release, "reset");
}

// ---------------------------------------------------------------------------
// M4-35: which teardowns may be reported to a filesystem consumer as "the
// backend went away".
//
// A connector that stops closes both of its sockets, and which loss the relay
// notices first is a race the relay does not control.  Control first is
// `CONTROL_CLOSED`; data first is a frame that fails to queue, which tears the
// session down as `REVERSE_CHANNEL_UNAVAILABLE`.  Both are the same event and
// must reach the consumer as the same close code — a codeless close roughly a
// quarter of the time was gate 9's intermittent failure.
//
// The dangerous half is the second, because `REVERSE_CHANNEL_UNAVAILABLE` is
// *also* how a queue budget refusal arrives: the relay declining to buffer
// more while the device is perfectly healthy.  Reporting that as 1012 is
// exactly the defect M4-28's narrowing removed.  So these cases pin the
// discrimination rather than the reason string — the last two are the ones
// that go red if a later change widens the gate back to the string, or
// loosens it to the bare fact of a dead carrier.
// ---------------------------------------------------------------------------

/// The event gate 9 measures, reached through the control socket.
#[tokio::test]
async fn a_closed_control_session_publishes_the_device_gone_cause() {
    let mut fixture = FreezeFixture::new("teardown-control-closed", false);
    let watchers = attach_http(&mut fixture);
    let key = fixture.key.clone();
    fixture.actor.close_session(&key, "CONTROL_CLOSED").await;
    assert_eq!(
        *watchers.terminal.borrow(),
        Some(super::StreamTeardownCause::DeviceGone),
        "the device's control session ended"
    );
}

/// The same event, reached through the data socket instead: the carrier's
/// receiver is gone, so the device's transport is provably not there.
#[tokio::test]
async fn a_dead_data_carrier_publishes_the_device_gone_cause() {
    let mut fixture = FreezeFixture::new("teardown-carrier-dead", false);
    let watchers = attach_http(&mut fixture);
    // The device's data socket task is finished: its receiver is gone, so the
    // session's sender reports itself closed.
    fixture.old_rx.close();
    let key = fixture.key.clone();
    fixture
        .actor
        .close_session(&key, "REVERSE_CHANNEL_UNAVAILABLE")
        .await;
    assert_eq!(
        *watchers.terminal.borrow(),
        Some(super::StreamTeardownCause::DeviceGone),
        "the device's data carrier ended"
    );
}

/// The refusal that wears the same reason string.  The carrier is alive and
/// the **relay's** queue budget declined the bytes, so no consumer may be told
/// the device is not connected.
#[tokio::test]
async fn a_live_carrier_refusing_a_frame_publishes_no_cause() {
    let mut fixture = FreezeFixture::new("teardown-carrier-live", false);
    let watchers = attach_http(&mut fixture);
    let key = fixture.key.clone();
    fixture
        .actor
        .close_session(&key, "REVERSE_CHANNEL_UNAVAILABLE")
        .await;
    assert_eq!(
        *watchers.terminal.borrow(),
        None,
        "a budget refusal is the relay, not the device"
    );
}

/// A dead carrier is not on its own a licence to report a backend that went
/// away: the relay stopping fences every session, and the device is fine.
#[tokio::test]
async fn a_dead_carrier_under_another_reason_publishes_no_cause() {
    let mut fixture = FreezeFixture::new("teardown-carrier-dead-shutdown", false);
    let watchers = attach_http(&mut fixture);
    fixture.old_rx.close();
    let key = fixture.key.clone();
    fixture.actor.close_session(&key, "SHUTDOWN").await;
    assert_eq!(
        *watchers.terminal.borrow(),
        None,
        "the relay stopped, and the device went nowhere"
    );
}

// ---------------------------------------------------------------------------
// Finite (unary) echo: owner STREAM_FORGET (task row M7-C92) and rotation
// fences (task row M7-C93).  Each test observes only control messages, data
// frames and the relay fence, so the same file runs against the code before
// either fix and goes red there for its own reason.
// ---------------------------------------------------------------------------

/// The relay's unary echo body and its connector reply.
const UNARY_BODY: &[u8] = b"unary-echo-body";
const UNARY_REPLY: &[u8] = b"canary-unary-echo-body";

#[tokio::test]
async fn short_unary_echo_between_samples_restarts_idle_park_window() {
    let mut fixture = FreezeFixture::new("unary-idle-park", false);
    let key = fixture.key.clone();
    super::stream_identity_tests::enable_active_rotation(&mut fixture.actor, &key);
    fixture.actor.options.idle_data_park_seconds = 60;
    let session = fixture.actor.session_mut(&key).unwrap();
    session.streams.clear();
    session.idle_park = super::idle_park::SessionPark::selected(true);

    let idle_start = Instant::now();
    let park_after = StdDuration::from_secs(60);
    let old_deadline = idle_start + park_after;
    fixture.actor.maintain_idle_parks(idle_start);
    fixture
        .actor
        .maintain_idle_parks(old_deadline - StdDuration::from_millis(500));
    assert!(fixture.drain_control().is_empty());

    let (stream_id, _, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.authorize_unary_echo(stream_id);
    let generation = fixture.old_carrier.generation;
    let _ = drain_data(&mut fixture.old_rx);
    fixture
        .connector_echo_response(stream_id, UNARY_REPLY, 1)
        .await;
    assert!(matches!(receiver.try_recv(), Ok(EchoOutcome::Success(body)) if body == UNARY_REPLY));
    fixture
        .connector_frame(Frame::ack(key.epoch, generation, stream_id, 2))
        .await;
    assert_eq!(
        FreezeFixture::stream_forgets(&fixture.drain_control()).len(),
        1
    );
    assert!(fixture.session().pending.is_empty());
    assert!(fixture.session().unary_tombstones.is_empty());

    fixture.actor.maintain_idle_parks(old_deadline);
    assert!(fixture.drain_control().is_empty(), "old idle deadline");
    fixture.actor.maintain_idle_parks(old_deadline + park_after);
    assert!(matches!(
        fixture.drain_control().as_slice(),
        [ControlMessage::DataPark(park)] if park.generation == generation
    ));
}

/// M7-C92: a completed unary echo is released at the connector only by the
/// owner's STREAM_FORGET, and the owner may assert its terminal only once
/// the connector has acknowledged the relay's FIN.  Before M7-C92 no FORGET
/// was ever sent, so the connector's 128-entry OPEN retention filled.
#[tokio::test]
async fn completed_unary_echo_is_forgotten_once_its_fin_is_acknowledged() {
    let mut fixture = FreezeFixture::new("unary-forget", false);
    let (stream_id, operation_id, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.authorize_unary_echo(stream_id);
    let generation = fixture.attempt.old_generation;
    assert_eq!(
        sequenced(&drain_data(&mut fixture.old_rx)),
        vec![
            (FrameKind::Data, 1, generation),
            (FrameKind::Fin, 2, generation)
        ],
        "a unary echo is exactly DATA then FIN"
    );

    // The connector's FIN acknowledges only the relay's DATA.
    fixture
        .connector_echo_response(stream_id, UNARY_REPLY, 1)
        .await;
    match receiver.try_recv() {
        Ok(EchoOutcome::Success(body)) => assert_eq!(body, UNARY_REPLY),
        other => panic!("the consumer must receive the reply, got {other:?}"),
    }
    assert!(
        FreezeFixture::stream_forgets(&fixture.drain_control()).is_empty(),
        "the owner must not forget before the connector acknowledged its FIN"
    );

    fixture
        .connector_frame(Frame::ack(1, generation, stream_id, 2))
        .await;
    let forgets = FreezeFixture::stream_forgets(&fixture.drain_control());
    assert_eq!(forgets.len(), 1, "one FORGET for the completed echo");
    let forget = &forgets[0];
    assert_eq!(forget.stream_id, stream_id);
    assert_eq!(forget.operation_id, operation_id);
    assert_eq!(forget.direction, Direction::RelayToConnector);
    let state = &forget.final_state;
    assert_eq!(
        (
            state.last_emitted,
            state.peer_acked,
            state.sent_bytes,
            state.recv_contiguous,
            state.received_bytes,
            state.replay_floor,
        ),
        (2, 2, UNARY_BODY.len() as u64, 0, 0, None),
        "the proof is the fixed DATA+FIN exchange, fully acknowledged"
    );
    assert!(state.send_terminal.is_some() && state.receive_terminal.is_none());
    assert_eq!(state.send_credit, wire::MAX_ECHO_WINDOW_BYTES as u64);
    assert_eq!(state.receive_credit, wire::MAX_ECHO_WINDOW_BYTES as u64);
    assert!(fixture.session().forgotten_stream_through >= stream_id);

    // A repeated ACK after the FORGET is inert: no second FORGET.
    fixture
        .connector_frame(Frame::ack(1, generation, stream_id, 2))
        .await;
    assert!(FreezeFixture::stream_forgets(&fixture.drain_control()).is_empty());
}

/// M6-C120: the connector's own capacity refusal of a unary echo is a
/// per-request, retryable `RESOURCE_EXHAUSTED` for the consumer, not a
/// `DEVICE_REJECTED`, and the session keeps serving.
#[tokio::test]
async fn m6c120_connector_capacity_refusal_is_a_retryable_capacity_answer() {
    let mut fixture = FreezeFixture::new("unary-capacity", false);
    let (stream_id, operation_id, open_message_id, mut receiver) =
        fixture.admit_unary_echo(UNARY_BODY).await;
    fixture
        .actor
        .inbound_control(
            fixture.key.clone(),
            ControlMessage::Rejected(Rejected::new(
                "connector-capacity",
                open_message_id,
                fixture.key.session_id.clone(),
                fixture.key.epoch,
                stream_id,
                operation_id,
                "RESOURCE_EXHAUSTED",
                "bounded OPEN admission is full",
            )),
        )
        .await;
    assert!(matches!(
        receiver.try_recv(),
        Ok(EchoOutcome::Failure {
            code: "RESOURCE_EXHAUSTED",
            execution: "not_dispatched"
        })
    ));
    // The session is untouched: the next echo is admitted.
    let (next_stream, _, _, _next_receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    assert!(next_stream > stream_id);
}

/// M7-C92: a connector REJECTED for a unary echo OPEN is forgotten with the
/// no-stream proof, and only for the REJECTED answering that OPEN's own
/// message ID.
#[tokio::test]
async fn rejected_unary_echo_open_is_forgotten_with_no_stream_evidence() {
    let mut fixture = FreezeFixture::new("unary-rejected", false);
    let (stream_id, operation_id, open_message_id, mut receiver) =
        fixture.admit_unary_echo(UNARY_BODY).await;
    // A REJECTED naming a different OPEN message ID fails nothing forgettable.
    let (other_stream, other_operation, _, _other_receiver) =
        fixture.admit_unary_echo(UNARY_BODY).await;
    fixture
        .actor
        .inbound_control(
            fixture.key.clone(),
            ControlMessage::Rejected(Rejected::new(
                "connector-rejected-other",
                "some-other-open",
                fixture.key.session_id.clone(),
                fixture.key.epoch,
                other_stream,
                other_operation,
                "EXPORT_DENIED",
                "service is not locally allowlisted",
            )),
        )
        .await;
    assert!(FreezeFixture::stream_forgets(&fixture.drain_control()).is_empty());

    fixture
        .actor
        .inbound_control(
            fixture.key.clone(),
            ControlMessage::Rejected(Rejected::new(
                "connector-rejected",
                open_message_id,
                fixture.key.session_id.clone(),
                fixture.key.epoch,
                stream_id,
                operation_id.clone(),
                "EXPORT_DENIED",
                "service is not locally allowlisted",
            )),
        )
        .await;
    assert!(matches!(
        receiver.try_recv(),
        Ok(EchoOutcome::Failure {
            code: "DEVICE_REJECTED",
            execution: "not_dispatched"
        })
    ));
    let forgets = FreezeFixture::stream_forgets(&fixture.drain_control());
    assert_eq!(forgets.len(), 1);
    assert_eq!(forgets[0].stream_id, stream_id);
    assert_eq!(forgets[0].operation_id, operation_id);
    assert_eq!(
        forgets[0].final_state,
        ResumeDirectionState {
            stream_id,
            ..ResumeDirectionState::default()
        },
        "a refused OPEN has no stream; its proof is the no-stream state"
    );
}

#[tokio::test]
async fn unary_echo_releases_sent_storage_and_adopts_the_first_reply_allocation() {
    let mut fixture = FreezeFixture::new("unary-storage", false);
    let initial = fixture.session().queued_bytes;
    let request = vec![0x51; wire::MAX_BODY_BYTES];
    let (stream_id, operation_id, open_id, mut receiver) = fixture.admit_unary_echo(&request).await;
    let pending = &fixture.session().pending[&stream_id];
    assert_eq!(pending.operation_id, operation_id);
    assert_eq!(pending.forget.open_message_id, open_id);
    assert_eq!(pending.body, request);
    assert_eq!(fixture.session().queued_bytes, initial + request.len());

    fixture.authorize_unary_echo(stream_id);
    let sent = drain_data(&mut fixture.old_rx);
    assert!(
        matches!(sent.as_slice(), [Observed::Frame(data), Observed::Frame(fin)]
        if data.kind == FrameKind::Data && data.payload == request && fin.kind == FrameKind::Fin)
    );
    assert_eq!(fixture.session().pending[&stream_id].body.capacity(), 0);
    assert_eq!(fixture.session().queued_bytes, initial);

    let generation = fixture.attempt.old_generation;
    let wire = Frame::data(1, generation, stream_id, 1, 2, request.clone())
        .encode()
        .unwrap();
    let held = tunnel_protocol::sequence::HeldFrame::decode_owned(wire.into()).unwrap();
    let allocation = held.frame().payload.as_ptr();
    fixture
        .actor
        .inbound_prepared_data(&fixture.old_carrier, Ok(held))
        .await;
    let pending = &fixture.session().pending[&stream_id];
    assert_eq!(pending.response_body.as_ptr(), allocation);
    assert_eq!(pending.response_body, request);
    assert_eq!(fixture.session().queued_bytes, initial + request.len());

    let suffix = vec![0x23; super::MAX_ECHO_RESPONSE_EXTRA_BYTES];
    fixture
        .connector_frame(Frame::data(1, generation, stream_id, 2, 2, suffix.clone()))
        .await;
    let expected = [request, suffix].concat();
    let body = &fixture.session().pending[&stream_id].response_body;
    assert_eq!(body, &expected);
    assert!(body.capacity() < wire::MAX_BODY_BYTES * 2);
    assert_eq!(fixture.session().queued_bytes, initial + expected.len());

    fixture
        .connector_frame(Frame::fin(1, generation, stream_id, 3, 2))
        .await;
    assert_eq!(fixture.session().queued_bytes, initial);
    assert!(matches!(receiver.try_recv(), Ok(EchoOutcome::Success(bytes)) if bytes == expected));
}

/// M7-C93: a unary echo dispatched before QUIESCE has emitted DATA and FIN,
/// so its relay fence is the FIN.  Before M7-C93 it was fenced at the DATA
/// sequence and the connector failed the session with "acknowledgement 2 is
/// above fence 1".
#[tokio::test]
async fn dispatched_unary_echo_is_fenced_at_its_fin() {
    let mut fixture = FreezeFixture::new("unary-fence", false);
    let (stream_id, _, _, _receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.authorize_unary_echo(stream_id);
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 2);
    fixture.quiesce_roster(&[STREAM_ID, stream_id]);
    assert!(fixture.complete_barrier().is_empty());
    assert_eq!(
        fixture.fence_of(stream_id),
        Some(2),
        "the relay fence must name the FIN it already emitted"
    );
}

/// M7-C93 and M7-C92 together: a unary echo that completes after QUIESCE
/// stays in the frozen roster's fence and drain proof, and its FORGET waits
/// for the attempt to release the roster.  Before M7-C93 the completed echo
/// vanished from the fence ("rotation fence rosters differ") and the relay
/// could not freeze.
#[tokio::test]
async fn unary_echo_completing_during_freeze_keeps_the_roster_and_is_forgotten_after() {
    let mut fixture = FreezeFixture::new("unary-freeze-complete", false);
    let (stream_id, operation_id, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.authorize_unary_echo(stream_id);
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 2);
    fixture.quiesce_roster(&[STREAM_ID, stream_id]);

    fixture
        .connector_echo_response(stream_id, UNARY_REPLY, 2)
        .await;
    assert!(matches!(receiver.try_recv(), Ok(EchoOutcome::Success(_))));
    assert!(
        FreezeFixture::stream_forgets(&fixture.drain_control()).is_empty(),
        "STREAM_FORGET is serialized after the attempt, never inside it"
    );

    assert!(fixture.complete_barrier().is_empty());
    assert_eq!(
        fixture
            .relay_fence()
            .entries
            .iter()
            .map(|entry| (entry.stream_id, entry.last_emitted))
            .collect::<Vec<_>>(),
        vec![(STREAM_ID, 0), (stream_id, 2)],
        "the completed echo is still a member of the frozen roster"
    );
    // The relay's own drain proof acknowledges the connector's FIN (2);
    // reaching COMMITTING below requires it to equal the connector fence.
    fixture
        .connector_frozen_streams(&[(STREAM_ID, 0), (stream_id, 2)])
        .await;
    fixture.connector_drained().await;
    fixture.connector_committed().await;
    fixture.retire_old_carrier().await;

    assert!(fixture.actor.flush_owner_stream_forgets(&fixture.key));
    let forgets = FreezeFixture::stream_forgets(&fixture.drain_control());
    assert_eq!(
        forgets
            .iter()
            .map(|forget| (forget.stream_id, forget.operation_id.clone()))
            .collect::<Vec<_>>(),
        vec![(stream_id, operation_id)],
        "the echo is forgotten once the roster is released"
    );
}

/// M7-C93: an authorization result that lands while the writer is frozen
/// must not emit DATA/FIN past the fence.  The echo is fenced at nothing,
/// and it is dispatched on the activated carrier after COMMITTED.
#[tokio::test]
async fn unary_echo_authorized_during_freeze_dispatches_after_commit() {
    let mut fixture = FreezeFixture::new("unary-freeze-authorize", false);
    let (stream_id, _, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.quiesce_roster(&[STREAM_ID, stream_id]);
    fixture.authorize_unary_echo(stream_id);
    assert!(
        fixture.complete_barrier().is_empty(),
        "no sequenced frame may precede the fence barrier"
    );
    assert_eq!(
        fixture.fence_of(stream_id),
        Some(0),
        "an undispatched echo has emitted nothing"
    );
    assert!(
        sequenced(&drain_data(&mut fixture.old_rx)).is_empty(),
        "a frozen writer must not dispatch the echo"
    );
    assert!(receiver.try_recv().is_err(), "the echo is held, not failed");

    fixture
        .connector_frozen_streams(&[(STREAM_ID, 0), (stream_id, 0)])
        .await;
    fixture.connector_drained().await;
    fixture.connector_committed().await;
    let new_generation = fixture.attempt.new_generation;
    assert_eq!(
        sequenced(&drain_data(&mut fixture.candidate_rx)),
        vec![
            (FrameKind::Data, 1, new_generation),
            (FrameKind::Fin, 2, new_generation)
        ],
        "the held echo is dispatched once, on the activated carrier"
    );
    assert!(
        sequenced(&drain_data(&mut fixture.old_rx)).is_empty(),
        "the retired carrier never receives the echo"
    );
    assert!(
        fixture
            .session()
            .pending
            .get(&stream_id)
            .is_some_and(|pending| pending.exchange.dispatched())
    );
}

/// M7-C92 and reconnect (M6-C23): a session that ends while a finite echo
/// still waits for the ACK of the relay's FIN takes that tombstone with it.
/// No FORGET is queued for the dead session, nothing is retained for its key,
/// and a late frame naming it is inert.  The next session is a new session ID
/// with a new connector journal, and the relay never re-sends an `OPEN`, so
/// neither a replayed echo nor an old FORGET can reach it.
#[tokio::test]
async fn closing_a_session_drops_its_unforgotten_unary_echo_without_a_forget() {
    let mut fixture = FreezeFixture::new("unary-close", false);
    let (stream_id, _, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.authorize_unary_echo(stream_id);
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 2);
    // Complete the exchange, but acknowledge only the relay's DATA, so the
    // FORGET is still owed when the session ends.
    fixture
        .connector_echo_response(stream_id, UNARY_REPLY, 1)
        .await;
    assert!(matches!(receiver.try_recv(), Ok(EchoOutcome::Success(_))));
    assert!(FreezeFixture::stream_forgets(&fixture.drain_control()).is_empty());

    let key = fixture.key.clone();
    fixture.actor.close_session(&key, "TEST_RECONNECT").await;
    assert!(!fixture.actor.sessions.contains_key(&key.scope()));
    assert!(
        !fixture.actor.owner_forgets.contains_key(&key),
        "no FORGET identity outlives its session"
    );
    let mut queued = Vec::new();
    while let Ok(item) = fixture.control_rx.try_recv() {
        if let ControlOutbound::Text(mut text) = item {
            queued.push(wire::parse_control(text.as_bytes()).expect("control decodes"));
            text.release();
        }
    }
    assert!(
        FreezeFixture::stream_forgets(&queued).is_empty(),
        "a closed session queues no FORGET: {queued:?}"
    );
    // The ACK the dead session was waiting for arrives late: inert.
    let generation = fixture.attempt.old_generation;
    fixture
        .connector_frame(Frame::ack(1, generation, stream_id, 2))
        .await;
    assert!(!fixture.actor.sessions.contains_key(&key.scope()));
    assert!(!fixture.actor.owner_forgets.contains_key(&key));
}

/// M7-C92, review F1: two concurrent finite echoes completing out of order.
/// A's FIN acknowledges only the relay's DATA, so A waits for a standalone
/// ACK; B (the higher stream ID) completes fully acknowledged and is
/// forgotten, which raises the reclamation watermark past A.  A's late ACK
/// must still reach A's tombstone and release it.  Without that, A leaks until
/// the session closes, and 128 such leaks refuse `dispatch_echo`
/// `RESOURCE_EXHAUSTED` -- the M6-C62 wedge by another route.
#[tokio::test]
async fn late_ack_below_the_watermark_still_forgets_an_out_of_order_unary_echo() {
    let mut fixture = FreezeFixture::new("unary-out-of-order", false);
    let (stream_a, operation_a, _, mut receiver_a) = fixture.admit_unary_echo(UNARY_BODY).await;
    let (stream_b, operation_b, _, mut receiver_b) = fixture.admit_unary_echo(UNARY_BODY).await;
    assert!(stream_a < stream_b);
    fixture.authorize_unary_echo(stream_a);
    fixture.authorize_unary_echo(stream_b);
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 4);

    fixture
        .connector_echo_response(stream_a, UNARY_REPLY, 1)
        .await;
    assert!(matches!(receiver_a.try_recv(), Ok(EchoOutcome::Success(_))));
    assert!(FreezeFixture::stream_forgets(&fixture.drain_control()).is_empty());

    fixture
        .connector_echo_response(stream_b, UNARY_REPLY, 2)
        .await;
    assert!(matches!(receiver_b.try_recv(), Ok(EchoOutcome::Success(_))));
    let forgets = FreezeFixture::stream_forgets(&fixture.drain_control());
    assert_eq!(
        forgets
            .iter()
            .map(|forget| (forget.stream_id, forget.operation_id.clone()))
            .collect::<Vec<_>>(),
        vec![(stream_b, operation_b)]
    );
    assert!(
        fixture.session().forgotten_stream_through >= stream_b,
        "B's FORGET raised the watermark past A"
    );

    let generation = fixture.attempt.old_generation;
    fixture
        .connector_frame(Frame::ack(1, generation, stream_a, 2))
        .await;
    let forgets = FreezeFixture::stream_forgets(&fixture.drain_control());
    assert_eq!(
        forgets
            .iter()
            .map(|forget| (forget.stream_id, forget.operation_id.clone()))
            .collect::<Vec<_>>(),
        vec![(stream_a, operation_a)],
        "A's late ACK below the watermark must release A's tombstone"
    );
    assert!(fixture.session().unary_tombstones.is_empty());
}

// ---------------------------------------------------------------------------
// M3-31: an `http-forward/1` stream's owner STREAM_FORGET is published by the
// stream's own close, not left for the next unrelated inbound frame or the
// maintenance tick.
// ---------------------------------------------------------------------------

/// The last proof an HTTP stream's FORGET needs (the connector's FIN,
/// acknowledging the owner's FIN) usually arrives *before* the owner's
/// exchange task closes the stream, because the close waits for both pumps.
/// The close is then the event that makes the FORGET provable, and before
/// M3-31 it published nothing: the FORGET waited for the next inbound frame on
/// the session — in a sequential workload, the next request's — or for the
/// 500 ms maintenance tick, and the connector's OPEN journal held the entry
/// that long.
#[tokio::test]
async fn an_http_stream_is_forgotten_at_its_own_close_once_its_proof_is_complete() {
    let mut fixture = FreezeFixture::new("http-forget-at-close", false);
    let _watchers = attach_http(&mut fixture);
    let key = fixture.key.clone();
    let generation = fixture.attempt.old_generation;

    // The owner's request direction ends with FIN at sequence 1.
    assert!(
        fixture
            .actor
            .finish_http_stream(&key, STREAM_ID, OPERATION_ID)
    );
    assert_eq!(
        sequenced(&drain_data(&mut fixture.old_rx)),
        vec![(FrameKind::Fin, 1, generation)]
    );
    // The connector's FIN acknowledges it: every proof is now in, but the
    // stream is not yet terminal at the owner, so nothing can be forgotten.
    fixture
        .connector_frame(Frame::fin(1, generation, STREAM_ID, 1, 1))
        .await;
    assert!(
        FreezeFixture::stream_forgets(&fixture.drain_control()).is_empty(),
        "no FORGET before the owner has closed the stream"
    );

    // The owner's exchange task closes the stream.  Nothing else happens on
    // the session: no inbound frame and no tick.
    let (response, _closed) = oneshot::channel();
    fixture
        .actor
        .handle(super::Command::CloseEchoStream {
            key: key.clone(),
            stream_id: STREAM_ID,
            operation_id: OPERATION_ID.to_owned(),
            cause: None,
            peer_admission: Default::default(),
            response,
        })
        .await;
    let forgets = FreezeFixture::stream_forgets(&fixture.drain_control());
    assert_eq!(
        forgets.len(),
        1,
        "the close itself publishes the FORGET it made provable"
    );
    assert_eq!(forgets[0].stream_id, STREAM_ID);
    assert_eq!(forgets[0].operation_id, OPERATION_ID);
}

#[path = "actor_http_last_write_tests.rs"]
mod http_last_write_tests;
#[path = "actor_http_status_tests.rs"]
mod http_status_tests;

/// Task row M7-C98, the relay half.  Since M7-C98 the connector resumes its
/// writer on the activated carrier as soon as it has sent
/// `ROTATE_COMMITTED` (protocol.md "Scheduled handover" step 5), so a
/// connector frame can reach the relay's candidate carrier before the relay
/// has processed COMMITTED: control and data are independent sockets.  The
/// relay enabled candidate reception before it sent COMMIT, so such a frame
/// must be received in order and acknowledged on the candidate, with the
/// session intact, and the later COMMITTED must still complete the attempt.
#[tokio::test]
async fn a_connector_frame_overtaking_committed_on_the_candidate_is_received() {
    let mut fixture = FreezeFixture::new("overtake-committed", false);
    fixture.quiesce_roster(&[STREAM_ID]);
    assert!(fixture.complete_barrier().is_empty());
    fixture.connector_frozen(0).await;
    fixture.connector_drained().await;
    assert_eq!(fixture.phase(), RotationPhase::Committing);

    // The connector sent COMMITTED and resumed its writer; its FIN reaches
    // the relay's candidate carrier first.
    let new_generation = fixture.attempt.new_generation;
    let candidate = fixture.candidate_carrier.clone();
    fixture
        .actor
        .inbound_data(
            candidate,
            Frame::fin(1, new_generation, STREAM_ID, 1, 0)
                .encode()
                .expect("connector FIN encodes"),
        )
        .await;
    assert!(
        fixture.actor.sessions.contains_key(&fixture.key.scope()),
        "a frame that overtakes COMMITTED must not fail the session"
    );
    let received = fixture
        .stream()
        .sequence
        .direction(Direction::ConnectorToRelay)
        .recv_contiguous();
    assert_eq!(received, 1, "the overtaking FIN is received in sequence");
    let candidate_acks = drain_data(&mut fixture.candidate_rx)
        .into_iter()
        .filter(|item| {
            matches!(item, Observed::Frame(frame)
                if frame.kind == FrameKind::Ack && frame.stream_id == STREAM_ID && frame.ack == 1)
        })
        .count();
    assert_eq!(
        candidate_acks, 1,
        "and acknowledged on the candidate carrier"
    );

    fixture.connector_committed().await;
    assert_eq!(fixture.phase(), RotationPhase::Retiring);
}

/// Task row M7-C98, found by `verify-m7-concurrent-load` on this branch.  After
/// the relay has processed COMMITTED the attempt's new carrier is its active
/// writer, no longer its candidate, while the attempt is still `Retiring` and
/// the connector's FROZEN fence is still recorded.  The connector now writes
/// on that carrier as soon as it has sent COMMITTED, so its new sequences
/// continue above the fence there.  The fence binds only the old carrier:
/// such a frame must be received, not refused as `FENCE_VIOLATION` (which
/// closed the whole session in that gate).
#[tokio::test]
async fn a_connector_frame_on_the_new_carrier_while_retiring_is_not_a_fence_violation() {
    let mut fixture = FreezeFixture::new("retiring-new-carrier", false);
    fixture.quiesce_roster(&[STREAM_ID]);
    assert!(fixture.complete_barrier().is_empty());
    fixture.connector_frozen(0).await;
    fixture.connector_drained().await;
    fixture.connector_committed().await;
    assert_eq!(fixture.phase(), RotationPhase::Retiring);

    let new_generation = fixture.attempt.new_generation;
    let new_carrier = fixture.candidate_carrier.clone();
    fixture
        .actor
        .inbound_data(
            new_carrier,
            Frame::fin(1, new_generation, STREAM_ID, 1, 0)
                .encode()
                .expect("connector FIN encodes"),
        )
        .await;
    assert!(
        fixture.actor.sessions.contains_key(&fixture.key.scope()),
        "a frame above the old fence on the new carrier must not fail the session"
    );
    assert_eq!(
        fixture
            .stream()
            .sequence
            .direction(Direction::ConnectorToRelay)
            .recv_contiguous(),
        1
    );
}

// ---------------------------------------------------------------------------
// Task row M7-C94: a unary echo that ends by any exit other than completion
// or its own REJECTED.  Before M7-C94 every such exit removed the entry from
// `pending`: the connector's journal entry and stream were never forgotten,
// a late connector frame for the removed stream failed the whole session,
// and an exit inside a freeze dropped a roster member.
// ---------------------------------------------------------------------------

impl FreezeFixture {
    fn session_alive(&self) -> bool {
        self.actor.sessions.contains_key(&self.key.scope())
    }

    /// The connector's OPENED for a unary echo: it now holds a stream.
    async fn connector_opened_unary(&mut self, stream_id: u64, operation_id: &str, open_id: &str) {
        self.actor
            .inbound_control(
                self.key.clone(),
                ControlMessage::Opened(tunnel_protocol::Opened::new(
                    format!("connector-opened-{stream_id}"),
                    open_id,
                    self.key.session_id.clone(),
                    self.key.epoch,
                    stream_id,
                    operation_id,
                    wire::MAX_ECHO_WINDOW_BYTES as u64,
                    wire::MAX_ECHO_WINDOW_BYTES as u64,
                )),
            )
            .await;
    }
}

/// `(kind, ack)` of every relay ACK frame for `stream_id`.
fn acks_for(items: &[Observed], stream_id: u64) -> Vec<u64> {
    items
        .iter()
        .filter_map(|item| match item {
            Observed::Frame(frame)
                if frame.kind == FrameKind::Ack && frame.stream_id == stream_id =>
            {
                Some(frame.ack)
            }
            _ => None,
        })
        .collect()
}

/// M7-C94, the cheapest trigger: the consumer closes its echo request after
/// DATA and FIN were dispatched, and the maintenance tick answers it.  Before
/// the fix the tick removed the entry, so the connector's reply arriving next
/// failed the whole device session as `UNKNOWN_STREAM`, and nothing forgot
/// the connector's journal entry.  Now the reply is acknowledged and the
/// exchange is forgotten under the M7-C92 rule.
#[tokio::test]
async fn a_unary_echo_whose_consumer_left_is_still_forgotten_and_keeps_the_session() {
    let mut fixture = FreezeFixture::new("unary-consumer-left", false);
    let (stream_id, operation_id, _, receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.authorize_unary_echo(stream_id);
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 2);
    drop(receiver);
    // The maintenance tick's own expiry step (the whole tick would also move
    // this fixture's prepared rotation to QUIESCE).
    let key = fixture.key.clone();
    fixture.actor.expire_pending_echoes(&key);
    assert!(fixture.session_alive());
    assert!(
        fixture.session().pending[&stream_id].exchange.abandoned(),
        "the consumer is answered and the exchange abandoned, not dropped"
    );

    fixture
        .connector_echo_response(stream_id, UNARY_REPLY, 1)
        .await;
    assert!(
        fixture.session_alive(),
        "a late reply for an answered consumer must not fail the session"
    );
    assert_eq!(
        acks_for(&drain_data(&mut fixture.old_rx), stream_id),
        vec![1, 2]
    );
    assert!(FreezeFixture::stream_forgets(&fixture.drain_control()).is_empty());

    let generation = fixture.attempt.old_generation;
    fixture
        .connector_frame(Frame::ack(1, generation, stream_id, 2))
        .await;
    let forgets = FreezeFixture::stream_forgets(&fixture.drain_control());
    assert_eq!(forgets.len(), 1, "the abandoned exchange is forgotten once");
    assert_eq!(forgets[0].stream_id, stream_id);
    assert_eq!(forgets[0].operation_id, operation_id);
    assert_eq!(
        (
            forgets[0].final_state.last_emitted,
            forgets[0].final_state.peer_acked
        ),
        (2, 2)
    );
    assert!(fixture.session().pending.is_empty());
    assert!(fixture.session().unary_tombstones.is_empty());
}

/// M7-C94: a connector RESET after dispatch.  Before the fix the relay
/// answered the consumer and dropped the entry without acknowledging the
/// RESET, so the connector's own sender proof could never complete and no
/// FORGET was ever sent.
#[tokio::test]
async fn a_unary_echo_reset_by_the_connector_is_acknowledged_and_forgotten() {
    let mut fixture = FreezeFixture::new("unary-connector-reset", false);
    let (stream_id, operation_id, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.authorize_unary_echo(stream_id);
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 2);
    let generation = fixture.attempt.old_generation;

    fixture
        .connector_frame(Frame::reset(
            1,
            generation,
            stream_id,
            1,
            2,
            tunnel_protocol::reset_reason::CANCELLED,
        ))
        .await;
    assert!(fixture.session_alive());
    assert!(matches!(
        receiver.try_recv(),
        Ok(EchoOutcome::Failure {
            code: "DEVICE_RESET",
            execution: "unknown"
        })
    ));
    assert_eq!(
        acks_for(&drain_data(&mut fixture.old_rx), stream_id),
        vec![1],
        "the relay acknowledges the connector's RESET"
    );
    let forgets = FreezeFixture::stream_forgets(&fixture.drain_control());
    assert_eq!(forgets.len(), 1, "the reset exchange is forgotten");
    assert_eq!(forgets[0].stream_id, stream_id);
    assert_eq!(forgets[0].operation_id, operation_id);
    assert_eq!(
        (
            forgets[0].final_state.last_emitted,
            forgets[0].final_state.peer_acked,
            forgets[0].final_state.sent_bytes
        ),
        (2, 2, UNARY_BODY.len() as u64)
    );
}

/// M7-C94: an authorization that fails before dispatch.  The relay tells
/// the connector, which ends its stream with RESET.  Before the fix that
/// RESET named a removed entry and failed the whole session as
/// `INVALID_RESET`.  Now the relay ends its own direction with RESET at
/// sequence 1 (it never sent DATA), acknowledges the connector's RESET, and
/// forgets with the RESET proof.
#[tokio::test]
async fn a_unary_echo_invalidated_before_dispatch_is_reset_and_forgotten() {
    let mut fixture = FreezeFixture::new("unary-invalidated", false);
    let (stream_id, operation_id, open_id, mut receiver) =
        fixture.admit_unary_echo(UNARY_BODY).await;
    fixture
        .connector_opened_unary(stream_id, &operation_id, &open_id)
        .await;
    let identity = fixture.session().identity.clone();
    let challenge = DeviceChallenge {
        message_id: format!("unary-auth-{stream_id}"),
        stream_id,
        service_id: fixture.service_id.to_string(),
        challenge_id: format!("unary-challenge-{stream_id}"),
        nonce: format!("unary-nonce-{stream_id}"),
        permission_digest: wire::permission_digest(&fixture.grant, &fixture.service_id.to_string()),
        grant_revision: fixture.grant.revision,
        received_at: Instant::now(),
        lifetime: StdDuration::from_secs(30),
    };
    if let Some(pending) = fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .and_then(|session| session.pending.get_mut(&stream_id))
    {
        // Rebuilt through the transition (was a direct flag write).
        assert!(
            pending
                .exchange
                .apply(crate::actor::UnaryEvent::ChallengeAccepted)
                .is_ok()
        );
        pending.challenge_id = Some(challenge.challenge_id.clone());
    }
    // The grant is gone at the catalog.
    fixture.actor.finish_device_challenge(
        fixture.key.clone(),
        challenge,
        Ok((None, None, Some(identity), None)),
    );
    assert!(matches!(
        receiver.try_recv(),
        Ok(EchoOutcome::Failure {
            code: "AUTHORIZATION_REVOKED",
            execution: "not_dispatched"
        })
    ));
    let generation = fixture.attempt.old_generation;
    assert_eq!(
        sequenced(&drain_data(&mut fixture.old_rx)),
        vec![(FrameKind::Reset, 1, generation)],
        "the relay ends its own direction with RESET, never DATA"
    );

    // The connector ends its stream in answer to the invalidation.
    fixture
        .connector_frame(Frame::reset(
            1,
            generation,
            stream_id,
            1,
            1,
            tunnel_protocol::reset_reason::CANCELLED,
        ))
        .await;
    assert!(
        fixture.session_alive(),
        "the connector's RESET must not fail the session"
    );
    assert_eq!(
        acks_for(&drain_data(&mut fixture.old_rx), stream_id),
        vec![1]
    );
    let forgets = FreezeFixture::stream_forgets(&fixture.drain_control());
    assert_eq!(forgets.len(), 1);
    assert_eq!(forgets[0].stream_id, stream_id);
    assert_eq!(forgets[0].operation_id, operation_id);
    let state = &forgets[0].final_state;
    assert_eq!(
        (state.last_emitted, state.peer_acked, state.sent_bytes),
        (1, 1, 0)
    );
    assert_eq!(
        state.send_terminal,
        Some(tunnel_protocol::rotation_control::TerminalState::Reset {
            reason: tunnel_protocol::reset_reason::CANCELLED
        })
    );
}

/// M7-C94: a CANCEL from the connector after dispatch.  The relay answers
/// the consumer, echoes the CANCEL, and the connector then ends its stream
/// with RESET.  Before the fix that RESET named a removed entry and failed
/// the whole session as `INVALID_RESET`.
#[tokio::test]
async fn a_unary_echo_cancelled_by_the_connector_is_forgotten_and_keeps_the_session() {
    let mut fixture = FreezeFixture::new("unary-connector-cancel", false);
    let (stream_id, operation_id, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.authorize_unary_echo(stream_id);
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 2);
    fixture
        .actor
        .inbound_control(
            fixture.key.clone(),
            wire::cancel(
                &fixture.key.session_id,
                fixture.key.epoch,
                stream_id,
                &operation_id,
            ),
        )
        .await;
    assert!(matches!(
        receiver.try_recv(),
        Ok(EchoOutcome::Failure {
            code: "CANCELLED",
            execution: "unknown"
        })
    ));
    let generation = fixture.attempt.old_generation;
    fixture
        .connector_frame(Frame::reset(
            1,
            generation,
            stream_id,
            1,
            2,
            tunnel_protocol::reset_reason::PROTOCOL,
        ))
        .await;
    assert!(
        fixture.session_alive(),
        "the connector's RESET after a CANCEL must not fail the session"
    );
    assert_eq!(
        acks_for(&drain_data(&mut fixture.old_rx), stream_id),
        vec![1]
    );
    let forgets = FreezeFixture::stream_forgets(&fixture.drain_control());
    assert_eq!(
        forgets
            .iter()
            .map(|forget| (forget.stream_id, forget.final_state.last_emitted))
            .collect::<Vec<_>>(),
        vec![(stream_id, 2)]
    );
}

/// M7-C94: the connector invalidates the authorization of an echo it has
/// admitted but the relay has not dispatched.  The relay answers the consumer
/// and ends its own direction with RESET; the connector's own RESET completes
/// the exchange, which is forgotten.  Before the fix the entry was dropped
/// and the connector's RESET failed the session as `INVALID_RESET`.
#[tokio::test]
async fn a_unary_echo_invalidated_by_the_connector_is_reset_and_forgotten() {
    let mut fixture = FreezeFixture::new("unary-connector-invalidated", false);
    let (stream_id, operation_id, open_id, mut receiver) =
        fixture.admit_unary_echo(UNARY_BODY).await;
    fixture
        .connector_opened_unary(stream_id, &operation_id, &open_id)
        .await;
    let challenge_id = format!("unary-challenge-{stream_id}");
    if let Some(pending) = fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .and_then(|session| session.pending.get_mut(&stream_id))
    {
        pending.challenge_id = Some(challenge_id.clone());
    }
    fixture
        .actor
        .inbound_control(
            fixture.key.clone(),
            wire::authorization_invalidated(
                &fixture.key.session_id,
                fixture.key.epoch,
                stream_id,
                &challenge_id,
                fixture.grant.revision,
                "operation deadline elapsed",
            ),
        )
        .await;
    assert!(matches!(
        receiver.try_recv(),
        Ok(EchoOutcome::Failure {
            code: "AUTHORIZATION_REVOKED",
            execution: "not_dispatched"
        })
    ));
    let generation = fixture.attempt.old_generation;
    assert_eq!(
        sequenced(&drain_data(&mut fixture.old_rx)),
        vec![(FrameKind::Reset, 1, generation)]
    );
    fixture
        .connector_frame(Frame::reset(
            1,
            generation,
            stream_id,
            1,
            1,
            tunnel_protocol::reset_reason::AUTHORIZATION_EXPIRED,
        ))
        .await;
    assert!(fixture.session_alive());
    let forgets = FreezeFixture::stream_forgets(&fixture.drain_control());
    assert_eq!(
        forgets
            .iter()
            .map(|forget| (forget.stream_id, forget.final_state.last_emitted))
            .collect::<Vec<_>>(),
        vec![(stream_id, 1)]
    );
}

/// M7-C94: the operation timeout is the tick's other expiry.  An echo that
/// outlived it is answered and abandoned, and its late completion is still
/// acknowledged and forgotten rather than failing the session.
#[tokio::test]
async fn a_unary_echo_past_its_operation_timeout_is_still_forgotten() {
    let mut fixture = FreezeFixture::new("unary-operation-timeout", false);
    let (stream_id, _, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.authorize_unary_echo(stream_id);
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 2);
    let timeout = fixture.actor.options.limits.operation_timeout;
    if let Some(pending) = fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .and_then(|session| session.pending.get_mut(&stream_id))
    {
        // `checked_sub`: a bare `Instant - Duration` panics where the
        // monotonic clock began less than that long ago (Windows counts from
        // boot).
        pending.created_at = Instant::now()
            .checked_sub(timeout + StdDuration::from_secs(1))
            .expect("the monotonic clock has run longer than the operation timeout");
    }
    let key = fixture.key.clone();
    fixture.actor.expire_pending_echoes(&key);
    assert!(matches!(
        receiver.try_recv(),
        Ok(EchoOutcome::Failure {
            code: "REVERSE_CHANNEL_INTERRUPTED",
            execution: "unknown"
        })
    ));
    fixture
        .connector_echo_response(stream_id, UNARY_REPLY, 2)
        .await;
    assert!(fixture.session_alive());
    let forgets = FreezeFixture::stream_forgets(&fixture.drain_control());
    assert_eq!(forgets.len(), 1);
    assert_eq!(forgets[0].stream_id, stream_id);
}

/// M7-C94: an abandoned exchange is retained only while its proofs can still
/// arrive.  One whose connector never answers is not kept forever: once it
/// has waited past `unary_abandon_bound` the tick closes the session with the
/// typed reason `UNARY_ABANDON_TIMEOUT`.  The bound is derived from the
/// operation timeout (review of PR #171): with a 120 s operation timeout an
/// exchange abandoned 90 s ago, past the former fixed 60 s, is still retained.
#[tokio::test]
async fn an_abandoned_unary_echo_that_never_ends_closes_the_session_after_its_bound() {
    let mut fixture = FreezeFixture::new("unary-abandon-bound", false);
    fixture.actor.options.limits.operation_timeout = StdDuration::from_secs(120);
    let (stream_id, _, _, receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.authorize_unary_echo(stream_id);
    drop(receiver);
    let key = fixture.key.clone();
    fixture.actor.expire_pending_echoes(&key);
    let set_abandoned_ago = |fixture: &mut FreezeFixture, ago: StdDuration| {
        if let Some(pending) = fixture
            .actor
            .sessions
            .get_mut(&key.scope())
            .and_then(|session| session.pending.get_mut(&stream_id))
        {
            // The exchange was abandoned by the expiry above; only its
            // abandonment instant is re-dated.
            assert!(
                pending.exchange.backdate_abandonment(
                    Instant::now()
                        .checked_sub(ago)
                        .expect("the monotonic clock has run longer than the back-dated interval"),
                )
            );
        }
    };
    set_abandoned_ago(&mut fixture, StdDuration::from_secs(90));
    fixture.actor.tick().await;
    assert!(
        fixture.session_alive(),
        "within a 120 s operation timeout the abandoned exchange is simply retained"
    );
    let bound = fixture.actor.unary_abandon_bound(fixture.session());
    assert!(bound > StdDuration::from_secs(120), "{bound:?}");
    set_abandoned_ago(&mut fixture, bound + StdDuration::from_secs(1));
    fixture.actor.tick().await;
    assert!(
        !fixture.session_alive(),
        "past its bound the session is closed"
    );
    assert_eq!(
        fixture
            .actor
            .session_terminal_events
            .back()
            .map(|event| event.reason),
        Some(super::UNARY_ABANDON_TIMEOUT_REASON)
    );
    assert_eq!(
        super::runtime::terminal_close_reason(super::UNARY_ABANDON_TIMEOUT_REASON),
        super::UNARY_ABANDON_TIMEOUT_REASON,
        "the reason is on the terminal-close allowlist, not redacted to OTHER"
    );
}

/// M7-C94, the freeze case: a consumer leaves an undispatched echo while the
/// writer is frozen.  The entry must stay in the frozen roster (fenced at
/// nothing), the relay's RESET must wait for the writer to resume, and the
/// exchange is then ended on the activated carrier and forgotten after the
/// attempt.  Before the fix the entry vanished from the roster and the
/// connector refused the fence ("rotation fence rosters differ").
#[tokio::test]
async fn a_unary_echo_abandoned_during_a_freeze_keeps_the_roster_and_resets_after_commit() {
    let mut fixture = FreezeFixture::new("unary-freeze-abandon", false);
    let (stream_id, operation_id, open_id, receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture
        .connector_opened_unary(stream_id, &operation_id, &open_id)
        .await;
    fixture.quiesce_roster(&[STREAM_ID, stream_id]);
    drop(receiver);
    fixture.actor.fail_pending(
        &fixture.key.clone(),
        stream_id,
        "REVERSE_CHANNEL_INTERRUPTED",
        "unknown",
    );
    assert!(
        fixture.complete_barrier().is_empty(),
        "nothing passes the fence"
    );
    assert_eq!(
        fixture.fence_of(stream_id),
        Some(0),
        "the abandoned echo is still a roster member, fenced at nothing"
    );
    fixture
        .connector_frozen_streams(&[(STREAM_ID, 0), (stream_id, 0)])
        .await;
    fixture.connector_drained().await;
    fixture.connector_committed().await;
    let new_generation = fixture.attempt.new_generation;
    assert_eq!(
        sequenced(&drain_data(&mut fixture.candidate_rx)),
        vec![(FrameKind::Reset, 1, new_generation)],
        "the held RESET leaves on the activated carrier after COMMITTED"
    );
    let candidate = fixture.candidate_carrier.clone();
    fixture
        .actor
        .inbound_data(
            candidate.clone(),
            Frame::reset(
                1,
                new_generation,
                stream_id,
                1,
                1,
                tunnel_protocol::reset_reason::CANCELLED,
            )
            .encode()
            .expect("connector reset encodes"),
        )
        .await;
    assert!(fixture.session_alive());
    fixture.retire_old_carrier().await;
    assert!(fixture.actor.flush_owner_stream_forgets(&fixture.key));
    let forgets = FreezeFixture::stream_forgets(&fixture.drain_control());
    assert_eq!(
        forgets
            .iter()
            .map(|forget| (forget.stream_id, forget.operation_id.clone()))
            .collect::<Vec<_>>(),
        vec![(stream_id, operation_id)],
        "forgotten once the attempt released the roster"
    );
}

/// Task row E1-27: a FIN held behind the rotation freeze is a clean close
/// and keeps the refresh offer -- until the carrier refuses it.  With the
/// FIN published after COMMITTED a refresh is confirmed on its merits; with
/// the FIN refused at the flush the offer is withdrawn, because a refresh
/// confirmed then would have the connector dispatch what it holds and wait
/// for a FIN that may never come.
#[tokio::test]
async fn e1_27_a_deferred_fin_keeps_the_offer_only_if_it_is_published() {
    for published in [true, false] {
        let mut fixture = FreezeFixture::new("e1-27-deferred-fin", false);
        let _active = fixture.write(b"active-record");
        assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 1);
        fixture.quiesce();
        assert!(fixture.complete_barrier().is_empty());
        fixture.connector_frozen(0).await;
        assert!(
            fixture
                .actor
                .close_echo_stream(&fixture.key, STREAM_ID, OPERATION_ID)
        );
        assert_eq!(fixture.stream().pending_terminal, Some(Terminal::Fin));
        assert_eq!(
            fixture.stream().clean_close,
            super::CleanCloseRefresh::Offered,
            "a deferred FIN is a clean close"
        );
        if !published {
            // The activated carrier takes nothing: the deferred FIN's flush
            // is refused.
            fixture.candidate_rx.close();
        }
        fixture.connector_drained().await;
        fixture.connector_committed().await;
        drop(fixture.drain_control());
        if !fixture.session_alive() {
            panic!("published={published}: the session must outlive the flush");
        }

        let challenge = tunnel_protocol::AuthorizationChallenge::new(
            "e1-27-message",
            fixture.key.session_id.clone(),
            fixture.key.epoch,
            STREAM_ID,
            "e1-27-refresh",
            "e1-27-nonce",
            fixture.service_id.to_string(),
            wire::permission_digest(&fixture.grant, &fixture.service_id.to_string()),
            fixture.grant.revision,
        );
        let key = fixture.key.clone();
        fixture.actor.begin_device_challenge(key.clone(), challenge);
        if published {
            assert!(!fixture.stream().terminal_fin_failure);
            assert_eq!(
                fixture.stream().clean_close,
                super::CleanCloseRefresh::Offered
            );
            assert!(
                fixture.drain_control().is_empty(),
                "the challenge is read, not refused"
            );
            let result = fixture.authorizing_result(Duration::zero());
            fixture.actor.finish_stream_challenge(
                key,
                DeviceChallenge {
                    message_id: "e1-27-message".into(),
                    stream_id: STREAM_ID,
                    service_id: fixture.service_id.to_string(),
                    challenge_id: "e1-27-refresh".into(),
                    nonce: "e1-27-nonce".into(),
                    permission_digest: wire::permission_digest(
                        &fixture.grant,
                        &fixture.service_id.to_string(),
                    ),
                    grant_revision: fixture.grant.revision,
                    received_at: Instant::now(),
                    lifetime: StdDuration::from_secs(2),
                },
                result,
            );
            assert!(
                matches!(
                    fixture.drain_control().as_slice(),
                    [ControlMessage::AuthorizationConfirmed(confirmed)]
                        if confirmed.challenge_id == "e1-27-refresh"
                ),
                "a published deferred FIN keeps the offer"
            );
        } else {
            assert!(
                fixture.stream().terminal_fin_failure,
                "the flush was refused"
            );
            assert_eq!(
                fixture.stream().clean_close,
                super::CleanCloseRefresh::Withdrawn,
                "an unpublished FIN is not a clean close"
            );
            assert!(
                matches!(
                    fixture.drain_control().as_slice(),
                    [ControlMessage::AuthorizationInvalidated(invalidated)]
                        if invalidated.challenge_id == "e1-27-refresh"
                            && invalidated.reason
                                == tunnel_protocol::control::AUTHORIZATION_INVALIDATED_STREAM_CLOSED
                ),
                "refused without a catalog read"
            );
            assert!(!fixture.stream().authorization_in_flight);
        }
    }
}

#[path = "actor_freeze_hold_tests.rs"]
mod freeze_hold_tests;

/// Mark `stream_id`'s FIN refused by the full writer, as the refusal paths
/// do, and arm the session's terminal-failure window.
fn m6c160_refuse_fin(fixture: &mut FreezeFixture, stream_id: u64) {
    if let Some(stream) = fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .and_then(|session| session.streams.get_mut(&stream_id))
    {
        stream.pending_terminal = Some(Terminal::Fin);
    }
    let key = fixture.key.clone();
    fixture.actor.mark_terminal_fin_failure(&key, stream_id);
}

/// Back-date `stream_id`'s first refusal, and the session window with it,
/// so its 5 s window has already run out.
fn m6c160_backdate_fin_failure(fixture: &mut FreezeFixture, stream_id: u64) -> Instant {
    let first = Instant::now() - StdDuration::from_secs(10);
    let session = fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("fixture session");
    session.terminal_fin_failed_at.insert(stream_id, first);
    session
        .terminal_fin_failure_deadline
        .set(Some(first + StdDuration::from_secs(5)));
    first + StdDuration::from_secs(5)
}

/// Review of #199, item 3: the terminal-failure window is per stream.
/// Another stream's FIN reaching the wire must not extend the window of a
/// stream whose FIN is still refused.
#[tokio::test]
async fn m6c160_another_streams_progress_does_not_extend_a_fin_window() {
    let mut fixture = FreezeFixture::new("fin-window-other", false);
    fixture.add_stream(STREAM_ID + 2);
    let other = STREAM_ID + 2;
    m6c160_refuse_fin(&mut fixture, STREAM_ID);
    m6c160_refuse_fin(&mut fixture, other);
    let expired = m6c160_backdate_fin_failure(&mut fixture, STREAM_ID);

    // A second refusal must not restart the oldest stream's clock.
    m6c160_refuse_fin(&mut fixture, STREAM_ID);
    assert_eq!(
        fixture.session().terminal_fin_failed_at[&STREAM_ID] + super::OWNER_FORGET_FAILURE_TIMEOUT,
        expired,
    );
    let key = fixture.key.clone();
    fixture.actor.flush_pending_terminal(&key, other);
    assert_eq!(
        sequenced(&drain_data(&mut fixture.old_rx)),
        vec![(FrameKind::Fin, 1, fixture.attempt.old_generation)],
        "the other stream's FIN reached the wire"
    );
    assert_eq!(
        fixture.session().terminal_fin_failure_deadline.deadline(),
        Some(expired),
        "the still-refused stream keeps its own, expired window"
    );
}

/// Review of #199, item 3: when the stream whose window is oldest makes
/// progress, the session window restarts from the next stream's own first
/// refusal.  Red if the re-derivation in `flush_pending_terminal` is removed.
#[tokio::test]
async fn m6c160_a_streams_own_progress_restarts_the_fin_window() {
    let mut fixture = FreezeFixture::new("fin-window-restart", false);
    fixture.add_stream(STREAM_ID + 2);
    let other = STREAM_ID + 2;
    m6c160_refuse_fin(&mut fixture, STREAM_ID);
    m6c160_refuse_fin(&mut fixture, other);
    m6c160_backdate_fin_failure(&mut fixture, STREAM_ID);

    let key = fixture.key.clone();
    fixture.actor.flush_pending_terminal(&key, STREAM_ID);
    assert!(fixture.stream().pending_terminal.is_none());
    assert!(
        fixture
            .session()
            .terminal_fin_failure_deadline
            .deadline()
            .is_some_and(|deadline| deadline > Instant::now()),
        "the window now runs from the other stream's own refusal"
    );
    assert!(fixture.session_alive());
}

/// Second review of #199: an ACK owed on the carrier a rotation retires is
/// re-addressed at the commit and re-sent on the activated carrier, with the
/// new generation and the same cumulative sequence.  The rotation's drain
/// fence does not carry the connector's `peer_acked`, and nothing else
/// re-sends a relay ACK, so dropping it left the connector's STREAM_FORGET
/// proof waiting for an ACK that never came.
#[tokio::test]
async fn m6c160_an_ack_owed_on_the_retired_carrier_is_resent_on_the_new_one_at_commit() {
    let mut fixture = FreezeFixture::new("owed-ack-rotation", false);
    let _reply = fixture.write(b"owed");
    let _ = drain_data(&mut fixture.old_rx);
    let data_tx = fixture
        .session()
        .data_tx()
        .cloned()
        .expect("fixture data writer");
    while data_tx.try_send(super::DataOutbound::Close).is_ok() {}
    let mut payload = (b"owed".len() as u32).to_be_bytes().to_vec();
    payload.extend_from_slice(b"owed");
    let generation = fixture.attempt.old_generation;
    fixture
        .connector_frame(Frame::data(1, generation, STREAM_ID, 1, 1, payload))
        .await;
    assert!(fixture.session_alive());
    assert!(
        fixture
            .session()
            .owed_acks
            .get(&STREAM_ID)
            .is_some_and(|owed| owed.generation == generation),
        "the ACK is owed on the old carrier"
    );
    let _ = drain_data(&mut fixture.old_rx);

    fixture.quiesce();
    let _ = fixture.complete_barrier();
    fixture.connector_frozen(1).await;
    fixture.connector_drained().await;
    fixture.connector_committed().await;
    assert!(fixture.session_alive());
    let new_generation = fixture.attempt.new_generation;
    let acks = drain_data(&mut fixture.candidate_rx)
        .into_iter()
        .filter_map(|item| match item {
            Observed::Frame(frame) if frame.kind == FrameKind::Ack => {
                Some((frame.stream_id, frame.generation, frame.ack))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(
        acks.contains(&(STREAM_ID, new_generation, 1)),
        "the owed ACK is re-sent on the activated carrier: {acks:?}"
    );
    assert!(
        fixture.session().owed_acks.is_empty(),
        "nothing is owed once it went out"
    );
    assert_eq!(
        fixture.session().flow_control_owed_deadline.deadline(),
        None
    );
}

/// A connector `data_loss` report naming `generation`/`connection_id`.
fn m7c178_loss_report(
    fixture: &FreezeFixture,
    generation: u64,
    connection_id: &str,
) -> ControlMessage {
    ControlMessage::RotateRequest(RotateRequest {
        message_id: format!("m7c178-loss-{generation}"),
        reply_to: String::new(),
        session_id: fixture.key.session_id.clone(),
        epoch: fixture.key.epoch,
        owner_id: fixture.attempt.owner_id.clone(),
        generation,
        connection_id: connection_id.to_owned(),
        desired_interval_ms: None,
        reason: Some("data_loss".to_owned()),
    })
}

/// Task row M7-C178, negative: after COMMIT the session is on generation
/// g+1 and the old generation-g carrier is still retiring.  A late or forged
/// `data_loss` report naming generation g (the old connection) is stale: it
/// must not be applied as a physical close of the retiring carrier, which
/// would record the owner's old-socket closure and complete the rotation.
#[tokio::test]
async fn m7c178_a_stale_generation_loss_report_does_not_close_the_retiring_carrier() {
    let mut fixture = FreezeFixture::new("m7c178-stale-generation", false);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    fixture.connector_frozen(0).await;
    fixture.connector_drained().await;
    fixture.connector_committed().await;
    fixture.connector_retired().await;
    assert_eq!(fixture.phase(), RotationPhase::Retiring);
    assert_eq!(fixture.session().generation, fixture.attempt.new_generation);
    let _ = fixture.drain_control();

    let old_generation = fixture.attempt.old_generation;
    assert_eq!(old_generation + 1, fixture.attempt.new_generation);
    let old_connection_id = fixture.attempt.old_connection_id.clone();
    let report = m7c178_loss_report(&fixture, old_generation, &old_connection_id);
    fixture
        .actor
        .inbound_control(fixture.key.clone(), report)
        .await;

    assert!(fixture.actor.sessions.contains_key(&fixture.key.scope()));
    assert_eq!(
        fixture.phase(),
        RotationPhase::Retiring,
        "a stale-generation loss report must not stand in for the retiring carrier's close (M7-C178)"
    );
    assert!(
        !fixture
            .drain_control()
            .iter()
            .any(|message| matches!(message, ControlMessage::RotateComplete(_))),
        "no ROTATE_COMPLETE without the owner's own old-carrier close"
    );
    assert!(fixture.session().active_carrier.is_some());

    // The real physical close still completes the attempt.
    fixture
        .actor
        .disconnect_data(fixture.old_carrier.clone())
        .await;
    assert_eq!(fixture.phase(), RotationPhase::Active);
}

/// Task row M7-C178, negative: mid-rotation (Draining) a `data_loss` report
/// naming the rotation candidate's generation and connection is not a
/// current-context report (the session is still on the old generation).  It
/// must not be applied as the candidate's close, which would abort the
/// attempt.
#[tokio::test]
async fn m7c178_a_loss_report_naming_the_candidate_does_not_abort_the_rotation() {
    let mut fixture = FreezeFixture::new("m7c178-candidate", false);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    fixture.connector_frozen(0).await;
    assert_eq!(fixture.phase(), RotationPhase::Draining);
    let _ = fixture.drain_control();

    let candidate_connection_id = fixture.attempt.new_connection_id.clone();
    let report = m7c178_loss_report(
        &fixture,
        fixture.attempt.new_generation,
        &candidate_connection_id,
    );
    fixture
        .actor
        .inbound_control(fixture.key.clone(), report)
        .await;

    assert!(fixture.actor.sessions.contains_key(&fixture.key.scope()));
    assert_eq!(
        fixture.phase(),
        RotationPhase::Draining,
        "a loss report naming the candidate must not abort the rotation (M7-C178)"
    );
    assert!(
        fixture
            .session()
            .rotation
            .as_ref()
            .is_some_and(|rotation| rotation.candidate.is_some()),
        "the candidate carrier stays attached"
    );
    assert!(
        !fixture
            .drain_control()
            .iter()
            .any(|message| matches!(message, ControlMessage::RotateAbort(_))),
        "no ROTATE_ABORT is queued"
    );
    assert!(fixture.session().active_carrier.is_some());
}

impl RelayActor {
    /// Route-test hook (task row M6-C210): put a live M2 session into a
    /// frozen scheduled attempt (`Quiescing`) through the same transition
    /// the fixture above uses, `begin_rotation_quiesce`, so a consumer route
    /// on a real listener sees the freeze.  The candidate carrier's receiver
    /// is leaked: nothing reads it, and the attempt never completes.
    pub(crate) fn enter_rotation_freeze_for_test(&mut self, key: &SessionKey) {
        let session = self.sessions.get(&key.scope()).expect("route-test session");
        let owner_id = runtime::owner_id(&session.owner);
        let attempt = RotationAttemptIdentity::new(
            key.session_id.clone(),
            key.epoch,
            owner_id,
            "rotation-route-test".to_owned(),
            session.generation,
            session.generation + 1,
            session.connection_id.clone(),
            "new-route-test".to_owned(),
        );
        let (candidate_tx, candidate_rx) = mpsc::channel(self.options.limits.max_queue_messages);
        std::mem::forget(candidate_rx);
        let candidate_carrier = CarrierKey {
            session: key.clone(),
            generation: attempt.new_generation,
            connection_id: attempt.new_connection_id.clone(),
        };
        let now_ms = super::monotonic_millis();
        let mut rotation = test_rotation_runtime(now_ms, attempt.clone(), now_ms + 60_000);
        rotation
            .state
            .prepare(attempt.clone(), now_ms)
            .expect("route-test rotation prepares");
        rotation
            .state
            .candidate_ready(&attempt, now_ms)
            .expect("route-test candidate is ready");
        rotation.candidate = Some(DataCarrier {
            disconnecting: Default::default(),
            context: candidate_carrier.context(),
            tx: candidate_tx,
        });
        rotation.old_connection_id = attempt.old_connection_id.clone();
        rotation.prepare_message_id = "relay-prepare-route-test".to_owned();
        self.sessions
            .get_mut(&key.scope())
            .expect("route-test session")
            .rotation = Some(rotation);
        self.begin_rotation_quiesce(key);
        assert!(super::freeze_hold::attempt_frozen(
            self.sessions.get(&key.scope()).expect("route-test session")
        ));
    }
}

// Task rows M6-C204, M6-C205 and M6-C207: outcomes of unary echoes that a
// rotation freeze or an ended wait kept from running.  Each outcome is
// `not_dispatched` only where the relay provably never queued the echo's
// DATA and FIN, and a real refusal keeps its strict answer.

fn unary_failure(
    receiver: &mut oneshot::Receiver<EchoOutcome>,
) -> Option<(&'static str, &'static str)> {
    match receiver.try_recv() {
        Ok(EchoOutcome::Failure { code, execution }) => Some((code, execution)),
        _ => None,
    }
}

impl FreezeFixture {
    async fn connector_rejected_goaway(
        &mut self,
        stream_id: u64,
        operation_id: &str,
        open_id: &str,
    ) {
        self.actor
            .inbound_control(
                self.key.clone(),
                ControlMessage::Rejected(Rejected::new(
                    "connector-goaway",
                    open_id,
                    self.key.session_id.clone(),
                    self.key.epoch,
                    stream_id,
                    operation_id,
                    tunnel_protocol::open_refusal::CONNECTOR_DRAINING.code(),
                    tunnel_protocol::open_refusal::CONNECTOR_DRAINING.reason(),
                )),
            )
            .await;
    }

    fn set_unary_created_at(&mut self, stream_id: u64, created_at: Instant) {
        self.actor
            .sessions
            .get_mut(&self.key.scope())
            .and_then(|session| session.pending.get_mut(&stream_id))
            .expect("finite echo is pending")
            .created_at = created_at;
    }

    /// Mark a unary echo's challenge in flight and return that challenge,
    /// received `age` ago with window `lifetime`.
    fn unary_challenge(
        &mut self,
        stream_id: u64,
        age: StdDuration,
        lifetime: StdDuration,
    ) -> DeviceChallenge {
        let challenge_id = format!("m6c207-challenge-{stream_id}");
        {
            let pending = self
                .actor
                .sessions
                .get_mut(&self.key.scope())
                .and_then(|session| session.pending.get_mut(&stream_id))
                .expect("finite echo is pending");
            // Rebuilt through the transition (was a direct flag write).
            assert!(
                pending
                    .exchange
                    .apply(crate::actor::UnaryEvent::ChallengeAccepted)
                    .is_ok()
            );
            pending.challenge_id = Some(challenge_id.clone());
        }
        DeviceChallenge {
            message_id: format!("m6c207-auth-{stream_id}"),
            stream_id,
            service_id: self.service_id.to_string(),
            challenge_id,
            nonce: format!("m6c207-nonce-{stream_id}"),
            permission_digest: wire::permission_digest(&self.grant, &self.service_id.to_string()),
            grant_revision: self.grant.revision,
            received_at: Instant::now()
                .checked_sub(age)
                .expect("the host clock has run longer than the simulated freeze"),
            lifetime,
        }
    }

    /// An authorizing catalog result whose grant read started `read_age` ago
    /// and, as the catalog bounds every read, is valid for 5 s from then.
    fn authorizing_result(&self, read_age: Duration) -> super::ChallengeAuthorizationResult {
        let now = Utc::now();
        let mut grant = self.grant.clone();
        grant.read_started_at = now - read_age;
        grant.valid_until = grant.read_started_at + Duration::seconds(5);
        Ok((
            Some(grant),
            Some(OwnerClaim {
                token: self.session().owner.clone(),
                lease_expires_at: now + Duration::minutes(1),
            }),
            Some(self.session().identity.clone()),
            Some(Instant::now() + StdDuration::from_secs(60)),
        ))
    }

    /// Complete the attempt up to COMMITTED, which resumes the writer and
    /// applies every held authorization result.
    async fn commit_with_roster(&mut self, roster: &[(u64, u64)]) {
        assert!(self.complete_barrier().is_empty());
        self.connector_frozen_streams(roster).await;
        self.connector_drained().await;
        self.connector_committed().await;
    }

    /// The next challenge read the actor started, as its background task
    /// delivers it.
    async fn next_challenge_read(
        &mut self,
    ) -> (
        SessionKey,
        DeviceChallenge,
        super::ChallengeAuthorizationResult,
    ) {
        loop {
            let command = tokio::time::timeout(StdDuration::from_secs(5), self.actor.rx.recv())
                .await
                .expect("a fresh challenge read is started")
                .expect("command channel open");
            if let super::Command::ChallengeAuthorized {
                key,
                challenge,
                result,
            } = command
            {
                return (key, *challenge, *result);
            }
        }
    }
}

/// M6-C204: an OPEN in the frozen roster that the connector dequeued after
/// QUIESCE and refused `GOAWAY` never ran.  Its consumer gets the retryable
/// rotation answer (`ROTATION_FREEZE`, `not_dispatched`, with the retry hint
/// the HTTP layer adds), not `DEVICE_REJECTED`.
#[tokio::test]
async fn m6c204_a_roster_open_refused_goaway_during_a_freeze_is_a_retryable_rotation_answer() {
    let mut fixture = FreezeFixture::new("m6c204-goaway", false);
    let (stream_id, operation_id, open_id, mut receiver) =
        fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.quiesce_roster(&[STREAM_ID, stream_id]);
    fixture
        .connector_rejected_goaway(stream_id, &operation_id, &open_id)
        .await;
    assert_eq!(
        unary_failure(&mut receiver),
        Some((
            super::freeze_hold::ROTATION_FREEZE_ECHO_CODE,
            "not_dispatched"
        )),
        "a roster OPEN refused by the rotation's drain is retryable, not DEVICE_REJECTED"
    );
    assert!(fixture.session_alive());
}

/// M6-C204 control: a `GOAWAY` while no attempt freezes admission (here the
/// attempt is only preparing, so it is the connector shutting down) stays
/// `DEVICE_REJECTED`, and so does any other refusal during a freeze.
#[tokio::test]
async fn m6c204_a_goaway_outside_a_freeze_and_other_refusals_stay_device_rejected() {
    let mut fixture = FreezeFixture::new("m6c204-control", false);
    assert_eq!(fixture.phase(), RotationPhase::Preparing);
    let (stream_id, operation_id, open_id, mut receiver) =
        fixture.admit_unary_echo(UNARY_BODY).await;
    fixture
        .connector_rejected_goaway(stream_id, &operation_id, &open_id)
        .await;
    assert_eq!(
        unary_failure(&mut receiver),
        Some(("DEVICE_REJECTED", "not_dispatched"))
    );

    let (stream_id, operation_id, open_id, mut receiver) =
        fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.quiesce_roster(&[STREAM_ID, stream_id]);
    fixture
        .actor
        .inbound_control(
            fixture.key.clone(),
            ControlMessage::Rejected(Rejected::new(
                "connector-export-denied",
                open_id,
                fixture.key.session_id.clone(),
                fixture.key.epoch,
                stream_id,
                operation_id,
                "EXPORT_DENIED",
                "service is not locally allowlisted",
            )),
        )
        .await;
    assert_eq!(
        unary_failure(&mut receiver),
        Some(("DEVICE_REJECTED", "not_dispatched"))
    );
}

/// M6-C205: an echo whose DATA and FIN were never queued -- its challenge
/// never answered -- provably did not run, so the operation timeout answers
/// it `not_dispatched`.
#[tokio::test]
async fn m6c205_an_undispatched_echo_past_the_operation_timeout_is_not_dispatched() {
    let mut fixture = FreezeFixture::new("m6c205-expire", false);
    let (stream_id, _, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    let timeout = fixture.actor.options.limits.operation_timeout;
    let past = Instant::now()
        .checked_sub(timeout + StdDuration::from_secs(1))
        .expect("the host clock has run longer than the operation timeout");
    fixture.set_unary_created_at(stream_id, past);
    let key = fixture.key.clone();
    fixture.actor.expire_pending_echoes(&key);
    assert_eq!(
        unary_failure(&mut receiver),
        Some(("REVERSE_CHANNEL_INTERRUPTED", "not_dispatched"))
    );
}

/// M6-C205 control: once DATA and FIN are queued the device may have run
/// the echo, so the operation timeout keeps `unknown`.
#[tokio::test]
async fn m6c205_a_dispatched_echo_past_the_operation_timeout_stays_unknown() {
    let mut fixture = FreezeFixture::new("m6c205-expire-dispatched", false);
    let (stream_id, _, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.authorize_unary_echo(stream_id);
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 2);
    let timeout = fixture.actor.options.limits.operation_timeout;
    let past = Instant::now()
        .checked_sub(timeout + StdDuration::from_secs(1))
        .expect("the host clock has run longer than the operation timeout");
    fixture.set_unary_created_at(stream_id, past);
    let key = fixture.key.clone();
    fixture.actor.expire_pending_echoes(&key);
    assert_eq!(
        unary_failure(&mut receiver),
        Some(("REVERSE_CHANNEL_INTERRUPTED", "unknown"))
    );
}

/// M6-C205, session end: closing the session answers a never-dispatched
/// echo `not_dispatched` and a dispatched one `unknown`.
#[tokio::test]
async fn m6c205_a_session_end_answers_undispatched_echoes_not_dispatched() {
    let mut fixture = FreezeFixture::new("m6c205-close", false);
    let (dispatched, _, _, mut dispatched_rx) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.authorize_unary_echo(dispatched);
    let (_, _, _, mut undispatched_rx) = fixture.admit_unary_echo(UNARY_BODY).await;
    let key = fixture.key.clone();
    fixture.actor.close_session(&key, "TEST_SESSION_END").await;
    assert_eq!(
        unary_failure(&mut undispatched_rx),
        Some(("REVERSE_CHANNEL_INTERRUPTED", "not_dispatched"))
    );
    assert_eq!(
        unary_failure(&mut dispatched_rx),
        Some(("REVERSE_CHANNEL_INTERRUPTED", "unknown"))
    );
}

/// M6-C205, carrier loss: losing the active data carrier answers a
/// never-dispatched echo `not_dispatched` and a dispatched one `unknown`.
#[tokio::test]
async fn m6c205_losing_the_data_carrier_answers_undispatched_echoes_not_dispatched() {
    let mut fixture = FreezeFixture::new("m6c205-carrier", false);
    let (dispatched, _, _, mut dispatched_rx) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.authorize_unary_echo(dispatched);
    let (_, _, _, mut undispatched_rx) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture
        .actor
        .disconnect_data(fixture.old_carrier.clone())
        .await;
    assert_eq!(
        unary_failure(&mut undispatched_rx),
        Some(("REVERSE_CHANNEL_INTERRUPTED", "not_dispatched"))
    );
    assert_eq!(
        unary_failure(&mut dispatched_rx),
        Some(("REVERSE_CHANNEL_INTERRUPTED", "unknown"))
    );
}

/// M6-C207: an authorizing result held across a freeze longer than the
/// challenge window and the read's 5 s bound is read again at flush, not
/// refused `AUTHORIZATION_REVOKED`.  The fresh read still authorizes, but the
/// lapsed challenge can no longer be confirmed, so the consumer gets the
/// retryable `ROTATION_FREEZE`/`not_dispatched` and the connector is told.
#[tokio::test]
async fn m6c207_a_result_held_past_its_bounds_is_read_again_not_revoked() {
    let mut fixture = FreezeFixture::new("m6c207-lapsed", false);
    let (stream_id, _, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.quiesce_roster(&[STREAM_ID, stream_id]);
    // The default challenge window (2 s); the challenge and its read are 6 s
    // old when the writer resumes.
    let challenge = fixture.unary_challenge(
        stream_id,
        StdDuration::from_secs(6),
        StdDuration::from_secs(2),
    );
    let challenge_id = challenge.challenge_id.clone();
    let held = fixture.authorizing_result(Duration::seconds(6));
    fixture
        .actor
        .finish_device_challenge(fixture.key.clone(), challenge, held);
    assert!(
        receiver.try_recv().is_err(),
        "held, not answered, while frozen"
    );
    fixture
        .commit_with_roster(&[(STREAM_ID, 0), (stream_id, 0)])
        .await;
    assert_eq!(
        unary_failure(&mut receiver),
        None,
        "a stale held result must be read again, not refused as revoked"
    );
    let (key, reread, _catalog_result) = fixture.next_challenge_read().await;
    assert_eq!(reread.challenge_id, challenge_id);
    // The catalog still authorizes (a fresh read, valid for 5 s from now).
    let fresh = fixture.authorizing_result(Duration::zero());
    fixture.actor.finish_device_challenge(key, reread, fresh);
    assert_eq!(
        unary_failure(&mut receiver),
        Some((
            super::freeze_hold::ROTATION_FREEZE_ECHO_CODE,
            "not_dispatched"
        ))
    );
    let control = fixture.drain_control();
    assert!(control.iter().any(|message| matches!(
        message,
        ControlMessage::AuthorizationInvalidated(invalidated)
            if invalidated.stream_id == stream_id && invalidated.reason == "authorization expired"
    )));
    assert!(
        !control
            .iter()
            .any(|message| matches!(message, ControlMessage::AuthorizationConfirmed(_))),
        "a lapsed challenge is never confirmed"
    );
    assert!(
        !fixture
            .session()
            .pending
            .get(&stream_id)
            .is_some_and(|pending| pending.exchange.dispatched())
    );
}

/// M6-C207: where the challenge window is still open and only the held
/// read's 5 s bound passed, the fresh read lets the echo be dispatched.
#[tokio::test]
async fn m6c207_a_stale_held_read_with_an_open_challenge_is_dispatched_after_a_fresh_read() {
    let mut fixture = FreezeFixture::new("m6c207-served", false);
    let (stream_id, _, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.quiesce_roster(&[STREAM_ID, stream_id]);
    let challenge = fixture.unary_challenge(
        stream_id,
        StdDuration::from_secs(6),
        StdDuration::from_secs(30),
    );
    let held = fixture.authorizing_result(Duration::seconds(6));
    fixture
        .actor
        .finish_device_challenge(fixture.key.clone(), challenge, held);
    fixture
        .commit_with_roster(&[(STREAM_ID, 0), (stream_id, 0)])
        .await;
    assert_eq!(unary_failure(&mut receiver), None);
    let (key, reread, _catalog_result) = fixture.next_challenge_read().await;
    let fresh = fixture.authorizing_result(Duration::zero());
    fixture.actor.finish_device_challenge(key, reread, fresh);
    let new_generation = fixture.attempt.new_generation;
    assert_eq!(
        sequenced(&drain_data(&mut fixture.candidate_rx)),
        vec![
            (FrameKind::Data, 1, new_generation),
            (FrameKind::Fin, 2, new_generation)
        ],
        "the held echo is dispatched once, on the activated carrier"
    );
    assert!(
        receiver.try_recv().is_err(),
        "dispatched, awaiting the reply"
    );
}

/// M6-C207 control: a grant revoked during the freeze is still refused.  The
/// fresh read is the fixture's real (empty) memory catalog, which has no
/// grant, and the answer is `AUTHORIZATION_REVOKED` from that read.
#[tokio::test]
async fn m6c207_a_grant_revoked_during_the_freeze_is_still_refused() {
    let mut fixture = FreezeFixture::new("m6c207-revoked", false);
    let (stream_id, _, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.quiesce_roster(&[STREAM_ID, stream_id]);
    let challenge = fixture.unary_challenge(
        stream_id,
        StdDuration::from_secs(6),
        StdDuration::from_secs(2),
    );
    let held = fixture.authorizing_result(Duration::seconds(6));
    fixture
        .actor
        .finish_device_challenge(fixture.key.clone(), challenge, held);
    fixture
        .commit_with_roster(&[(STREAM_ID, 0), (stream_id, 0)])
        .await;
    assert_eq!(
        unary_failure(&mut receiver),
        None,
        "the stale held result is read again, not applied"
    );
    let (key, reread, catalog_result) = fixture.next_challenge_read().await;
    assert!(
        matches!(&catalog_result, Ok((None, _, _, _))),
        "the catalog has no grant for this consumer"
    );
    fixture
        .actor
        .finish_device_challenge(key, reread, catalog_result);
    assert_eq!(
        unary_failure(&mut receiver),
        Some(("AUTHORIZATION_REVOKED", "not_dispatched"))
    );
    assert!(fixture.drain_control().iter().any(|message| matches!(
        message,
        ControlMessage::AuthorizationInvalidated(invalidated)
            if invalidated.stream_id == stream_id && invalidated.reason == "grant unavailable"
    )));
    assert!(
        !sequenced(&drain_data(&mut fixture.candidate_rx))
            .iter()
            .any(|(kind, _, _)| *kind == FrameKind::Data),
        "a revoked grant is never dispatched"
    );
}

/// M6-C207 control: a held refusal is applied as it stands when the writer
/// resumes, with no second read.
#[tokio::test]
async fn m6c207_a_held_refusal_is_applied_without_a_second_read() {
    let mut fixture = FreezeFixture::new("m6c207-held-refusal", false);
    let (stream_id, _, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.quiesce_roster(&[STREAM_ID, stream_id]);
    let challenge = fixture.unary_challenge(
        stream_id,
        StdDuration::from_secs(6),
        StdDuration::from_secs(2),
    );
    let identity = fixture.session().identity.clone();
    fixture.actor.finish_device_challenge(
        fixture.key.clone(),
        challenge,
        Ok((None, None, Some(identity), None)),
    );
    fixture
        .commit_with_roster(&[(STREAM_ID, 0), (stream_id, 0)])
        .await;
    assert_eq!(
        unary_failure(&mut receiver),
        Some(("AUTHORIZATION_REVOKED", "not_dispatched")),
        "the held refusal is answered when the writer resumes"
    );
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    while let Ok(command) = fixture.actor.rx.try_recv() {
        assert!(
            !matches!(command, super::Command::ChallengeAuthorized { .. }),
            "a held refusal is not read again"
        );
    }
}

/// M6-C207 scope: the freeze answer is only for a result a freeze held.  A
/// challenge that was never held, whose window lapsed before its result
/// arrived, is not answered `ROTATION_FREEZE`; since M6-C211 it is the
/// retryable `AUTHORIZATION_UNAVAILABLE`, not `AUTHORIZATION_REVOKED`.
#[tokio::test]
async fn m6c207_a_lapsed_challenge_never_held_by_a_freeze_is_not_a_freeze_answer() {
    let mut fixture = FreezeFixture::new("m6c207-never-held", false);
    assert_eq!(fixture.phase(), RotationPhase::Preparing);
    let (stream_id, _, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    let challenge = fixture.unary_challenge(
        stream_id,
        StdDuration::from_secs(3),
        StdDuration::from_secs(2),
    );
    let fresh = fixture.authorizing_result(Duration::zero());
    fixture
        .actor
        .finish_device_challenge(fixture.key.clone(), challenge, fresh);
    assert_eq!(
        unary_failure(&mut receiver),
        Some(("AUTHORIZATION_UNAVAILABLE", "not_dispatched")),
        "only a result held by a freeze may be answered ROTATION_FREEZE"
    );
}

/// M6-C207: a held result whose read is still valid (1 s old) but whose
/// challenge window lapsed (3 s old against 2 s) is read again too, so a
/// grant revoked during the freeze is refused by that read.  Without the
/// window check the held result would be applied and answered as a freeze.
#[tokio::test]
async fn m6c207_a_held_result_with_only_its_challenge_window_lapsed_is_read_again() {
    let mut fixture = FreezeFixture::new("m6c207-window-only", false);
    let (stream_id, _, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.quiesce_roster(&[STREAM_ID, stream_id]);
    let challenge = fixture.unary_challenge(
        stream_id,
        StdDuration::from_secs(3),
        StdDuration::from_secs(2),
    );
    let held = fixture.authorizing_result(Duration::seconds(1));
    fixture
        .actor
        .finish_device_challenge(fixture.key.clone(), challenge, held);
    fixture
        .commit_with_roster(&[(STREAM_ID, 0), (stream_id, 0)])
        .await;
    assert_eq!(
        unary_failure(&mut receiver),
        None,
        "a held result past its challenge window is read again"
    );
    let (key, reread, catalog_result) = fixture.next_challenge_read().await;
    assert!(
        matches!(&catalog_result, Ok((None, _, _, _))),
        "the catalog has no grant for this consumer"
    );
    fixture
        .actor
        .finish_device_challenge(key, reread, catalog_result);
    assert_eq!(
        unary_failure(&mut receiver),
        Some(("AUTHORIZATION_REVOKED", "not_dispatched"))
    );
    assert!(fixture.drain_control().iter().any(|message| matches!(
        message,
        ControlMessage::AuthorizationInvalidated(invalidated)
            if invalidated.stream_id == stream_id && invalidated.reason == "grant unavailable"
    )));
}

// Task row M6-C210: a consumer stream OPEN in the frozen roster that the
// connector refused.  Nothing on the stream ran, so its consumer is answered
// at once, with the unary echo's mapping, while the roster entry and its
// no-stream FORGET still wait for the attempt.

impl FreezeFixture {
    /// Make the fixture stream a pending OPEN as admission leaves it: not yet
    /// authorized, because the connector's challenge follows its admission.
    fn make_pending_unauthorized(&mut self) {
        self.actor
            .sessions
            .get_mut(&self.key.scope())
            .and_then(|session| session.streams.get_mut(&STREAM_ID))
            .expect("fixture stream")
            .authorized_until = None;
    }

    async fn connector_rejected_stream(&mut self, code: &str, reason: &str) {
        self.actor
            .inbound_control(
                self.key.clone(),
                ControlMessage::Rejected(Rejected::new(
                    "connector-rejected-stream",
                    OPEN_MESSAGE_ID,
                    self.key.session_id.clone(),
                    self.key.epoch,
                    STREAM_ID,
                    OPERATION_ID,
                    code,
                    reason,
                )),
            )
            .await;
    }

    fn open_refusal(&self) -> Option<&'static str> {
        self.stream().open_refusal.get().copied()
    }
}

fn record_failure(
    receiver: &mut oneshot::Receiver<Result<Vec<u8>, EchoOutcome>>,
) -> Option<(&'static str, &'static str)> {
    match receiver.try_recv() {
        Ok(Err(EchoOutcome::Failure { code, execution })) => Some((code, execution)),
        _ => None,
    }
}

/// M6-C210: an echo stream or `http-forward/1` stream whose roster OPEN the
/// connector refused `GOAWAY` during a freeze is answered now: its parked
/// record `ROTATION_FREEZE`/`not_dispatched`, its `closed` fired and the
/// refusal published for the consumer adapter.  Before the fix nothing was
/// answered until the attempt ended, and then the record got
/// `REVERSE_CHANNEL_INTERRUPTED`/`unknown`.  The roster is unchanged, no
/// FORGET is published inside the attempt, and nothing is ever sent.
#[tokio::test]
async fn m6c210_a_roster_stream_open_refused_goaway_during_a_freeze_is_answered_now() {
    for http in [false, true] {
        let label = if http { "m6c210-http" } else { "m6c210-echo" };
        let mut fixture = FreezeFixture::new(label, true);
        let watchers = http.then(|| attach_http(&mut fixture));
        fixture.make_pending_unauthorized();
        fixture.quiesce();
        let mut record = fixture.write(b"never-sent");
        assert_eq!(record_failure(&mut record), None, "{label}: parked");
        let closed = fixture.stream().closed.clone();
        fixture
            .connector_rejected_stream(
                tunnel_protocol::open_refusal::CONNECTOR_DRAINING.code(),
                tunnel_protocol::open_refusal::CONNECTOR_DRAINING.reason(),
            )
            .await;
        assert_eq!(
            record_failure(&mut record),
            Some((
                super::freeze_hold::ROTATION_FREEZE_ECHO_CODE,
                "not_dispatched"
            )),
            "{label}: the parked record is answered as the rotation's refusal"
        );
        assert_eq!(
            fixture.open_refusal(),
            Some(super::freeze_hold::ROTATION_FREEZE_ECHO_CODE),
            "{label}"
        );
        assert!(
            closed.is_cancelled(),
            "{label}: the consumer is released now"
        );
        // A record written after the release is refused at once, never
        // parked on a stream that can no longer run it.
        let mut late = fixture.write(b"after-release");
        assert_eq!(
            record_failure(&mut late),
            Some(("STREAM_NOT_FOUND", "not_dispatched")),
            "{label}: a released stream takes no new record"
        );
        if http {
            // A read issued after the release ends at once rather than
            // parking until the FORGET.
            let (reply, mut read) = oneshot::channel();
            let key = fixture.key.clone();
            fixture
                .actor
                .read_http_stream(&key, STREAM_ID, OPERATION_ID, reply);
            assert!(
                matches!(read.try_recv(), Ok(super::HttpRead::Closed)),
                "{label}"
            );
        }
        assert!(
            fixture.session().streams.contains_key(&STREAM_ID),
            "{label}: the roster entry stays until the attempt ends"
        );
        assert!(
            FreezeFixture::stream_forgets(&fixture.drain_control()).is_empty(),
            "{label}: no FORGET inside the attempt"
        );
        assert!(fixture.complete_barrier().is_empty());
        fixture.connector_frozen(0).await;
        fixture.connector_drained().await;
        fixture.connector_committed().await;
        fixture.retire_old_carrier().await;
        assert!(fixture.actor.flush_owner_stream_forgets(&fixture.key));
        assert!(
            fixture.drain_control().iter().any(|message| matches!(
                message,
                ControlMessage::StreamForget(forget) if forget.stream_id == STREAM_ID
            )),
            "{label}: reclaimed once the roster is released"
        );
        assert!(
            !fixture.session().streams.contains_key(&STREAM_ID),
            "{label}"
        );
        assert!(
            sequenced(&drain_data(&mut fixture.old_rx)).is_empty()
                && sequenced(&drain_data(&mut fixture.candidate_rx)).is_empty(),
            "{label}: nothing was ever sent on the refused stream"
        );
        drop(watchers);
    }
}

/// M6-C210 control: a `GOAWAY` outside a freeze (the connector shutting down)
/// and any other refusal during one keep `DEVICE_REJECTED`, and the
/// connector's capacity refusal keeps `RESOURCE_EXHAUSTED`.  All of them are
/// `not_dispatched`: the OPEN was refused, so nothing ran.
#[tokio::test]
async fn m6c210_other_stream_open_refusals_keep_their_answers() {
    let goaway = tunnel_protocol::open_refusal::CONNECTOR_DRAINING;
    for (label, freeze, code, reason, expected) in [
        (
            "m6c210-goaway-unfrozen",
            false,
            goaway.code(),
            goaway.reason(),
            "DEVICE_REJECTED",
        ),
        (
            "m6c210-export-denied",
            true,
            "EXPORT_DENIED",
            "service is not locally allowlisted",
            "DEVICE_REJECTED",
        ),
        (
            "m6c210-capacity",
            true,
            "RESOURCE_EXHAUSTED",
            "stream limit reached",
            "RESOURCE_EXHAUSTED",
        ),
    ] {
        let mut fixture = FreezeFixture::new(label, true);
        fixture.make_pending_unauthorized();
        if freeze {
            fixture.quiesce();
        } else {
            assert_eq!(fixture.phase(), RotationPhase::Preparing);
        }
        let mut record = fixture.write(b"never-sent");
        let closed = fixture.stream().closed.clone();
        fixture.connector_rejected_stream(code, reason).await;
        assert_eq!(
            record_failure(&mut record),
            Some((expected, "not_dispatched")),
            "{label}"
        );
        assert!(closed.is_cancelled(), "{label}");
        if let Some(stream) = fixture.session().streams.get(&STREAM_ID) {
            assert_eq!(
                stream.open_refusal.get().copied(),
                Some(expected),
                "{label}"
            );
        } else {
            assert!(
                !freeze,
                "{label}: only an unfrozen refusal is forgotten at once"
            );
        }
    }
}

/// M6-C210 control: a `REJECTED` for a stream the connector already admitted
/// (not a pending OPEN) changes nothing: the consumer is not released and no
/// refusal is published.
#[tokio::test]
async fn m6c210_a_rejected_for_an_admitted_stream_answers_nothing() {
    let mut fixture = FreezeFixture::new("m6c210-admitted", false);
    fixture.quiesce();
    let closed = fixture.stream().closed.clone();
    let goaway = tunnel_protocol::open_refusal::CONNECTOR_DRAINING;
    fixture
        .connector_rejected_stream(goaway.code(), goaway.reason())
        .await;
    assert!(!closed.is_cancelled());
    assert_eq!(fixture.open_refusal(), None);
}

// Task row M6-C211: unary challenge failures that are not revocations are
// not answered `AUTHORIZATION_REVOKED`; a read that shows a revocation still
// is.

/// M6-C211: a catalog error during the challenge read is answered as admission
/// answers a catalog outage, `AUTHORIZATION_UNAVAILABLE`/`not_dispatched`,
/// outside a freeze and when a freeze held it.
#[tokio::test]
async fn m6c211_a_catalog_error_is_unavailable_not_revoked() {
    for held in [false, true] {
        let label = if held {
            "m6c211-catalog-held"
        } else {
            "m6c211-catalog"
        };
        let mut fixture = FreezeFixture::new(label, false);
        let (stream_id, _, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
        if held {
            fixture.quiesce_roster(&[STREAM_ID, stream_id]);
        }
        let challenge = fixture.unary_challenge(
            stream_id,
            StdDuration::from_millis(10),
            StdDuration::from_secs(2),
        );
        fixture.actor.finish_device_challenge(
            fixture.key.clone(),
            challenge,
            Err("catalog unavailable".to_owned()),
        );
        if held {
            assert_eq!(unary_failure(&mut receiver), None, "{label}: held");
            fixture
                .commit_with_roster(&[(STREAM_ID, 0), (stream_id, 0)])
                .await;
        }
        assert_eq!(
            unary_failure(&mut receiver),
            Some(("AUTHORIZATION_UNAVAILABLE", "not_dispatched")),
            "{label}"
        );
        // The commit helper drains control itself, so the connector's
        // message is checked where it is still queued.
        if !held {
            assert!(
                fixture.drain_control().iter().any(|message| matches!(
                    message,
                    ControlMessage::AuthorizationInvalidated(invalidated)
                        if invalidated.stream_id == stream_id
                            && invalidated.reason == "authorization unavailable"
                )),
                "{label}: the connector is told as before"
            );
        }
    }
}

/// M6-C211: a challenge window that lapses outside a freeze, with the read
/// still authorizing, is the retryable `AUTHORIZATION_UNAVAILABLE`: the
/// challenge cannot be confirmed, nothing is dispatched, the connector is told
/// "authorization expired", and nothing says revoked.
#[tokio::test]
async fn m6c211_a_lapsed_window_outside_a_freeze_is_unavailable_not_revoked() {
    let mut fixture = FreezeFixture::new("m6c211-lapsed", false);
    assert_eq!(fixture.phase(), RotationPhase::Preparing);
    let (stream_id, _, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    let challenge = fixture.unary_challenge(
        stream_id,
        StdDuration::from_secs(3),
        StdDuration::from_secs(2),
    );
    let fresh = fixture.authorizing_result(Duration::zero());
    fixture
        .actor
        .finish_device_challenge(fixture.key.clone(), challenge, fresh);
    assert_eq!(
        unary_failure(&mut receiver),
        Some(("AUTHORIZATION_UNAVAILABLE", "not_dispatched"))
    );
    let control = fixture.drain_control();
    assert!(control.iter().any(|message| matches!(
        message,
        ControlMessage::AuthorizationInvalidated(invalidated)
            if invalidated.stream_id == stream_id && invalidated.reason == "authorization expired"
    )));
    assert!(
        !control
            .iter()
            .any(|message| matches!(message, ControlMessage::AuthorizationConfirmed(_))),
        "a lapsed challenge is never confirmed"
    );
    assert!(
        sequenced(&drain_data(&mut fixture.old_rx)).is_empty(),
        "nothing is dispatched"
    );
}

/// M6-C211 control: revocation stays strict.  A read showing the grant gone,
/// its revision moved or the device credential gone is `AUTHORIZATION_REVOKED`
/// -- including when the challenge window has lapsed too -- and so is a lapse
/// of the consumer's own token, which is not only the window.
#[tokio::test]
async fn m6c211_a_read_showing_a_revocation_is_still_revoked() {
    for (label, window_lapsed) in [
        ("m6c211-no-grant", false),
        ("m6c211-no-grant-lapsed", true),
        ("m6c211-revision", false),
        ("m6c211-no-device", false),
        ("m6c211-token-lapsed", true),
    ] {
        let mut fixture = FreezeFixture::new(label, false);
        let (stream_id, _, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
        let age = if window_lapsed {
            StdDuration::from_secs(3)
        } else {
            StdDuration::from_millis(10)
        };
        let challenge = fixture.unary_challenge(stream_id, age, StdDuration::from_secs(2));
        let mut result = fixture.authorizing_result(Duration::zero());
        let (expected_reason, _) = match label {
            "m6c211-no-grant" | "m6c211-no-grant-lapsed" => {
                if let Ok((grant, _, _, _)) = &mut result {
                    *grant = None;
                }
                ("grant unavailable", ())
            }
            "m6c211-revision" => {
                if let Ok((Some(grant), _, _, _)) = &mut result {
                    grant.revision += 1;
                }
                ("authorization changed", ())
            }
            "m6c211-no-device" => {
                if let Ok((_, _, identity, _)) = &mut result {
                    *identity = None;
                }
                ("device authorization unavailable", ())
            }
            _ => {
                fixture
                    .actor
                    .sessions
                    .get_mut(&fixture.key.scope())
                    .and_then(|session| session.pending.get_mut(&stream_id))
                    .expect("finite echo is pending")
                    .consumer_expires_at = Utc::now() - Duration::seconds(1);
                ("authorization expired", ())
            }
        };
        fixture
            .actor
            .finish_device_challenge(fixture.key.clone(), challenge, result);
        assert_eq!(
            unary_failure(&mut receiver),
            Some(("AUTHORIZATION_REVOKED", "not_dispatched")),
            "{label}"
        );
        assert!(
            fixture.drain_control().iter().any(|message| matches!(
                message,
                ControlMessage::AuthorizationInvalidated(invalidated)
                    if invalidated.stream_id == stream_id && invalidated.reason == expected_reason
            )),
            "{label}: {expected_reason}"
        );
    }
}

// Task row M6-C214: unary challenge outcomes that are not revocations --
// an ownership loss, an owner lease inside its safety margin, and a bound
// that passes between the checks and the send -- are not answered
// `AUTHORIZATION_REVOKED`; a lapsed consumer token still is.

impl FreezeFixture {
    /// Apply `result` to a fresh unary echo's challenge of `age` (lifetime
    /// 2 s), optionally after `adjust` edits the pending echo, and return
    /// the consumer's answer, the connector's invalidation reason and
    /// whether anything was confirmed or dispatched.
    async fn m6c214_apply(
        &mut self,
        age: StdDuration,
        result: impl FnOnce(&Self) -> super::ChallengeAuthorizationResult,
        adjust: impl FnOnce(&mut super::PendingEcho),
    ) -> (Option<(&'static str, &'static str)>, Option<String>, bool) {
        let (stream_id, _, _, mut receiver) = self.admit_unary_echo(UNARY_BODY).await;
        adjust(
            self.actor
                .sessions
                .get_mut(&self.key.scope())
                .and_then(|session| session.pending.get_mut(&stream_id))
                .expect("finite echo is pending"),
        );
        let challenge = self.unary_challenge(stream_id, age, StdDuration::from_secs(2));
        let result = result(self);
        self.actor
            .finish_device_challenge(self.key.clone(), challenge, result);
        let control = self.drain_control();
        let reason = control.iter().find_map(|message| match message {
            ControlMessage::AuthorizationInvalidated(invalidated)
                if invalidated.stream_id == stream_id =>
            {
                Some(invalidated.reason.clone())
            }
            _ => None,
        });
        let confirmed = control
            .iter()
            .any(|message| matches!(message, ControlMessage::AuthorizationConfirmed(_)));
        let dispatched = !sequenced(&drain_data(&mut self.old_rx)).is_empty();
        (
            unary_failure(&mut receiver),
            reason,
            confirmed || dispatched,
        )
    }
}

/// M6-C214: a challenge read that finds no owner claim (this relay lost the
/// device's ownership) answers the retryable `PEER_UNAVAILABLE`/
/// `not_dispatched` admission gives an owner that is not ready; the connector
/// is told "owner unavailable" as before.
#[tokio::test]
async fn m6c214_a_read_finding_no_owner_claim_is_owner_not_ready_not_revoked() {
    let mut fixture = FreezeFixture::new("m6c214-no-owner", false);
    let answer = fixture
        .m6c214_apply(
            StdDuration::from_millis(10),
            |fixture| {
                let mut result = fixture.authorizing_result(Duration::zero());
                if let Ok((_, owner, _, _)) = &mut result {
                    *owner = None;
                }
                result
            },
            |_| {},
        )
        .await;
    assert_eq!(
        answer,
        (
            Some(("PEER_UNAVAILABLE", "not_dispatched")),
            Some("owner unavailable".to_owned()),
            false
        )
    );
}

/// M6-C214: an owner lease inside its safety margin when the challenge is
/// applied (the owner deadline already passed) answers `PEER_UNAVAILABLE`,
/// whether or not the challenge window lapsed too; the connector is told
/// "authorization expired" and nothing is confirmed or dispatched.
#[tokio::test]
async fn m6c214_an_owner_lease_inside_its_margin_is_owner_not_ready_not_revoked() {
    for (label, age) in [
        ("m6c214-owner-margin", StdDuration::from_millis(10)),
        ("m6c214-owner-margin-lapsed", StdDuration::from_secs(3)),
    ] {
        let mut fixture = FreezeFixture::new(label, false);
        let answer = fixture
            .m6c214_apply(
                age,
                |fixture| {
                    let mut result = fixture.authorizing_result(Duration::zero());
                    if let Ok((_, _, _, owner_deadline)) = &mut result {
                        *owner_deadline = Some(Instant::now());
                    }
                    result
                },
                |_| {},
            )
            .await;
        assert_eq!(
            answer,
            (
                Some(("PEER_UNAVAILABLE", "not_dispatched")),
                Some("authorization expired".to_owned()),
                false
            ),
            "{label}"
        );
    }
}

/// M6-C214: a bound that passes between the checks and the send in
/// `finish_device_challenge` is the same lapse by another route: the owner
/// lease's wall-clock margin answers `PEER_UNAVAILABLE`, and the challenge
/// window (the dispatch deadline, made to pass by the test hook) answers
/// `AUTHORIZATION_UNAVAILABLE`.  Nothing is confirmed or dispatched.
#[tokio::test]
async fn m6c214_a_bound_passing_before_the_send_is_not_a_revocation() {
    // The owner lease: its instant deadline is open, its wall-clock lease is
    // already inside the safety margin.
    let mut fixture = FreezeFixture::new("m6c214-race-owner", false);
    let answer = fixture
        .m6c214_apply(
            StdDuration::from_millis(10),
            |fixture| {
                let mut result = fixture.authorizing_result(Duration::zero());
                if let Ok((_, Some(owner), _, _)) = &mut result {
                    owner.lease_expires_at = Utc::now() + Duration::milliseconds(1);
                }
                result
            },
            |_| {},
        )
        .await;
    assert_eq!(
        answer,
        (
            Some(("PEER_UNAVAILABLE", "not_dispatched")),
            Some("authorization expired".to_owned()),
            false
        ),
        "owner lease"
    );

    // The challenge window: 50 ms left at the checks, 120 ms blocked before
    // the send.
    let mut fixture = FreezeFixture::new("m6c214-race-window", false);
    fixture.actor.dispatch_race_delay = Some(StdDuration::from_millis(120));
    let answer = fixture
        .m6c214_apply(
            StdDuration::from_millis(1_950),
            |fixture| fixture.authorizing_result(Duration::zero()),
            |_| {},
        )
        .await;
    assert_eq!(
        answer,
        (
            Some(("AUTHORIZATION_UNAVAILABLE", "not_dispatched")),
            Some("authorization expired".to_owned()),
            false
        ),
        "challenge window"
    );
}

/// M6-C214 control: revocation stays strict at the send too.  A consumer
/// token that lapses between the checks and the send is still
/// `AUTHORIZATION_REVOKED`, and without the hook the same challenge is
/// dispatched (the fixture can go green).
#[tokio::test]
async fn m6c214_a_token_passing_before_the_send_is_still_revoked() {
    let mut fixture = FreezeFixture::new("m6c214-race-token", false);
    fixture.actor.dispatch_race_delay = Some(StdDuration::from_millis(120));
    let answer = fixture
        .m6c214_apply(
            StdDuration::from_millis(10),
            |fixture| fixture.authorizing_result(Duration::zero()),
            |pending| pending.consumer_expires_at = Utc::now() + Duration::milliseconds(60),
        )
        .await;
    assert_eq!(
        answer,
        (
            Some(("AUTHORIZATION_REVOKED", "not_dispatched")),
            Some("authorization expired".to_owned()),
            false
        )
    );

    let mut fixture = FreezeFixture::new("m6c214-race-none", false);
    let answer = fixture
        .m6c214_apply(
            StdDuration::from_millis(10),
            |fixture| fixture.authorizing_result(Duration::zero()),
            |_| {},
        )
        .await;
    assert_eq!(
        answer,
        (None, None, true),
        "an open challenge is dispatched"
    );
}

/// M6-C214: the lapse classification, every bound.  Revocation-shaped bounds
/// win over the owner, the owner over the window.
#[test]
fn m6c214_lapsed_challenge_codes() {
    use super::{ChallengeBounds, lapsed_challenge_code};
    let open = ChallengeBounds {
        window: true,
        snapshot: true,
        token: true,
        owner: true,
        credential: true,
    };
    for held in [false, true] {
        for lapsed in [
            ChallengeBounds {
                token: false,
                ..open
            },
            ChallengeBounds {
                snapshot: false,
                ..open
            },
            ChallengeBounds {
                credential: false,
                ..open
            },
            ChallengeBounds {
                token: false,
                owner: false,
                window: false,
                ..open
            },
        ] {
            assert_eq!(
                lapsed_challenge_code(lapsed, held),
                "AUTHORIZATION_REVOKED",
                "{lapsed:?}"
            );
        }
        for lapsed in [
            ChallengeBounds {
                owner: false,
                ..open
            },
            ChallengeBounds {
                owner: false,
                window: false,
                ..open
            },
        ] {
            assert_eq!(
                lapsed_challenge_code(lapsed, held),
                "PEER_UNAVAILABLE",
                "{lapsed:?}"
            );
        }
    }
    let window = ChallengeBounds {
        window: false,
        ..open
    };
    assert_eq!(
        lapsed_challenge_code(window, false),
        "AUTHORIZATION_UNAVAILABLE"
    );
    assert_eq!(lapsed_challenge_code(window, true), "ROTATION_FREEZE");
}

/// Saturate the session's data lane, as the relay's own buffering would, and
/// return the bytes taken so the test can give them back.
fn m4_47_saturate_data_lane(fixture: &FreezeFixture) -> usize {
    let budget = fixture.session().queue_budget.clone();
    let room = budget.data_limit().saturating_sub(budget.used());
    assert!(budget.reserve_data(room), "saturate the data lane");
    assert!(budget.data_exhausted(), "no data-lane headroom remains");
    room
}

#[tokio::test]
async fn m4_47_overload_during_freeze_resets_only_after_activation() {
    let mut fixture = FreezeFixture::new("m4-47-frozen", false);
    let mut sent = fixture.write(b"sent");
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 1);
    fixture.quiesce();
    assert!(fixture.complete_barrier().is_empty());
    fixture.connector_frozen(1).await;
    let mut parked = fixture.write(b"parked");
    let budget = fixture.session().queue_budget.clone();
    let held = m4_47_saturate_data_lane(&fixture);
    let mut payload = 100u32.to_be_bytes().to_vec();
    payload.extend([1; 100]);
    let frame = Frame::data(
        fixture.key.epoch,
        fixture.attempt.old_generation,
        STREAM_ID,
        1,
        1,
        payload,
    );
    fixture
        .actor
        .inbound_m2_stream_data(fixture.old_carrier.clone(), frame, false)
        .await;
    assert!(
        fixture.session_alive(),
        "local pressure must not fence the device"
    );
    assert!(fixture.stream().terminal);
    for (waiter, expected) in [(&mut sent, "unknown"), (&mut parked, "not_dispatched")] {
        assert!(matches!(
            waiter.try_recv(),
            Ok(Err(EchoOutcome::Failure { code: "RESOURCE_EXHAUSTED", execution })) if execution == expected
        ));
    }
    let old = drain_data(&mut fixture.old_rx);
    assert!(sequenced(&old).is_empty());
    assert!(old.iter().any(|item| matches!(item,
        Observed::Frame(frame) if frame.kind == FrameKind::Ack && frame.ack == 1)));
    assert_eq!(fixture.relay_last_emitted(), 1);
    assert_eq!(fixture.stream().budget_bytes, 0);
    budget.release(held);
    fixture.connector_drained().await;
    fixture.connector_committed().await;
    let new = drain_data(&mut fixture.candidate_rx);
    assert_eq!(
        sequenced(&new),
        [(FrameKind::Reset, 2, fixture.attempt.new_generation)]
    );
    assert_eq!(
        fixture.stream().budget_bytes,
        2,
        "only RESET replay is retained"
    );
    fixture.retire_old_carrier().await;
    let peer = Frame::reset(
        fixture.key.epoch,
        fixture.attempt.new_generation,
        STREAM_ID,
        2,
        2,
        tunnel_protocol::reset_reason::ADAPTER_FAILURE,
    );
    fixture
        .actor
        .inbound_m2_stream_data(fixture.candidate_carrier.clone(), peer, false)
        .await;
    assert!(fixture.session_alive());
    drop(drain_data(&mut fixture.candidate_rx));
    let forgets = FreezeFixture::stream_forgets(&fixture.drain_control());
    assert_eq!(
        forgets.len(),
        1,
        "both directions reached their terminal cursor"
    );
    assert_eq!(budget.used(), 0);
}

/// Task row M4-47, site 2: a unary echo's response DATA arrives, valid and
/// inside its bounds, while the session's data lane is saturated by the
/// relay's own buffering.  Before the fix the refused charge folded into
/// `INVALID_SEQUENCE` and the whole device session was fenced, as if the
/// connector had violated the protocol.  Now only this exchange is given up:
/// its consumer is answered `RESOURCE_EXHAUSTED` with `unknown` execution
/// (the device ran it), the response is acknowledged and discarded, and the
/// exchange is forgotten as a completed one.
#[tokio::test]
async fn m4_47_a_unary_response_the_data_lane_cannot_hold_abandons_only_that_exchange() {
    let mut fixture = FreezeFixture::new("m4-47-unary-response", false);
    let (stream_id, operation_id, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.authorize_unary_echo(stream_id);
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 2);
    let room = m4_47_saturate_data_lane(&fixture);

    fixture
        .connector_echo_response(stream_id, UNARY_REPLY, 2)
        .await;

    assert!(
        fixture.session_alive(),
        "the relay's own backpressure must not fence the device session"
    );
    assert!(matches!(
        receiver.try_recv(),
        Ok(EchoOutcome::Failure {
            code: "RESOURCE_EXHAUSTED",
            execution: "unknown"
        })
    ));
    assert_eq!(
        acks_for(&drain_data(&mut fixture.old_rx), stream_id),
        vec![1, 2],
        "the discarded response DATA and the FIN are both acknowledged"
    );
    let forgets = FreezeFixture::stream_forgets(&fixture.drain_control());
    assert_eq!(forgets.len(), 1, "the exchange is forgotten");
    assert_eq!(forgets[0].stream_id, stream_id);
    assert_eq!(forgets[0].operation_id, operation_id);
    fixture.session().queue_budget.release(room);
}

/// Task row M4-47, site 3: the relay has confirmed a unary echo's
/// authorization and cannot queue the request because the data lane is
/// saturated.  Before the fix the call failed `REVERSE_CHANNEL_UNAVAILABLE`
/// and the relay closed both of the device's sockets.  Nothing reached the
/// device, so the call is now refused with the retryable
/// `RESOURCE_EXHAUSTED`, `not_dispatched`, and the relay ends its own
/// direction with a RESET on the reserved capacity; the session stays up.
#[tokio::test]
async fn m4_47_a_unary_request_refused_by_backpressure_is_not_dispatched_and_keeps_the_session() {
    let mut fixture = FreezeFixture::new("m4-47-unary-request", false);
    let (stream_id, operation_id, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    // On the real path the connector's challenge marks the OPEN admitted
    // (`begin_device_challenge`); the fixture applies the result directly.
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .and_then(|session| session.pending.get_mut(&stream_id))
        .expect("finite echo is pending")
        .connector
        .apply(crate::actor::UnaryConnectorEvent::Admitted);
    let room = m4_47_saturate_data_lane(&fixture);

    fixture.authorize_unary_echo(stream_id);

    assert!(
        fixture.session_alive(),
        "the relay's own backpressure must not end the device session"
    );
    assert!(matches!(
        receiver.try_recv(),
        Ok(EchoOutcome::Failure {
            code: "RESOURCE_EXHAUSTED",
            execution: "not_dispatched"
        })
    ));
    let items = drain_data(&mut fixture.old_rx);
    assert!(
        !items.iter().any(|item| matches!(item, Observed::Close)),
        "the data socket is not closed"
    );
    let generation = fixture.attempt.old_generation;
    assert_eq!(
        sequenced(&items),
        vec![(FrameKind::Reset, 1, generation)],
        "no request DATA or FIN; the relay ends its direction with RESET"
    );

    fixture
        .connector_frame(Frame::reset(
            1,
            generation,
            stream_id,
            1,
            1,
            tunnel_protocol::reset_reason::CANCELLED,
        ))
        .await;
    assert!(fixture.session_alive());
    let forgets = FreezeFixture::stream_forgets(&fixture.drain_control());
    assert_eq!(forgets.len(), 1, "the refused exchange is forgotten");
    assert_eq!(forgets[0].stream_id, stream_id);
    assert_eq!(forgets[0].operation_id, operation_id);
    fixture.session().queue_budget.release(room);
}

/// Make the fixture's session an M1 session, whose connector keeps no OPEN
/// journal and never ends a stream the relay stops using.
fn m4_47_make_m1(fixture: &mut FreezeFixture) {
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("fixture session")
        .profile = super::RuntimeProfile::M1;
}

/// Task row M4-47, site 2 on an M1 session (review of #242): M1 has no
/// abandon path, so a response the data lane cannot hold keeps the fence
/// rather than answering the consumer and leaving the exchange behind.
#[tokio::test]
async fn m4_47_on_m1_a_unary_response_the_data_lane_cannot_hold_keeps_the_fence() {
    let mut fixture = FreezeFixture::new("m4-47-m1-unary-response", false);
    let (stream_id, _, _, _receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture.authorize_unary_echo(stream_id);
    assert_eq!(sequenced(&drain_data(&mut fixture.old_rx)).len(), 2);
    m4_47_make_m1(&mut fixture);
    // The session is fenced, so the saturating charge is not given back.
    let _saturated = m4_47_saturate_data_lane(&fixture);

    fixture
        .connector_frame(Frame::data(
            1,
            fixture.attempt.old_generation,
            stream_id,
            1,
            2,
            UNARY_REPLY.to_vec(),
        ))
        .await;

    assert!(
        !fixture.session_alive(),
        "an M1 session keeps the fence: it cannot abandon the exchange"
    );
}

/// Task row M4-47, site 3 on an M1 session (review of #242).  The relay has
/// already queued AUTHORIZATION_CONFIRMED, and an M1 connector never sweeps a
/// stream the relay stops using, so answering only the call would leak one of
/// its `max_streams` slots per refusal.  M1 keeps the fence: the call fails
/// `REVERSE_CHANNEL_UNAVAILABLE` and the device's sockets are closed.
#[tokio::test]
async fn m4_47_on_m1_a_unary_request_refused_by_backpressure_keeps_the_fence() {
    let mut fixture = FreezeFixture::new("m4-47-m1-unary-request", false);
    let (stream_id, _, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    m4_47_make_m1(&mut fixture);
    let room = m4_47_saturate_data_lane(&fixture);

    fixture.authorize_unary_echo(stream_id);

    assert!(matches!(
        receiver.try_recv(),
        Ok(EchoOutcome::Failure {
            code: "REVERSE_CHANNEL_UNAVAILABLE",
            execution: "unknown"
        })
    ));
    let items = drain_data(&mut fixture.old_rx);
    assert!(
        items.iter().any(|item| matches!(item, Observed::Close)),
        "the M1 device's data socket is closed"
    );
    assert!(
        sequenced(&items).is_empty(),
        "no request DATA, FIN or RESET"
    );
    fixture.session().queue_budget.release(room);
}

/// Task row M4-47, site 3, the full-writer branch (review of #242): the
/// carrier's bounded channel has fewer than the two free slots the request's
/// DATA and FIN need, with budget to spare.  The call is refused
/// `RESOURCE_EXHAUSTED`, `not_dispatched`, neither frame is queued, the
/// session stays up, and the relay's RESET for the confirmed stream takes the
/// free slot.
#[tokio::test]
async fn m4_47_a_unary_request_refused_by_a_full_writer_is_not_dispatched() {
    let mut fixture = FreezeFixture::new("m4-47-unary-request-full", false);
    let (stream_id, _, _, mut receiver) = fixture.admit_unary_echo(UNARY_BODY).await;
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .and_then(|session| session.pending.get_mut(&stream_id))
        .expect("finite echo is pending")
        .connector
        .apply(crate::actor::UnaryConnectorEvent::Admitted);
    let data_tx = fixture
        .session()
        .data_tx()
        .cloned()
        .expect("the old carrier is the writer");
    let mut fillers = 0_usize;
    // Leave exactly one slot: room for the DATA but not its FIN, the case
    // a per-frame check would half-send.
    while data_tx.capacity() > 1 {
        let (barrier, _) = oneshot::channel();
        data_tx
            .try_send(DataOutbound::Barrier(barrier))
            .expect("a free slot");
        fillers += 1;
    }
    assert!(fillers > 0 && data_tx.capacity() == 1);
    assert!(!fixture.session().queue_budget.data_exhausted());

    fixture.authorize_unary_echo(stream_id);

    assert!(fixture.session_alive(), "a full writer is backpressure");
    assert!(matches!(
        receiver.try_recv(),
        Ok(EchoOutcome::Failure {
            code: "RESOURCE_EXHAUSTED",
            execution: "not_dispatched"
        })
    ));
    let items = drain_data(&mut fixture.old_rx);
    assert_eq!(
        items.len(),
        fillers + 1,
        "only the relay's RESET joined the fillers, in the one free slot"
    );
    assert_eq!(
        sequenced(&items),
        vec![(FrameKind::Reset, 1, fixture.attempt.old_generation)],
        "no request DATA or FIN; the refused call's stream is ended with RESET"
    );
}

/// M7-C266: a stopping relay cuts an exit on which only something old is open
/// before one with a call that began after the stop.
#[tokio::test]
async fn an_exit_with_only_old_streams_is_let_go_first() {
    for old_one in [true, false] {
        let mut fixture = FreezeFixture::new("leaving-order", false);
        let key = SessionKey::new(SessionIdentity {
            tenant_id: Uuid::from_u128(1),
            device_id: Uuid::from_u128(2),
            session_id: "other".to_owned(),
            epoch: 1,
        });
        let identity = super::stream_identity_tests::ec061_identity(&key, Utc::now());
        let (mut other, _control) = admitted_control_actor(identity, key.clone());
        let mut session = other.sessions.remove(&key.scope()).expect("session");
        let mut stream = |id| {
            fixture.add_stream(id);
            let session = fixture.actor.sessions.get_mut(&fixture.key.scope());
            session
                .and_then(|session| session.streams.remove(&id))
                .expect("stream")
        };
        let (old, new) = (stream(20), stream(21));
        session.next_stream_id = 21;
        session.streams.insert(20, old);
        fixture.actor.sessions.insert(key.scope(), session);
        let began = tokio::time::Instant::now();
        let (done, _gone) = oneshot::channel();
        fixture
            .actor
            .begin_leaving(began, StdDuration::from_secs(20), done);
        // The fixture's own stream is older still.
        if old_one {
            fixture.add_stream(fixture.session().next_stream_id);
        } else {
            let session = fixture.actor.sessions.get_mut(&key.scope());
            session.expect("session").streams.insert(21, new);
        }
        fixture
            .actor
            .let_exits_go(began + StdDuration::from_secs(15))
            .await;
        assert_eq!(fixture.actor.sessions.len(), 2);
        fixture
            .actor
            .let_exits_go(began + StdDuration::from_millis(17_500))
            .await;
        assert_eq!(fixture.actor.sessions.len(), 1);
        assert_eq!(fixture.actor.sessions.contains_key(&key.scope()), !old_one);
    }
}

#[path = "actor_leaving_stream_tests.rs"]
mod leaving_stream_tests;
#[path = "actor_rotation_queue_tests.rs"]
mod queue_tests;
#[path = "actor_freeze_timing_tests.rs"]
mod timing_tests;
#[path = "actor_warm_tests.rs"]
mod warm_tests;
