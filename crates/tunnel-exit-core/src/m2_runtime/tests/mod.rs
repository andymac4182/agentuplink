use super::*;
use crate::LocalServiceDescriptor;
use crate::http_forward::ServiceHandlers;
mod bulk_queue;
pub(super) mod c240_actor_loop;
mod c240_queue_boundary;
#[path = "candidate_warm.rs"]
mod candidate_warm_tests;
mod e1_31_forget_behind_refresh;
mod forget_and_reclaim;
mod forget_refresh;
mod handover_and_c274;
mod open_and_auth;
mod read_gate_and_loop;
mod rotation_and_recovery;
mod stream_report_retirement;

use forget_and_reclaim::{
    http_forget_for, http_stream_awaiting_response, http_stream_with_request_fin,
    is_expired_forget_proof,
};
use handover_and_c274::{
    actor_with_a_dialling_candidate, c274_begin_recovery, c274_carrier, c274_finish_recovery,
    c274_prepare_rotation, c274_receive_a_forget, candidate_failure_reports,
    cross_overlap_deadline_and_grace, retiring_connector_actor,
};
use read_gate_and_loop::{runtime_welcome, test_websocket_pair, websocket_control};
use rotation_and_recovery::installed_recovery_context;

mod cursor_report;
mod handover_end;
mod http_authorization;
mod http_terminal_ack;
mod output_progress;
mod replay_pressure;
mod reserved_openings;
mod retained_output_accounting;
mod sleep_wake_recovery;
mod writer_batches;
mod writer_loss;
use crate::test_hooks;
use futures_util::{SinkExt, StreamExt};
use std::sync::Arc;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Notify, watch},
    time::timeout,
};
use tokio_tungstenite::{WebSocketStream, accept_async};

const TEST_OWNER_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn cloning_a_carrier_shares_storage_and_compares_the_complete_identity() {
    let key = CarrierKey::new(8, "current");
    let queued = key.clone();
    assert!(Arc::ptr_eq(&key.0, &queued.0));
    assert_eq!(size_of::<CarrierKey>(), size_of::<usize>());
    let separate = CarrierKey::new(8, "current");
    assert!(!Arc::ptr_eq(&key.0, &separate.0));
    assert_eq!(queued, separate);
    assert_ne!(queued, CarrierKey::new(7, "current"));
    assert_ne!(queued, CarrierKey::new(8, "retired"));
    assert!(queued.matches(8, "current"));
    assert!(!queued.matches(7, "current"));
    assert!(!queued.matches(8, "retired"));
}

#[test]
fn actor_event_queue_item_size() {
    let queued = size_of::<ActorEvent>();
    let inline_failure = size_of::<(RotationAttemptIdentity, bool)>();
    eprintln!("ActorEvent={queued} bytes, inline candidate failure payload={inline_failure} bytes");
    assert!(
        queued < inline_failure,
        "rotation identity inflates every queue slot"
    );
    // Fit one owned binary buffer, its carrier key, and the enum tags.
    // Queue slots should not include space for a decoded frame.
    let budget = size_of::<CarrierKey>() + size_of::<bytes::Bytes>() + 2 * size_of::<u64>();
    assert!(
        queued <= budget,
        "ActorEvent uses {queued} bytes, budget is {budget}"
    );
}

fn owner_fence_welcome() -> tunnel_protocol::Welcome {
    let mut welcome = tunnel_protocol::Welcome::new(
        "welcome",
        "hello",
        "session",
        7,
        1,
        "connection",
        "ticket",
        "reconnect",
    );
    welcome.owner_id = Some(TEST_OWNER_ID.to_owned());
    welcome.supported_features = vec![M2_FEATURE.to_owned(), OWNER_FENCING_FEATURE.to_owned()];
    welcome
}

fn record(body: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(M2_RECORD_HEADER_BYTES + body.len());
    encoded.extend_from_slice(&(body.len() as u32).to_be_bytes());
    encoded.extend_from_slice(body);
    encoded
}

fn test_open(stream_id: u64) -> Open {
    Open::new(
        format!("open-message-{stream_id}"),
        "session",
        1,
        stream_id,
        format!("operation-{stream_id}"),
        "echo",
        "echo_stream",
        1_024,
        1_024,
    )
}

fn drain_control_messages(
    receiver: &mut mpsc::Receiver<crate::QueuedMessage>,
) -> Vec<ControlMessage> {
    let mut messages = Vec::new();
    while let Ok(item) = receiver.try_recv() {
        let Message::Text(text) = &item.message else {
            continue;
        };
        messages.push(decode_control(text.as_bytes()).expect("queued control should decode"));
    }
    messages
}

pub(super) fn test_actor_with_carrier(
    capacity: usize,
) -> (
    M2Actor,
    CarrierKey,
    mpsc::Receiver<CarrierCommand>,
    mpsc::Receiver<crate::QueuedMessage>,
) {
    test_actor_with_control_capacity(capacity, 8)
}

fn test_actor_with_control_capacity(
    capacity: usize,
    control_capacity: usize,
) -> (
    M2Actor,
    CarrierKey,
    mpsc::Receiver<CarrierCommand>,
    mpsc::Receiver<crate::QueuedMessage>,
) {
    test_actor_with_control_bounds(capacity, (control_capacity, M2_CONTROL_QUEUE_BYTES))
}

fn test_actor_with_control_bounds(
    capacity: usize,
    (control_capacity, control_bytes): (usize, usize),
) -> (
    M2Actor,
    CarrierKey,
    mpsc::Receiver<CarrierCommand>,
    mpsc::Receiver<crate::QueuedMessage>,
) {
    let cancellation = CancellationToken::new();
    let config = SessionConfig::default();
    let session = SessionInfo {
        session_id: "session".to_owned(),
        epoch: 1,
        generation: 1,
    };
    let owner_id = "owner".to_owned();
    let active_key = CarrierKey::new(session.generation, "active");
    let (tx, receiver) = mpsc::channel(capacity);
    let active = Carrier {
        writer_failure_announced: Default::default(),
        key: active_key.clone(),
        local_addr: None,
        tx,
        pending_controls: BTreeMap::new(),
        reader_cancel: CancellationToken::new(),
        reader: None,
        writer: None,
    };
    let rotation = RotationState::new(
        session.session_id.clone(),
        owner_id.clone(),
        session.epoch,
        session.generation,
        active_key.connection_id.clone(),
        RotationConfig::default(),
    )
    .expect("test rotation state");
    let (control_queue, control_receiver) = OutboundQueue::new(control_capacity, control_bytes);
    let data_budget = Arc::new(QueueBudget::new(config.limits.max_queue_bytes));
    let (status, _status_receiver) = watch::channel(ConnectionStatus::default());
    let (events, _event_receiver) = mpsc::channel(M2_EVENT_CAPACITY);
    let open_journal = OpenJournal::new(
        retained_stream_limit(config.limits.max_streams).max(1),
        config.limits.max_queue_bytes.min(MAX_JOURNAL_BYTES),
    );
    let pending_open_budget = Arc::new(QueueBudget::new(pending_open_budget_max(
        config.limits.max_streams,
        config.limits.max_queue_bytes,
    )));
    let actor = M2Actor {
        config,
        transport: None,
        http_window: tunnel_protocol::HttpWindow::Standard,
        http_window_large_pool: false,
        http_window_framing: false,
        http_open_uploads: false,
        http_response_growth: false,
        http_body_zstd: SessionBodyZstd::default(),
        http_open_enabled: false,
        http_open_256_enabled: false,
        http_reclaim_enabled: false,
        http_terminal_ack_enabled: false,
        max_roster_entries: tunnel_protocol::MAX_ROTATION_ROSTER_ENTRIES,
        session,
        owner_id: owner_id.into(),
        owner_fence: None,
        rotation,
        control_queue,
        control_queue_counts: crate::ControlQueueCounts::default(),
        pending_critical_controls: VecDeque::new(),
        pending_critical_control_bytes: 0,
        data_budget,
        events,
        service_registry: Box::new(ServiceHandlers::default()),
        http_requests: mpsc::channel(1).0,
        active,
        candidate: None,
        retiring: None,
        pending_candidate: None,
        pending_candidate_close: None,
        reports_candidate_failure: false,
        candidate_failure_reported: None,
        warms_candidates: false,
        idle_park_selected: false,
        data_parked: false,
        pending_wake: None,
        candidate_warm: None,
        warm_totals: Arc::default(),
        recovery: None,
        completed_recovery: None,
        control_journal: None,
        rotation_journal: None,
        rotation_journal_attempt: None,
        rotation_journal_deadline_ms: None,
        rotation_prepare_message_id: None,
        phase_ids: RotationPhaseMessageIds::default(),
        completed_rotation: None,
        recovery_requested: false,
        first_recovery_trigger: None,
        released_recovery_connections: BTreeSet::new(),
        last_recovery_reset_reason: None,
        last_recovery_successor: None,
        last_recovery_attempt: None,
        last_recovery_attempt_started_at_ms: None,
        last_recovery_attempt_deadline_ms: None,
        closed_for_recovery: BTreeMap::new(),
        streams: LiveStreams::default(),
        open_journal,
        pending_open_budget,
        pending_open: None,
        pending_open_queue: VecDeque::new(),
        openings: HttpOpenings::default(),
        pending_authorization_refresh: None,
        remaining_http_refreshes: None,
        admission: Admission::Open,
        auth_expired_streams: 0,
        open_refusals_sent: crate::OpenRefusalCounts::default(),
        #[cfg(test)]
        expire_stream_calls: 0,
        #[cfg(test)]
        published_statuses: mpsc::unbounded_channel(),
        published_history: Vec::new(),
        pending_outputs: PendingOutputs::default(),
        pending_output_bytes: 0,
        unframed_echo_bytes: 0,
        pending_echo_growth: None,
        peer_fence: None,
        local_fence: None,
        sent_drain_proof: false,
        quiesce: QuiesceStep::Idle,
        pending_retire: None,
        pending_forgets: BTreeMap::new(),
        pending_http_reclaims: BTreeSet::new(),
        due_readers: Vec::new(),
        due_proofs: Vec::new(),
        status_due: false,
        open_retention_exhausted_since: None,
        open_retention_paused_at: None,
        #[cfg(test)]
        read_gate_probe: None,
        forgotten_stream_through: 0,
        retired_streams: RetiredStreamIds::default(),
        peer_fence_message_id: None,
        rotation_started: Instant::now(),
        rotations_completed: 0,
        recoveries_completed: 0,
        socket_receive_timeouts: 0,
        relay_stopping: None,
        late_candidate_readiness_ignored: 0,
        unneeded_resets: 0,
        status_projection: Box::new(DefaultStatusProjection::default()),
        status,
        cancellation,
        control_local_addr: None,
    };
    (actor, active_key, receiver, control_receiver)
}

/// Every snapshot published so far, in order.
fn published_statuses(actor: &mut M2Actor) -> &mut Vec<ConnectionStatus> {
    while let Ok(status) = actor.published_statuses.1.try_recv() {
        actor.published_history.push(status);
    }
    &mut actor.published_history
}

fn last_published_status(actor: &mut M2Actor) -> ConnectionStatus {
    published_statuses(actor)
        .last()
        .cloned()
        .expect("a status was published")
}

async fn fill_control_queue_before_open(actor: &mut M2Actor) -> Result<(), ClientError> {
    actor.streams.insert(1, test_stream());
    for stream_id in 2..=8 {
        actor
            .handle_control(ControlMessage::Open(test_open(stream_id)))
            .await?;
    }
    // Seven accepted OPENs consume fourteen bounded response slots.  A
    // heartbeat reply occupies the fifteenth slot, making the next OPEN
    // cross the exact two-response admission boundary.
    actor
        .handle_control(ControlMessage::Ping(Ping::new("ping", "session", 1, 1)))
        .await?;
    Ok(())
}

fn register_http_test_export(actor: &mut M2Actor) {
    actor.config.services.insert(
        "http-svc".to_owned(),
        LocalServiceDescriptor::http_forward(),
    );
    let profile = tunnel_http_bridge::Profile {
        request: tunnel_http_forward::RequestPolicy::new(1_024).expect("request policy"),
        response: tunnel_http_forward::ResponsePolicy::new(1_024).expect("response policy"),
    };
    let handler = |_request: http::Request<tunnel_http_bridge::ChannelBody>|
     -> crate::http_forward::HttpHandlerFuture {
        Box::pin(async { Err(crate::http_forward::HttpHandlerError) })
    };
    actor.service_registry = Box::new(ServiceHandlers::new().with_http_export(
        "http-svc".to_owned(),
        crate::http_forward::HttpExport {
            profile: std::sync::Arc::new(profile),
            config: tunnel_http_bridge::BridgeConfig::default(),
            handler: std::sync::Arc::new(handler),
        },
    ));
}

fn http_open(stream_id: u64, window: u64) -> Open {
    let mut open = test_open(stream_id);
    open.service_id = "http-svc".to_owned();
    open.operation = HTTP_FORWARD_OPERATION.to_owned();
    open.initial_receive_window = window;
    open.initial_send_window = window;
    open.metadata.insert(
        tunnel_protocol::http_open::BODYLESS_READ_KEY.to_owned(),
        tunnel_protocol::http_open::BODYLESS_READ.to_owned(),
    );
    open.metadata
        .insert("body_length".to_owned(), "0".to_owned());
    open
}

fn test_stream() -> M2Stream {
    let started = Instant::now();
    let deadline = DualDeadline::new(started, SystemTime::now(), Duration::from_secs(1))
        .expect("test deadline");
    M2Stream {
        device_canary: None,
        operation_id: "operation".to_owned(),
        service_id: "echo".to_owned(),
        operation: "echo_stream".to_owned(),
        auth: AuthContext {
            challenge_id: "challenge".to_owned(),
            nonce: "nonce".to_owned(),
            permission_digest: "permission".to_owned(),
            grant_revision: 1,
            deadline,
            operation_deadline: deadline,
            state: crate::AuthLifecycle::unconfirmed(),
        },
        sequence: StreamState::new(1, 1024).expect("test sequence"),
        pending: Default::default(),
        pending_bytes: 0,
        record_buffer: Vec::new(),
        record_expected: None,
        input: InputState::Open,
        output: OutputState::Open,
        http: None,
        stream_authority: None,
        peer_close_awaited: false,
        peer_reset_discarded_record: false,
    }
}

fn test_owner_forget_sequence(stream_id: u64) -> (StreamState, ResumeDirectionState) {
    let mut relay = StreamState::new(stream_id, 1_024).expect("relay sequence");
    let mut connector = StreamState::new(stream_id, 1_024).expect("connector sequence");
    let connector_fin = Frame::fin(1, 1, stream_id, 1, 0);
    connector
        .send_frame(Direction::ConnectorToRelay, &connector_fin)
        .expect("connector FIN is admitted");
    relay
        .receive_frame(Direction::ConnectorToRelay, &connector_fin)
        .expect("relay receives connector FIN");
    relay
        .mark_delivered(Direction::ConnectorToRelay, 1)
        .expect("relay delivers connector FIN");
    let relay_fin = Frame::fin(1, 1, stream_id, 1, 1);
    relay
        .send_frame(Direction::RelayToConnector, &relay_fin)
        .expect("relay FIN is admitted");
    connector
        .receive_frame(Direction::RelayToConnector, &relay_fin)
        .expect("connector receives relay FIN");
    connector
        .mark_delivered(Direction::RelayToConnector, 1)
        .expect("connector delivers relay FIN");
    let connector_ack = Frame::ack(1, 1, stream_id, 1);
    connector
        .send_frame(Direction::ConnectorToRelay, &connector_ack)
        .expect("connector ACK is admitted");
    relay
        .receive_frame(Direction::ConnectorToRelay, &connector_ack)
        .expect("relay receives connector ACK");
    let owner_state = ResumeDirectionState::from_sequence_snapshot(
        stream_id,
        relay.snapshot().direction(Direction::RelayToConnector),
    )
    .expect("relay sender snapshot encodes");
    (connector, owner_state)
}

fn test_stream_with_owner_forget_proof(stream_id: u64) -> (M2Stream, ResumeDirectionState) {
    let (sequence, final_state) = test_owner_forget_sequence(stream_id);
    let mut stream = test_stream();
    stream.sequence = sequence;
    stream.input.transition(InputEvent::Fin);
    stream
        .output
        .transition(OutputEvent::FinSequenced)
        .expect("an open response direction accepts its FIN");
    (stream, final_state)
}

fn test_owner_forget_before_owner_ack(stream_id: u64) -> (StreamState, ResumeDirectionState) {
    let mut relay = StreamState::new(stream_id, 1_024).expect("relay sequence");
    let mut connector = StreamState::new(stream_id, 1_024).expect("connector sequence");

    let connector_fin = Frame::fin(1, 1, stream_id, 1, 0);
    connector
        .send_frame(Direction::ConnectorToRelay, &connector_fin)
        .expect("connector FIN is admitted");
    relay
        .receive_frame(Direction::ConnectorToRelay, &connector_fin)
        .expect("relay receives connector FIN");
    relay
        .mark_delivered(Direction::ConnectorToRelay, 1)
        .expect("relay delivers connector FIN");

    // Keep the relay FIN's ACK cursor at zero. This leaves the connector's
    // C2R sender awaiting the owner's data-channel ACK while the connector
    // can still return its final C2R ACK to the owner.
    let relay_fin = Frame::fin(1, 1, stream_id, 1, 0);
    relay
        .send_frame(Direction::RelayToConnector, &relay_fin)
        .expect("relay FIN is admitted");
    connector
        .receive_frame(Direction::RelayToConnector, &relay_fin)
        .expect("connector receives relay FIN");
    connector
        .mark_delivered(Direction::RelayToConnector, 1)
        .expect("connector delivers relay FIN");

    let connector_ack = Frame::ack(1, 1, stream_id, 1);
    connector
        .send_frame(Direction::ConnectorToRelay, &connector_ack)
        .expect("connector final C2R ACK is admitted");
    relay
        .receive_frame(Direction::ConnectorToRelay, &connector_ack)
        .expect("relay observes final C2R ACK");
    let owner_state = ResumeDirectionState::from_sequence_snapshot(
        stream_id,
        relay.snapshot().direction(Direction::RelayToConnector),
    )
    .expect("owner terminal snapshot encodes");
    (connector, owner_state)
}

/// Frames the connector queued on its carrier since the last drain.
fn drain_carrier_frames(receiver: &mut mpsc::Receiver<CarrierCommand>) -> Vec<Frame> {
    let mut frames = Vec::new();
    while let Ok(command) = receiver.try_recv() {
        if let CarrierCommand::Frame(frame) = command {
            frames.push(Frame::decode(&frame.bytes).expect("carrier frame decodes"));
        }
    }
    frames
}
