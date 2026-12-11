//! M2 connector runtime.
//!
//! This module is intentionally an actor around the protocol crate's pure
//! sequence and rotation state.  WebSocket readers and writers only report
//! typed events; the actor owns logical stream counters, carrier identity,
//! rotation phase, and all bounded queues.  A physical data connection is
//! never allowed to create a new logical sequence space.

use super::{
    AuthContext, AuthEvent, BufferedInput, ClientError, ClientSink, ClientStream, ClientWebSocket,
    ConnectionHandle, ConnectionLifecycle, ConnectionStatus, DualDeadline, OutboundQueue,
    QueueBudget, Readiness, RuntimeConfig, SessionInfo, WriterKind, data_url_for, encode_control,
    message_id, open_socket, sanitize_error, send_control_direct,
};
use crate::device_liveness::{Received, Watched};
use futures_util::{SinkExt, StreamExt};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    mem::size_of,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant, SystemTime},
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;
use tunnel_protocol::control::{MAX_METADATA_VALUE_BYTES, MAX_ROTATION_RECOVERY_TIMEOUT_MS};
use tunnel_protocol::control_journal::{
    ControlJournal, MAX_JOURNAL_BYTES, MAX_JOURNAL_ENTRIES, Observation as JournalObservation,
};
use tunnel_protocol::open_refusal::{self, OpenRefusal};
use tunnel_protocol::rotation::{
    ClosureEvidence, RecoveryReason, RotationConfig, RotationPhase, RotationSide, RotationState,
    ValidatedRecovery,
};
use tunnel_protocol::rotation_control::{
    DataAttachmentPurpose, FenceSnapshot, RecoveryBegin, RecoveryClosed, RecoverySide, Resume,
    ResumeDirectionState, ResumeStage, Resumed, RotationAttemptIdentity, StreamAck, StreamFence,
    combined_closure_digest,
};
use tunnel_protocol::sequence::{
    DirectionSnapshot, RecoveryPlan, SequenceLimits, StreamSnapshot, StreamState,
};
use tunnel_protocol::{
    AuthorizationChallenge, AuthorizationConfirmed, AuthorizationInvalidated, Cancel,
    ControlMessage, DataReady, Direction, Frame, FrameKind, Hello, MAX_CONTROL_MESSAGE_BYTES,
    MAX_FRAME_LEN, MAX_PAYLOAD_LEN, Open, Opened, OwnerFence, OwnerFenceState, Ping, Pong,
    Rejected, RotateAbort, RotateAborted, RotateCandidateFailed, RotateCommit, RotateCommitted,
    RotateComplete, RotateDrained, RotateFrozen, RotatePrepare, RotateQuiesce, RotateRequest,
    RotateRetire, RotateRetired, decode_control,
};
use url::Url;

mod candidate_redial;
pub(crate) use candidate_redial::max_dials as max_candidate_dials;
mod forget_barriers;
#[path = "m2_http.rs"]
mod m2_http;
mod stream_state;
use crate::http_forward::{HttpActorRequest, HttpHandlers};
pub(crate) use candidate_redial::UpgradeRefusal;
use forget_barriers::{BarrierEvent, ForgetBarriers};
use m2_http::{DeviceHttpState, FS_STREAM_OPERATION, HTTP_FORWARD_OPERATION};
use stream_state::{InputEvent, InputState, OutputEvent, OutputState};

const M2_FEATURE: &str = "ordered-rotation-v1";
const OWNER_FENCING_FEATURE: &str = "owner-fencing-v1";
const M1_FEATURES: [&str; 3] = ["m1-control-data", "authorization-challenge", "echo"];
const M2_CONTROL_QUEUE_BYTES: usize = 64 * 1024;
// Deferred critical replies use a separate, explicit spill bound alongside
// the fixed writer queue: at most four messages and one maximum protocol
// control frame (96 KiB aggregate with the 64 KiB writer queue). This is the
// smallest spill that can retain any valid control response without silently
// duplicating the full writer queue.
const M2_PENDING_CRITICAL_CONTROL_FRAMES: usize = 4;
const M2_PENDING_CRITICAL_CONTROL_BYTES: usize = MAX_CONTROL_MESSAGE_BYTES;
// OPEN refusals share the spill (task row M6-C120).  While an OPEN pair waits
// for writer room, every later OPEN the connector refuses -- live limit,
// retained table, OPEN retention -- is a REJECTED that waits behind it, and a
// four-frame spill turned the fifth such refusal into a session-fatal
// `QueueLimit`: one consumer flood ended the device's session for every user
// of it.  The spill therefore also holds one refusal per retained stream slot,
// `retained_stream_limit(max_streams)` (at most 128), at 2 KiB each (a
// REJECTED is a few hundred bytes; the allowance covers maximum-length
// identifiers).
//
// That size is not a proof that the spill can never fill.  The owner bounds
// its outstanding OPENs per device by *its own* `max_streams_per_device`
// (pending finite echoes and live streams, each up to that bound), so the
// retained-slot allowance matches the owner's bound only when the relay's and
// the connector's `max_streams` match; a connector configured lower, or an
// owner with more outstanding, can exceed it.  What keeps the session alive
// then is the read gate (`control_read_ready`): the actor stops reading the
// control socket while fewer than `M2_PENDING_CRITICAL_CONTROL_FRAMES` frames
// or `M2_CRITICAL_READ_HEADROOM_BYTES` bytes of spill remain.  One inbound
// control message spills at most two critical replies (a recovery RESUME
// can answer with two RESUMED frames, each up to a maximum control frame), so
// the byte headroom is two maximum frames and the frame headroom four.  While
// reads are stopped, the bounded stall path applies: the owner's socket task
// blocks on a full socket, and if the writer makes no progress for the 5 s
// critical deadline the session ends as a retryable transport failure.
const M2_CRITICAL_READ_HEADROOM_BYTES: usize = 2 * MAX_CONTROL_MESSAGE_BYTES;
const M2_PENDING_OPEN_REFUSAL_SPILL_BYTES: usize = 2 * 1024;
const M2_CRITICAL_CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
// A control STREAM_FORGET can legitimately overtake the final data-channel
// ACK. Keep the authenticated terminal proof pending for one bounded window
// while that ACK arrives; the final validator still runs before reclamation.
const M2_STREAM_FORGET_REVALIDATION_TIMEOUT: Duration = M2_CRITICAL_CONTROL_TIMEOUT;
const M2_WRITER_TIMEOUT: Duration = Duration::from_secs(5);
const M2_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
const M2_DEADLINE_POLL: Duration = Duration::from_millis(100);
const M2_RECOVERY_RESET_FENCED_SUCCESSOR: &str = "fenced_successor_activated";
const M2_EVENT_CAPACITY: usize = 256;
const M2_CARRIER_QUEUE_FRAMES: usize = 128;
// **Who answers the relay's WebSocket Ping** (task row E1-28): the WebSocket
// layer, once, and nothing in this module.
//
// `tungstenite` queues a Pong the moment it reads a Ping and writes it before
// it reads the next frame, or with the next write on that socket, whichever
// comes first.  This client used to queue a Pong of its own to the socket's
// writer task as well, so the relay received two for every Ping: the
// reader's next poll flushed the automatic one before the writer got to the
// second.  (Written before any further read, a Pong *replaces* the automatic
// one, which is why the handshake loops that answer on the unsplit socket
// send exactly one.)
//
// The automatic Pong is enough because every device socket is read
// continuously: each data socket has a reader task that polls again as soon
// as it has handed a frame to the actor, and the actor polls the control
// socket on every turn of its loop.  Where a read is held back -- the actor
// is behind, or the control read gate is closed for want of spill headroom --
// the old Pong was held back with it, behind the same actor; and any frame
// this client writes meanwhile carries the queued Pong and is itself the
// inbound frame the relay's idle deadline asks for.  The Pong costs no queue
// slot and no budget: the layer keeps at most one, the latest.
// Keep a small part of the existing carrier queue available for cumulative
// control and terminal frames while bulk DATA is backpressured.  This is a
// reservation inside the fixed queue, not additional capacity.
const M2_CARRIER_RESERVED_FRAMES: usize = 4;
const M2_CARRIER_RESERVED_BYTES: usize = 256 * 1024;
const M2_MAX_RECORD_BYTES: usize = 64 * 1024;
const M2_MAX_CANARY_BYTES: usize = 256;
const M2_RECORD_HEADER_BYTES: usize = 4;
const M2_MAX_STREAM_RESPONSE_BYTES: usize =
    M2_RECORD_HEADER_BYTES + M2_MAX_RECORD_BYTES + M2_MAX_CANARY_BYTES;
// A terminal M2 stream remains in the connector table until authenticated
// STREAM_FORGET evidence arrives.  Keep the same bounded retained-table
// factor as the relay: terminal entries do not consume active capacity, but
// active plus retained entries may never exceed two times the live stream
// ceiling (or the protocol journal bound).
const M2_RETAINED_STREAM_FACTOR: usize = 2;

/// Margin added to the rotation bound in the OPEN retention exhaustion grace
/// (task row M7-C95).
const OPEN_RETENTION_EXHAUSTION_MARGIN: Duration = Duration::from_secs(5);

fn retained_stream_limit(max_streams: usize) -> usize {
    max_streams
        .saturating_mul(M2_RETAINED_STREAM_FACTOR)
        .min(M2_OPEN_JOURNAL_MAX_ENTRIES)
}

const M2_MAX_REASSEMBLY_BYTES: usize =
    M2_RECORD_HEADER_BYTES + M2_MAX_RECORD_BYTES + MAX_PAYLOAD_LEN;
const M2_MAX_RESPONSE_BATCH_BYTES: usize = M2_MAX_REASSEMBLY_BYTES;
// A deferred OPEN keeps its decoded request tree separately from the wire
// journal.  Charge a conservative estimate for parsed strings, BTreeMap
// nodes, allocator slack, and the authorization strings prepared before the
// atomic OPENED/challenge pair is admitted.  The estimate is deliberately
// independent of the journal's canonical-byte charge.
const M2_PENDING_OPEN_GENERATED_ID_BYTES: usize = 36; // UUID v4 text
const M2_PENDING_OPEN_METADATA_NODE_BYTES: usize = 192;
const M2_PENDING_OPEN_STRING_HEADROOM_BYTES: usize = 64;
const M2_PENDING_OPEN_CONTAINER_HEADROOM_BYTES: usize = 4 * 1024;
const M2_PENDING_OPEN_MAX_ESTIMATE: usize = 2 * MAX_CONTROL_MESSAGE_BYTES
    + 2 * MAX_METADATA_VALUE_BYTES
    + 8 * M2_PENDING_OPEN_GENERATED_ID_BYTES
    + 64 * M2_PENDING_OPEN_METADATA_NODE_BYTES
    + 138 * M2_PENDING_OPEN_STRING_HEADROOM_BYTES
    + M2_PENDING_OPEN_CONTAINER_HEADROOM_BYTES;
/// Refresh stream authorization before its five-second confirmation window
/// expires.  The relay still validates every new challenge against its live
/// grant and device identity; this margin only prevents a long-lived stream
/// from dispatching at the exact expiry boundary.
const M2_AUTH_REFRESH_MARGIN: Duration = Duration::from_millis(1_500);
const M2_RESET_AUTH_EXPIRED: u16 = tunnel_protocol::reset_reason::AUTHORIZATION_EXPIRED;
const M2_RESET_PROTOCOL: u16 = tunnel_protocol::reset_reason::PROTOCOL;
const M2_RESET_RECORD_LIMIT: u16 = tunnel_protocol::reset_reason::RECORD_LIMIT;
const OWNER_FENCE_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
/// The outer bound on a long-lived stream's operation deadline.
const M2_LONG_LIVED_STREAM_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// How long an admitted operation may run before the connector ends it.
///
/// `limits.operation_timeout_ms` bounds one exchange: a unary echo or one
/// `http-forward/1` request.  For an `http-forward/1` request this is only
/// its bound until admission: once admitted, the timeout bounds the wait for
/// its response head and the export's absolute deadline bounds the rest
/// (`m2_http::http_exchange_bounds`, M4-71).  An echo stream and a filesystem session are
/// long-lived instead, and take the outer bound.  A filesystem session is a
/// session, not a request: the contract bounds it by the consumer token (the
/// relay closes it at expiry, and every confirmation is capped at the token's
/// remaining lifetime), by the idle-session timeout and by the stall bound,
/// never by one request's deadline (docs/filesystem-api.md, "Who enforces
/// each limit").  Before task row M4-55 it took `operation_timeout_ms`, so
/// every filesystem session was reset `AUTHORIZATION_EXPIRED` -- a consumer
/// close 1008 `AUTH_EXPIRED` -- 30 s after its OPEN however live it was.
fn operation_lifetime(operation: &str, operation_timeout_ms: u64) -> Duration {
    if operation == "echo_stream" || operation == FS_STREAM_OPERATION {
        M2_LONG_LIVED_STREAM_LIFETIME
    } else {
        Duration::from_millis(operation_timeout_ms)
    }
}

fn critical_reserved_bytes(max_queue_bytes: usize) -> usize {
    // Keep the reserve bounded at one quarter of the configured budget.  The
    // minimum accepted budget is 256 KiB, so bulk still has 192 KiB for a
    // maximum record plus its bounded sequence/reassembly copies while the
    // critical path retains a useful 64 KiB floor.  Larger configurations
    // retain the fixed 256 KiB reserve requested by the runtime contract.
    M2_CARRIER_RESERVED_BYTES.min(max_queue_bytes / 4)
}

fn is_closed_data_writer(error: &ClientError) -> bool {
    matches!(
        error,
        ClientError::Transport {
            scope: "data writer",
            detail,
        } if detail == "data writer stopped"
    )
}

/// The first carrier event that caused this M2 epoch to enter recovery.  The
/// event class is deliberately closed and payload-free: the final CLI
/// diagnostic must distinguish the physical failure that started recovery
/// without copying a tungstenite error, endpoint, or frame into user output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RecoveryTriggerClass {
    WriterFailed,
    ReaderClosed,
    WriterClosed,
    /// The owner's `RECOVERY_BEGIN` arrived before this connector had seen
    /// its data carrier fail.  The owner can know first: it loses a carrier
    /// that crosses a relay-to-relay path when that path's idle timeout
    /// expires, and its announcement on the control socket races the
    /// ingress closing the device's data socket.
    OwnerBegan,
}

impl RecoveryTriggerClass {
    const fn as_str(self) -> &'static str {
        match self {
            Self::WriterFailed => "data_writer_failed",
            Self::ReaderClosed => "data_reader_closed",
            Self::WriterClosed => "data_writer_closed",
            Self::OwnerBegan => "owner_recovery_begin",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CarrierRole {
    Active,
    Candidate,
    Retiring,
    PendingCandidate,
    PendingCandidateClose,
    RecoveryClosed,
    Unknown,
}

impl CarrierRole {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Candidate => "candidate",
            Self::Retiring => "retiring",
            Self::PendingCandidate => "pending_candidate",
            Self::PendingCandidateClose => "pending_candidate_close",
            Self::RecoveryClosed => "recovery_closed",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RecoveryTrigger {
    class: RecoveryTriggerClass,
    role: CarrierRole,
    generation: u64,
}

impl RecoveryTrigger {
    fn append_to(self, detail: &str) -> String {
        format!(
            "{detail}; recovery_trigger={}; recovery_role={}; recovery_generation={}",
            self.class.as_str(),
            self.role.as_str(),
            self.generation,
        )
    }
}

type M2SupervisorJoin = JoinHandle<Result<(), ClientError>>;

/// Establish an M2 control/data session and hand ownership to the actor.
pub(super) async fn connect_m2(
    options: super::ConnectOptions,
    http_handlers: HttpHandlers,
) -> Result<ConnectionHandle, ClientError> {
    options.config.validate()?;
    if options.cancellation.is_cancelled() {
        return Err(ClientError::Cancelled);
    }
    let tls = crate::device_transport::DeviceTransport::from_config(&options.config)?;
    let control_url = Url::parse(&options.config.relay_url)
        .map_err(|_| ClientError::Invalid("relay_url is not a valid URL"))?;
    let (readiness_tx, readiness_rx) = watch::channel(Readiness::Connecting);
    let (status_tx, status_rx) = watch::channel(ConnectionStatus::default());
    let mut control = open_socket(
        &control_url,
        tls.clone(),
        None,
        super::CONTROL_SUBPROTOCOL,
        MAX_CONTROL_MESSAGE_BYTES,
        &options.cancellation,
    )
    .await?;
    readiness_tx
        .send(Readiness::ControlOpen)
        .map_err(|_| ClientError::Cancelled)?;
    let hello = m2_hello(&options.config);
    tokio::select! {
        _ = options.cancellation.cancelled() => return Err(ClientError::Cancelled),
        result = send_control_direct(&mut control, &hello) => result?,
    }
    let welcome =
        super::receive_welcome(&mut control, hello.message_id(), &options.cancellation).await?;
    if welcome.protocol_major != super::PROTOCOL_MAJOR {
        return Err(ClientError::Protocol(format!(
            "relay selected unsupported protocol major {}",
            welcome.protocol_major
        )));
    }
    if !welcome
        .supported_features
        .iter()
        .any(|feature| feature == M2_FEATURE)
    {
        return Err(ClientError::Protocol(
            "relay did not negotiate ordered-rotation-v1".to_owned(),
        ));
    }
    let owner_id = welcome
        .owner_id
        .clone()
        .ok_or_else(|| ClientError::Protocol("M2 WELCOME omitted owner identity".to_owned()))?;
    let owner_fence = if owner_fencing_selected(&welcome) {
        Some(complete_owner_fence(&mut control, &welcome, &owner_id, &options.cancellation).await?)
    } else {
        None
    };
    let session = SessionInfo {
        session_id: welcome.session_id.clone(),
        epoch: welcome.epoch,
        generation: welcome.generation,
    };
    let data_url = data_url_for(&control_url);
    readiness_tx
        .send(Readiness::DataOpening)
        .map_err(|_| ClientError::Cancelled)?;
    let data = open_socket(
        &data_url,
        tls.clone(),
        Some(&welcome.attachment_ticket),
        super::DATA_SUBPROTOCOL,
        MAX_FRAME_LEN,
        &options.cancellation,
    )
    .await?;
    let data_ready = super::receive_data_ready(&mut control, &options.cancellation).await?;
    validate_data_ready_m2(&data_ready, &session, &welcome)?;
    let rotation_config = negotiated_rotation_config(&options.config, &welcome)?;
    let control_local_addr = super::socket_local_addr(&control);
    let active_local_addr = super::socket_local_addr(&data);
    let (control_sink, control_stream) = control.split();
    let (data_sink, data_stream) = data.split();
    let ready_info = SessionInfo {
        session_id: data_ready.session_id.clone(),
        epoch: data_ready.epoch,
        generation: data_ready.generation,
    };
    let cancellation = options.cancellation.clone();
    let actor_cancel = cancellation.clone();
    let actor_readiness = readiness_tx.clone();
    let actor_config = options.config.clone();
    let mut initial_status = status_rx.borrow().clone();
    initial_status.phase = "active".to_owned();
    initial_status.session_id = Some(session.session_id.clone());
    initial_status.epoch = Some(session.epoch);
    initial_status.active_generation = Some(session.generation);
    initial_status.active_connection_id = Some(welcome.connection_id.clone());
    initial_status.control_local_addr = control_local_addr;
    initial_status.active_local_addr = active_local_addr;
    let _ = status_tx.send(initial_status);
    let actor_status = status_tx.clone();
    let join: M2SupervisorJoin = tokio::spawn(async move {
        run_m2_session(
            actor_config,
            session,
            welcome,
            owner_id,
            owner_fence,
            rotation_config,
            control_sink,
            control_stream,
            data_sink,
            data_stream,
            actor_cancel,
            actor_readiness,
            actor_status,
            control_local_addr,
            active_local_addr,
            None,
            http_handlers,
        )
        .await
    });
    readiness_tx
        .send(Readiness::Ready(ready_info.clone()))
        .map_err(|_| ClientError::Cancelled)?;
    let lifecycle = ConnectionLifecycle::spawn(cancellation, join);
    Ok(ConnectionHandle {
        readiness: readiness_rx,
        status: status_rx,
        lifecycle,
    })
}

fn m2_hello(config: &RuntimeConfig) -> ControlMessage {
    let mut features = M1_FEATURES
        .iter()
        .map(|feature| (*feature).to_owned())
        .collect::<Vec<_>>();
    features.push(M2_FEATURE.to_owned());
    features.push(OWNER_FENCING_FEATURE.to_owned());
    // M3-16: this connector handles `PRINCIPAL_SESSIONS_END`; a relay sends
    // it only to connectors that say so.
    features.push("principal-sessions-end-v1".to_owned());
    // E1-41/E1-51: this connector can report a lost rotation candidate.  It
    // does so only on a session whose WELCOME lists the feature back.
    features.push(tunnel_protocol::ROTATE_CANDIDATE_FAILED_FEATURE.to_owned());
    let hello = Hello {
        message_id: message_id(),
        connector_id: config.device_id.clone(),
        protocol_major: super::PROTOCOL_MAJOR,
        protocol_minor: super::PROTOCOL_MINOR,
        features,
        services: super::configured_services(config),
        rotation_policy: Some(tunnel_protocol::control::RotationPolicy::new(
            config.rotation.interval_seconds.saturating_mul(1_000),
            config
                .rotation
                .handshake_timeout_seconds
                .saturating_mul(1_000),
            config.rotation.overlap_seconds.saturating_mul(1_000),
        )),
    };
    ControlMessage::Hello(hello)
}

fn owner_fencing_selected(welcome: &tunnel_protocol::Welcome) -> bool {
    welcome
        .supported_features
        .iter()
        .any(|feature| feature == OWNER_FENCING_FEATURE)
}

fn validate_owner_fence_context(
    fence: &OwnerFence,
    welcome: &tunnel_protocol::Welcome,
    owner_id: &str,
) -> Result<(), ClientError> {
    fence
        .validate()
        .map_err(|error| ClientError::Protocol(format!("invalid OWNER_FENCE: {error}")))?;
    if fence.session_id != welcome.session_id {
        return Err(ClientError::Protocol(
            "OWNER_FENCE session identity mismatch".to_owned(),
        ));
    }
    if fence.epoch != welcome.epoch {
        return Err(ClientError::Protocol(
            "OWNER_FENCE epoch does not match WELCOME".to_owned(),
        ));
    }
    if fence.owner_id != owner_id {
        return Err(ClientError::Protocol(
            "OWNER_FENCE owner identity does not match WELCOME".to_owned(),
        ));
    }
    Ok(())
}

async fn send_control_before_deadline(
    socket: &mut ClientWebSocket,
    message: &ControlMessage,
    deadline: tokio::time::Instant,
    cancellation: &CancellationToken,
) -> Result<(), ClientError> {
    tokio::select! {
        _ = cancellation.cancelled() => Err(ClientError::Cancelled),
        result = tokio::time::timeout_at(deadline, send_control_direct(socket, message)) => {
            result.map_err(|_| ClientError::HandshakeTimeout)?
        }
    }
}

async fn complete_owner_fence(
    socket: &mut ClientWebSocket,
    welcome: &tunnel_protocol::Welcome,
    owner_id: &str,
    cancellation: &CancellationToken,
) -> Result<OwnerFenceState, ClientError> {
    // This is the only bootstrap path that can transition a fresh control
    // session into an owner-authorized state.  No data carrier has been
    // allocated yet, so a prior local owner has no resources to retain or
    // accidentally reuse.  The typed state transition still invalidates any
    // prior owner before the acknowledgement is sent.
    let mut state = OwnerFenceState::new(welcome.session_id.clone())
        .map_err(|error| ClientError::Protocol(format!("invalid owner-fence session: {error}")))?;
    let started = Instant::now();
    let deadline = tokio::time::Instant::now() + OWNER_FENCE_HANDSHAKE_TIMEOUT;
    let timeout = tokio::time::sleep_until(deadline);
    tokio::pin!(timeout);
    loop {
        let next = tokio::select! {
            _ = &mut timeout => return Err(ClientError::HandshakeTimeout),
            _ = cancellation.cancelled() => return Err(ClientError::Cancelled),
            item = socket.next() => item,
        };
        match next {
            Some(Ok(Message::Text(text))) => {
                let message = decode_control(text.as_bytes())
                    .map_err(|error| ClientError::Protocol(error.to_string()))?;
                match message {
                    ControlMessage::OwnerFence(fence) => {
                        validate_owner_fence_context(&fence, welcome, owner_id)?;
                        let now_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                        let acknowledgement = state
                            .accept_fence(&fence, message_id(), now_ms)
                            .map_err(|error| {
                                ClientError::Protocol(format!("OWNER_FENCE rejected: {error}"))
                            })?;
                        let message = ControlMessage::OwnerFenced(acknowledgement.clone());
                        send_control_before_deadline(socket, &message, deadline, cancellation)
                            .await?;
                        let acknowledged_at =
                            started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
                        state
                            .acknowledgement_sent(&acknowledgement, acknowledged_at)
                            .map_err(|error| {
                                ClientError::Protocol(format!(
                                    "OWNER_FENCED acknowledgement expired: {error}"
                                ))
                            })?;
                        return Ok(state);
                    }
                    ControlMessage::Ping(ping) => {
                        let pong = ControlMessage::Pong(Pong::new(
                            message_id(),
                            ping.message_id,
                            ping.session_id,
                            ping.epoch,
                            ping.nonce,
                        ));
                        send_control_before_deadline(socket, &pong, deadline, cancellation).await?;
                    }
                    other => {
                        return Err(ClientError::Protocol(format!(
                            "expected OWNER_FENCE before data attachment, received {}",
                            other.kind_name()
                        )));
                    }
                }
            }
            Some(Ok(Message::Ping(payload))) => {
                tokio::select! {
                    _ = cancellation.cancelled() => return Err(ClientError::Cancelled),
                    result = tokio::time::timeout_at(deadline, socket.send(Message::Pong(payload))) => {
                        result
                            .map_err(|_| ClientError::HandshakeTimeout)?
                            .map_err(|error| ClientError::Transport {
                                scope: "control pong",
                                detail: sanitize_error(&error.to_string()),
                            })?;
                    }
                }
            }
            Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => {}
            Some(Ok(Message::Close(_))) | None => {
                return Err(ClientError::Transport {
                    scope: "owner fencing handshake",
                    detail: "relay closed the control socket".to_owned(),
                });
            }
            Some(Ok(Message::Binary(_))) => {
                return Err(ClientError::Protocol(
                    "binary message on control socket during owner fencing".to_owned(),
                ));
            }
            Some(Err(error)) => {
                return Err(ClientError::Transport {
                    scope: "control read",
                    detail: sanitize_error(&error.to_string()),
                });
            }
        }
    }
}

fn negotiated_rotation_config(
    local: &RuntimeConfig,
    welcome: &tunnel_protocol::Welcome,
) -> Result<RotationConfig, ClientError> {
    let interval_ms = welcome
        .rotation_interval_ms
        .unwrap_or(local.rotation.interval_seconds.saturating_mul(1_000));
    let handshake_ms = welcome.rotation_handshake_timeout_ms.unwrap_or(
        local
            .rotation
            .handshake_timeout_seconds
            .saturating_mul(1_000),
    );
    let overlap_ms = welcome
        .rotation_overlap_timeout_ms
        .unwrap_or(local.rotation.overlap_seconds.saturating_mul(1_000));
    let mut config =
        RotationConfig::new(interval_ms, handshake_ms, overlap_ms).map_err(|error| {
            ClientError::Protocol(format!("invalid negotiated rotation policy: {error}"))
        })?;
    if let Some(recovery_ms) = welcome.rotation_recovery_timeout_ms {
        config.recovery_timeout_ms = recovery_ms;
        config.validate().map_err(|error| {
            ClientError::Protocol(format!("invalid negotiated recovery policy: {error}"))
        })?;
    }
    Ok(config)
}

fn validate_data_ready_m2(
    ready: &DataReady,
    session: &SessionInfo,
    welcome: &tunnel_protocol::Welcome,
) -> Result<(), ClientError> {
    ready
        .validate_context(
            &session.session_id,
            session.epoch,
            welcome.generation,
            &welcome.connection_id,
        )
        .map_err(|error| ClientError::Protocol(error.to_string()))?;
    if ready.reply_to != welcome.message_id {
        return Err(ClientError::Protocol(
            "DATA_READY reply_to mismatch".to_owned(),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct CarrierKey {
    generation: u64,
    connection_id: String,
}

impl CarrierKey {
    fn new(generation: u64, connection_id: impl Into<String>) -> Self {
        Self {
            generation,
            connection_id: connection_id.into(),
        }
    }

    fn matches(&self, generation: u64, connection_id: &str) -> bool {
        self.generation == generation && self.connection_id == connection_id
    }
}

#[derive(Debug)]
enum CarrierCommand {
    Frame(QueuedCarrierFrame),
    Barrier,
    Close(oneshot::Sender<()>),
}

/// What one deadline-forced closure of the old carrier released: the closed
/// connection identifier, and the owner `ROTATE_RETIRE` that was still
/// deferred when the deadline arrived, if any.
struct ForcedRetirement {
    old_connection_id: String,
    deferred_retire: Option<RotateRetire>,
}

struct QueuedCarrierFrame {
    bytes: Vec<u8>,
    bytes_len: usize,
    budget: Arc<QueueBudget>,
}

impl std::fmt::Debug for QueuedCarrierFrame {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("QueuedCarrierFrame")
            .field("bytes_len", &self.bytes_len)
            .finish_non_exhaustive()
    }
}

impl Drop for QueuedCarrierFrame {
    fn drop(&mut self) {
        self.budget.release(self.bytes_len);
    }
}

#[derive(Debug)]
enum CarrierEvent {
    Message {
        key: CarrierKey,
        message: Box<Message>,
    },
    ReaderClosed {
        key: CarrierKey,
        peer_closed: bool,
        /// The reader gave the socket up at its receive deadline.
        silent: bool,
    },
    WriterClosed {
        key: CarrierKey,
    },
    WriterFailed {
        key: CarrierKey,
        detail: &'static str,
    },
    BarrierComplete {
        key: CarrierKey,
    },
    CandidateOpened {
        attempt: RotationAttemptIdentity,
        socket: Box<ClientWebSocket>,
        local_addr: Option<std::net::SocketAddr>,
    },
    CandidateFailed {
        attempt: RotationAttemptIdentity,
        /// Every dial of this candidate was refused before the upgrade
        /// (`candidate_redial::DialFailure::RefusedBeforeUpgrade`): no relay
        /// redeemed the ticket and nothing attached.
        refused_before_upgrade: bool,
    },
}

struct Carrier {
    key: CarrierKey,
    local_addr: Option<std::net::SocketAddr>,
    tx: mpsc::Sender<CarrierCommand>,
    pending_controls: BTreeMap<u64, PendingCarrierControl>,
    reader_cancel: CancellationToken,
    reader: Option<JoinHandle<()>>,
    writer: Option<JoinHandle<()>>,
}

/// How this connector lost a rotation candidate it has already closed.
///
/// It decides two things in `defer_candidate_abort`: whether admission may
/// stay open (only [`Self::RefusedBeforeUpgrade`]), and what, if anything,
/// is reported to the owner in `ROTATE_CANDIDATE_FAILED` (task rows E1-41,
/// E1-51).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CandidateLoss {
    /// Every dial was answered `429` or `503` before the upgrade
    /// (`candidate_redial::DialFailure::RefusedBeforeUpgrade`) and the
    /// redials gave up: no relay redeemed the ticket and nothing attached.
    RefusedBeforeUpgrade,
    /// A dial failed any other way, or was cut at its bound.
    DialFailed,
    /// The candidate's socket closed after it opened: before `DATA_READY`,
    /// noticed by `poll_unattached_candidate`, or after the carrier was
    /// installed.
    Closed,
    /// The candidate's own deadline passed.  The owner's deadline has
    /// passed too, so nothing is reported.
    Deadline,
}

impl CandidateLoss {
    /// The `ROTATE_CANDIDATE_FAILED` reason, one of
    /// `tunnel_protocol::ROTATE_CANDIDATE_FAILED_REASONS`.
    fn report_reason(self) -> Option<&'static str> {
        match self {
            Self::RefusedBeforeUpgrade => Some("refused_before_upgrade"),
            Self::DialFailed => Some("dial_failed"),
            Self::Closed => Some("closed"),
            Self::Deadline => None,
        }
    }
}

struct PendingCandidate {
    attempt: RotationAttemptIdentity,
    prepare_message_id: String,
    recovery: bool,
    /// Absolute actor-clock deadline for this physical dial.  Recovery keeps
    /// its episode deadline immutable; a peer-provided remaining budget may
    /// only shorten this particular candidate attempt.
    deadline_ms: u64,
    /// The local address of the candidate socket, once it has opened.
    local_addr: Option<std::net::SocketAddr>,
    /// The one dial task of this attempt.  It is joined when the candidate
    /// is given up, which proves no socket is still owned inside the dial.
    dial: JoinHandle<()>,
    /// Where the candidate's socket and readiness stand.
    state: CandidateState<Box<ClientWebSocket>>,
}

impl PendingCandidate {
    /// Give the candidate up: its attempt, its dial task to join, and its
    /// socket if one is held and was never installed.
    fn into_resources(
        self,
    ) -> (
        RotationAttemptIdentity,
        JoinHandle<()>,
        Option<Box<ClientWebSocket>>,
    ) {
        (self.attempt, self.dial, self.state.into_socket())
    }
}

/// The explicit lifecycle of the one temporary third socket a data rotation
/// (or a recovery) may hold before it is installed as the candidate carrier.
///
/// ```text
/// Dialing --socket opened--> SocketOpen --DATA_READY--> Installable
/// Dialing --DATA_READY-----> ReadyAcked --socket opened--> Installable
/// Installable --install--> Installed
/// ```
///
/// A socket exists only in `SocketOpen` and `Installable`, so a candidate
/// holds at most one, and only `Installable` can yield it for installation:
/// both the opened socket and the relay's `DATA_READY` are required.
mod candidate_state {
    #[derive(Debug, Eq, PartialEq)]
    enum Phase<S> {
        /// The dial task is running; neither the socket nor `DATA_READY`.
        Dialing,
        /// The socket opened; `DATA_READY` has not arrived.
        SocketOpen(S),
        /// `DATA_READY` arrived; the socket has not opened.
        ReadyAcked,
        /// Both arrived; the socket may be installed.
        Installable(S),
        /// The socket was handed to the candidate carrier.
        Installed,
    }

    #[derive(Debug, Eq, PartialEq)]
    pub(super) enum CandidateEvent<S> {
        /// The dial task delivered the opened socket.
        SocketOpened(S),
        /// The relay's `DATA_READY` for this candidate was validated.
        ReadyAcked,
        /// The actor takes the socket to install the candidate carrier.
        Install,
    }

    /// A transition the lifecycle does not have.  The state is unchanged,
    /// and a socket the event carried is handed back so the caller closes
    /// it instead of holding a second one.
    #[derive(Debug, Eq, PartialEq)]
    pub(super) struct IllegalCandidateTransition<S> {
        pub(super) from: &'static str,
        pub(super) event: &'static str,
        pub(super) socket: Option<S>,
    }

    #[derive(Debug, Eq, PartialEq)]
    pub(super) struct CandidateState<S>(Phase<S>);

    impl<S> CandidateState<S> {
        pub(super) fn dialing() -> Self {
            Self(Phase::Dialing)
        }

        pub(super) fn name(&self) -> &'static str {
            match self.0 {
                Phase::Dialing => "dialing",
                Phase::SocketOpen(_) => "socket_open",
                Phase::ReadyAcked => "ready_acked",
                Phase::Installable(_) => "installable",
                Phase::Installed => "installed",
            }
        }

        /// Whether both the socket and `DATA_READY` have arrived and the
        /// socket has not been installed yet.
        pub(super) fn is_installable(&self) -> bool {
            matches!(self.0, Phase::Installable(_))
        }

        /// The only place the candidate lifecycle changes.  `Install`
        /// returns the socket; every other legal event returns `None`.
        pub(super) fn transition(
            &mut self,
            event: CandidateEvent<S>,
        ) -> Result<Option<S>, IllegalCandidateTransition<S>> {
            let from = self.name();
            let (next, outcome) = match (std::mem::replace(&mut self.0, Phase::Dialing), event) {
                (Phase::Dialing, CandidateEvent::SocketOpened(socket)) => {
                    (Phase::SocketOpen(socket), Ok(None))
                }
                (Phase::Dialing, CandidateEvent::ReadyAcked) => (Phase::ReadyAcked, Ok(None)),
                (Phase::SocketOpen(socket), CandidateEvent::ReadyAcked) => {
                    (Phase::Installable(socket), Ok(None))
                }
                (Phase::ReadyAcked, CandidateEvent::SocketOpened(socket)) => {
                    (Phase::Installable(socket), Ok(None))
                }
                (Phase::Installable(socket), CandidateEvent::Install) => {
                    (Phase::Installed, Ok(Some(socket)))
                }
                (unchanged, event) => {
                    let (event, socket) = match event {
                        CandidateEvent::SocketOpened(socket) => ("socket_opened", Some(socket)),
                        CandidateEvent::ReadyAcked => ("ready_acked", None),
                        CandidateEvent::Install => ("install", None),
                    };
                    (
                        unchanged,
                        Err(IllegalCandidateTransition {
                            from,
                            event,
                            socket,
                        }),
                    )
                }
            };
            self.0 = next;
            outcome
        }

        /// The opened socket while the relay's `DATA_READY` is still
        /// awaited.  Nothing reads the socket in that state, so this is the
        /// only way its close can be noticed before the candidate deadline.
        pub(super) fn awaiting_ready_socket(&mut self) -> Option<&mut S> {
            match &mut self.0 {
                Phase::SocketOpen(socket) => Some(socket),
                Phase::Dialing | Phase::ReadyAcked | Phase::Installable(_) | Phase::Installed => {
                    None
                }
            }
        }

        /// The socket this candidate still holds, ending its lifecycle.
        pub(super) fn into_socket(self) -> Option<S> {
            match self.0 {
                Phase::SocketOpen(socket) | Phase::Installable(socket) => Some(socket),
                Phase::Dialing | Phase::ReadyAcked | Phase::Installed => None,
            }
        }
    }
}
use candidate_state::{CandidateEvent, CandidateState};

/// Actor-owned recovery episode.  All maps are bounded by the authenticated
/// roster, and contain only sequence metadata; payloads remain in
/// `StreamState`'s bounded replay buffers.
struct RecoveryRuntime {
    begin: RecoveryBegin,
    local_closed: RecoveryClosed,
    /// The closure pair, the candidate PREPARE, both RESUME legs and the
    /// fresh reconciliation, advanced only by `RecoveryProgress::transition`.
    progress: RecoveryProgress<RecoveryClosed, Resumed>,
    deadline_ms: u64,
    /// The current recovery candidate's bounded attachment/phase deadline.
    /// This is separate from the immutable episode deadline and survives the
    /// pending-candidate bookkeeping until the recovery handshake activates.
    ///
    /// It bounds a candidate, so it ends with the candidate: once the
    /// candidate is lost and its closure recorded there is nothing left for
    /// it to bound, and `finish_recovery_candidate_loss` clears it.  From
    /// then on only the immutable episode deadline (`deadline_ms`) bounds
    /// the wait for the coordinator's next `RECOVERY_BEGIN` (E1-33).
    attempt_deadline_ms: Option<u64>,
    /// Connection IDs whose closure was already authenticated by the prior
    /// RECOVERY_CLOSED pair in this episode. They remain in the local fence
    /// map for stale-event rejection but are omitted from the next bounded
    /// wire closure list.
    authenticated_closed_connection_ids: BTreeSet<String>,
    local_snapshots: [BTreeMap<u64, ResumeDirectionState>; 2],
    remote_snapshots: [BTreeMap<u64, ResumeDirectionState>; 2],
    /// Fresh peer snapshots carried by the READY pair.  The initial
    /// snapshots above remain immutable recovery obligations and are never
    /// re-used as mutable ACK state after replay starts.
    remote_ready_snapshots: [BTreeMap<u64, ResumeDirectionState>; 2],
    local_plans: BTreeMap<u64, RecoveryPlan>,
    peer_snapshots: BTreeMap<u64, StreamSnapshot>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResumeContextMismatch {
    Attempt,
    Snapshot,
    RemainingZero,
    RemainingExceedsProtocolBound,
    DeadlineExpired,
}

impl ResumeContextMismatch {
    const fn detail(self) -> &'static str {
        match self {
            Self::Attempt => "RESUME recovery attempt mismatch",
            Self::Snapshot => "RESUME recovery snapshot mismatch",
            Self::RemainingZero => "RESUME recovery remaining budget is zero",
            Self::RemainingExceedsProtocolBound => {
                "RESUME recovery remaining budget exceeds protocol bound"
            }
            Self::DeadlineExpired => "RESUME recovery local deadline expired",
        }
    }
}

fn resume_context_mismatch(
    resume: &Resume,
    recovery: &RecoveryRuntime,
    now_ms: u64,
) -> Option<ResumeContextMismatch> {
    if resume.attempt != recovery.begin.attempt {
        return Some(ResumeContextMismatch::Attempt);
    }
    if resume.snapshot_id != recovery.begin.roster.snapshot_id {
        return Some(ResumeContextMismatch::Snapshot);
    }
    if resume.remaining_ms == 0 {
        return Some(ResumeContextMismatch::RemainingZero);
    }
    if resume.remaining_ms > MAX_ROTATION_RECOVERY_TIMEOUT_MS {
        return Some(ResumeContextMismatch::RemainingExceedsProtocolBound);
    }
    if now_ms >= recovery.deadline_ms {
        return Some(ResumeContextMismatch::DeadlineExpired);
    }
    // The sender samples remaining_ms before its control item reaches this
    // actor.  Keep the receiver's episode deadline authoritative instead of
    // rejecting a slightly larger stale duration or using it as an extension.
    None
}

/// One completed rotation attempt retained until its immutable overlap
/// deadline.  Duplicate phase messages can therefore receive the original
/// response after the active carrier has already moved on.
struct RotationJournalTombstone {
    attempt: RotationAttemptIdentity,
    deadline_ms: u64,
    prepare_message_id: Option<String>,
    journal: ControlJournal,
    replies: BTreeMap<String, ControlMessage>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RotationJournalScope {
    Active,
    Completed,
}

#[derive(Debug)]
struct PendingOutput {
    stream_id: u64,
    kind: FrameKind,
    payload: Vec<u8>,
    reset_reason: Option<u16>,
}

/// The first response pair prepared for a deferred OPEN.  The IDs and grant
/// deadline are retained so a retry cannot refresh an authorization window or
/// nonce while waiting for bounded writer capacity.
#[derive(Debug)]
struct PendingAuthorization {
    opened_message_id: String,
    challenge_message_id: String,
    challenge_id: String,
    nonce: String,
    permission_digest: String,
    grant_revision: u64,
    auth_deadline: DualDeadline,
}

/// An owned reservation in the parsed-OPEN pool. Keeping the reservation on
/// the deferred item makes every move/drop path release exactly once,
/// including an admission error after the item has been removed from the
/// actor's head or FIFO. The underscore marks this field as intentionally
/// drop-owned; it must not be manually read or released by admission code.
struct PendingOpenReservation {
    budget: Arc<QueueBudget>,
    bytes: usize,
}

impl std::fmt::Debug for PendingOpenReservation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PendingOpenReservation")
            .field("bytes", &self.bytes)
            .finish()
    }
}

impl Drop for PendingOpenReservation {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}

/// One OPEN whose bounded response admission was deferred. The actor keeps a
/// single head for the atomic response pair and a bounded FIFO behind it, so
/// later control reads cannot overwrite the head or turn a normal burst into
/// a session-fatal protocol error. The operation deadline starts when the
/// OPEN is received; authorization timing starts when its first challenge is
/// prepared and is retained across retries.
#[derive(Debug)]
struct PendingOpen {
    open: Open,
    operation_deadline: DualDeadline,
    authorization: Option<PendingAuthorization>,
    _reservation: PendingOpenReservation,
}

fn pending_open_budget_max(max_streams: usize, max_queue_bytes: usize) -> usize {
    // This is an independent parsed-OPEN pool. It is capped by the same
    // configured ceiling, but is intentionally not folded into the journal
    // or M2 data/output aggregate; each bounded pool accounts for its own
    // representation and cannot borrow another pool's allowance.
    max_queue_bytes.min(max_streams.saturating_mul(M2_PENDING_OPEN_MAX_ESTIMATE))
}

/// Estimate the retained heap for one decoded OPEN plus the authorization
/// strings that may be prepared before its atomic response pair is admitted.
/// The canonical wire bytes are charged separately by OpenJournal; this pool
/// covers the second parsed representation and allocator/container headroom.
fn pending_open_retained_bytes(open: &Open) -> Option<usize> {
    let open_string_bytes = [
        open.message_id.len(),
        open.session_id.len(),
        open.operation_id.len(),
        open.service_id.len(),
        open.operation.len(),
    ]
    .into_iter()
    .try_fold(0usize, |total, bytes| total.checked_add(bytes))?
    .checked_add(
        open.metadata
            .iter()
            .try_fold(0usize, |total, (key, value)| {
                total
                    .checked_add(key.len())
                    .and_then(|total| total.checked_add(value.len()))
            })?,
    )?;
    let metadata_nodes = open
        .metadata
        .len()
        .checked_mul(M2_PENDING_OPEN_METADATA_NODE_BYTES)?;
    let permission_digest_bytes = open
        .metadata
        .get("permission_digest")
        .map_or(0, String::len);
    let generated_id_bytes = 4usize.checked_mul(M2_PENDING_OPEN_GENERATED_ID_BYTES)?;
    let authorization_payload = permission_digest_bytes.checked_add(generated_id_bytes)?;
    let retained_string_slots = 5usize
        .checked_add(open.metadata.len().checked_mul(2)?)?
        .checked_add(5)?;
    let string_headroom =
        retained_string_slots.checked_mul(M2_PENDING_OPEN_STRING_HEADROOM_BYTES)?;
    let payload_headroom = open_string_bytes
        .checked_add(authorization_payload)?
        .checked_mul(2)?;
    size_of::<PendingOpen>()
        .checked_add(metadata_nodes)
        .and_then(|total| total.checked_add(M2_PENDING_OPEN_CONTAINER_HEADROOM_BYTES))
        .and_then(|total| total.checked_add(string_headroom))
        .and_then(|total| total.checked_add(payload_headroom))
}

const M2_OPEN_JOURNAL_MAX_ENTRIES: usize = MAX_JOURNAL_ENTRIES;
/// Retired stream IDs are kept as disjoint inclusive ranges.  The range count
/// is not derived from the retained-entry cap: a gap can be a stream the
/// session still retains, but it can equally be an ID the owner allocated and
/// never named in an OPEN or a STREAM_FORGET, so sustained control-queue
/// pressure can open arbitrarily many.  The bound is enforced by coalescing
/// instead, which is safe because every absorbed ID is below the reclamation
/// watermark and therefore already benign.
const M2_RETIRED_STREAM_RANGES: usize = M2_OPEN_JOURNAL_MAX_ENTRIES + 64;
// The journal retains encoded wire messages and deadline metadata rather than
// parsed response trees. Keep a conservative fixed charge for the enclosing
// BTree/String/Vec/Message allocations in addition to their encoded bytes.
const M2_OPEN_JOURNAL_ENTRY_OVERHEAD: usize = 256;
const M2_OPEN_JOURNAL_RESPONSE_OVERHEAD: usize = 256;

#[derive(Clone, Debug)]
enum OpenJournalState {
    Pending,
    Completed {
        // Retain the exact outbound wire messages so replay does not retain
        // an uncharged parsed control tree or regenerate response identities.
        responses: Vec<Message>,
        deadlines: Vec<Option<DualDeadline>>,
    },
    Tombstone,
}

#[derive(Debug)]
struct OpenJournalEntry {
    canonical: Vec<u8>,
    stream_id: u64,
    operation_id: String,
    /// Receive order is independent of the BTreeMap message-ID order.  It
    /// reserves the first request for a stream for the whole session,
    /// including rejected and compacted entries.
    receive_ordinal: u64,
    /// The fixed request charge admitted by `observe`, retained so that
    /// reclamation releases exactly what the entry reserved.
    request_bytes: usize,
    response_bytes: usize,
    state: OpenJournalState,
}

#[derive(Debug)]
enum OpenJournalObservation {
    New,
    PendingDuplicate,
    CompletedDuplicate {
        responses: Vec<Message>,
        deadlines: Vec<Option<DualDeadline>>,
    },
    Tombstone,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OpenJournalError {
    Capacity,
    ConflictingMessage,
    MissingMessage,
    ConflictingResponse,
    TombstoneCapacity,
}

#[derive(Debug)]
struct OpenJournal {
    entries: BTreeMap<String, OpenJournalEntry>,
    next_receive_ordinal: u64,
    active_entries: usize,
    tombstones: usize,
    used_bytes: usize,
    max_active_entries: usize,
    max_bytes: usize,
}

impl OpenJournal {
    fn new(max_active_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            next_receive_ordinal: 0,
            active_entries: 0,
            tombstones: 0,
            used_bytes: 0,
            max_active_entries: max_active_entries.max(1),
            max_bytes,
        }
    }

    fn observe(
        &mut self,
        message_id: &str,
        canonical: &[u8],
        stream_id: u64,
        operation_id: &str,
    ) -> Result<OpenJournalObservation, OpenJournalError> {
        if let Some(entry) = self.entries.get(message_id) {
            if entry.canonical != canonical {
                return Err(OpenJournalError::ConflictingMessage);
            }
            return Ok(match &entry.state {
                OpenJournalState::Pending => OpenJournalObservation::PendingDuplicate,
                OpenJournalState::Completed {
                    responses,
                    deadlines,
                } => OpenJournalObservation::CompletedDuplicate {
                    responses: responses.clone(),
                    deadlines: deadlines.clone(),
                },
                OpenJournalState::Tombstone => OpenJournalObservation::Tombstone,
            });
        }
        // Keep the total retained table bounded by the tombstone budget.  An
        // active entry consumes one of the same fixed slots that its future
        // tombstone needs, so every admitted stream can still complete
        // STREAM_FORGET without discovering that no retention slot remains.
        if self.active_entries >= self.max_active_entries
            || self.entries.len() >= M2_OPEN_JOURNAL_MAX_ENTRIES
        {
            return Err(OpenJournalError::Capacity);
        }
        let charge = M2_OPEN_JOURNAL_ENTRY_OVERHEAD
            .checked_add(message_id.len())
            .and_then(|value| value.checked_add(canonical.len()))
            .and_then(|value| value.checked_add(operation_id.len()))
            .ok_or(OpenJournalError::Capacity)?;
        if charge > self.max_bytes.saturating_sub(self.used_bytes) {
            return Err(OpenJournalError::Capacity);
        }
        let receive_ordinal = self.next_receive_ordinal;
        self.next_receive_ordinal = self
            .next_receive_ordinal
            .checked_add(1)
            .ok_or(OpenJournalError::Capacity)?;
        self.entries.insert(
            message_id.to_owned(),
            OpenJournalEntry {
                canonical: canonical.to_vec(),
                stream_id,
                operation_id: operation_id.to_owned(),
                receive_ordinal,
                request_bytes: charge,
                response_bytes: 0,
                state: OpenJournalState::Pending,
            },
        );
        self.active_entries += 1;
        self.used_bytes += charge;
        Ok(OpenJournalObservation::New)
    }

    fn ensure_response_capacity(
        &self,
        message_id: &str,
        response_bytes: usize,
    ) -> Result<(), OpenJournalError> {
        let Some(entry) = self.entries.get(message_id) else {
            return Err(OpenJournalError::MissingMessage);
        };
        if !matches!(&entry.state, OpenJournalState::Pending) {
            return Err(OpenJournalError::ConflictingResponse);
        }
        if response_bytes > self.max_bytes.saturating_sub(self.used_bytes) {
            return Err(OpenJournalError::Capacity);
        }
        Ok(())
    }

    fn complete(
        &mut self,
        message_id: &str,
        responses: Vec<Message>,
        deadlines: Vec<Option<DualDeadline>>,
        response_bytes: usize,
    ) -> Result<(), OpenJournalError> {
        if responses.is_empty() || responses.len() != deadlines.len() {
            return Err(OpenJournalError::ConflictingResponse);
        }
        self.ensure_response_capacity(message_id, response_bytes)?;
        let entry = self
            .entries
            .get_mut(message_id)
            .ok_or(OpenJournalError::MissingMessage)?;
        entry.response_bytes = response_bytes;
        entry.state = OpenJournalState::Completed {
            responses,
            deadlines,
        };
        self.used_bytes += response_bytes;
        Ok(())
    }

    fn compact(&mut self, message_id: &str) -> Result<(), OpenJournalError> {
        if !self.entries.contains_key(message_id) {
            return Ok(());
        }
        if self
            .entries
            .get(message_id)
            .is_some_and(|entry| matches!(&entry.state, OpenJournalState::Tombstone))
        {
            return Ok(());
        }
        if self.tombstones >= M2_OPEN_JOURNAL_MAX_ENTRIES {
            return Err(OpenJournalError::TombstoneCapacity);
        }
        let released = {
            let entry = self
                .entries
                .get_mut(message_id)
                .expect("OPEN journal entry was checked above");
            let released = entry.response_bytes;
            entry.response_bytes = 0;
            entry.state = OpenJournalState::Tombstone;
            released
        };
        self.used_bytes = self.used_bytes.saturating_sub(released);
        self.active_entries = self.active_entries.saturating_sub(1);
        self.tombstones += 1;
        Ok(())
    }

    /// Release every entry bound to `stream_id`/`operation_id` once the
    /// owner's `STREAM_FORGET` for that exact identity has completed its
    /// carrier barriers.  This is the OPEN retry horizon in
    /// [protocol.md](../../../docs/protocol.md): the owner has asserted the
    /// entry is reclaimed and can never retry that message ID, so the journal
    /// stops paying for it.  The caller records the stream ID as retired, and
    /// the retired record — not the released entry — refuses a late retry and
    /// absorbs a repeated `STREAM_FORGET`.
    ///
    /// Returns the number of released entries.
    fn release_matching(&mut self, stream_id: u64, operation_id: &str) -> usize {
        let matching = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.stream_id == stream_id && entry.operation_id == operation_id)
            .map(|(message_id, _)| message_id.clone())
            .collect::<Vec<_>>();
        let mut released = 0;
        for message_id in matching {
            let Some(entry) = self.entries.remove(&message_id) else {
                continue;
            };
            self.used_bytes = self
                .used_bytes
                .saturating_sub(entry.request_bytes)
                .saturating_sub(entry.response_bytes);
            if matches!(&entry.state, OpenJournalState::Tombstone) {
                self.tombstones = self.tombstones.saturating_sub(1);
            } else {
                self.active_entries = self.active_entries.saturating_sub(1);
            }
            released += 1;
        }
        released
    }

    fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// The distinct stream IDs of the retained entries, lowest first, at
    /// most `limit` of them.
    fn stream_ids(&self, limit: usize) -> Vec<u64> {
        let ids: std::collections::BTreeSet<u64> =
            self.entries.values().map(|entry| entry.stream_id).collect();
        ids.into_iter().take(limit).collect()
    }

    fn stream_message_is_reserved_by_other(&self, stream_id: u64, message_id: &str) -> bool {
        self.entries
            .iter()
            .filter(|(_, entry)| entry.stream_id == stream_id)
            .min_by_key(|(_, entry)| entry.receive_ordinal)
            .is_some_and(|(first_message_id, _)| first_message_id != message_id)
    }

    fn retained_operation_matches(&self, stream_id: u64, operation_id: &str) -> Option<bool> {
        let mut found = false;
        for entry in self.entries.values() {
            if entry.stream_id == stream_id && !matches!(&entry.state, OpenJournalState::Tombstone)
            {
                found = true;
                if entry.operation_id == operation_id {
                    return Some(true);
                }
            }
        }
        found.then_some(false)
    }

    #[cfg(test)]
    fn used_bytes(&self) -> usize {
        self.used_bytes
    }
}

/// The session's monotonic record of stream IDs whose OPEN state has been
/// reclaimed: either the owner's `STREAM_FORGET` completed its barriers, or
/// the connector refused the request without journaling it because retention
/// was exhausted.  Its job is the second case, which the `forgotten_stream_through`
/// watermark cannot cover: nothing was ever forgotten for those IDs, so they
/// can sit above the watermark.  A later `STREAM_FORGET` naming one of them,
/// or naming anything at or below the watermark, is benign; one naming an
/// unretained ID above the watermark stays the protocol error it is.
///
/// IDs are kept as sorted, disjoint, non-adjacent inclusive ranges.  The
/// range count is bounded by coalescing the lowest gap, not by an invariant:
/// a gap can be an ID the owner allocated but never named in an OPEN or a
/// STREAM_FORGET (a failed control encode, or a full control queue), so
/// sustained control-queue pressure can open more gaps than retained entries.
/// Coalescing is counted, and is safe in both directions: it can only make
/// the record more permissive about an ID it never saw, never less, it never
/// makes an ID admissible, and every ID it absorbs lies below the watermark
/// and is therefore already benign for reclamation.
#[derive(Debug, Default)]
struct RetiredStreamIds {
    ranges: Vec<(u64, u64)>,
    coalesced_gaps: u64,
}

impl RetiredStreamIds {
    fn contains(&self, stream_id: u64) -> bool {
        self.ranges
            .binary_search_by(|range| {
                if range.1 < stream_id {
                    std::cmp::Ordering::Less
                } else if range.0 > stream_id {
                    std::cmp::Ordering::Greater
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }

    fn insert(&mut self, stream_id: u64) {
        let position = self.ranges.binary_search_by(|range| {
            if range.1.saturating_add(1) < stream_id {
                std::cmp::Ordering::Less
            } else if range.0.saturating_sub(1) > stream_id {
                std::cmp::Ordering::Greater
            } else {
                // Contains `stream_id` or is adjacent to it.
                std::cmp::Ordering::Equal
            }
        });
        match position {
            Ok(index) => {
                let range = &mut self.ranges[index];
                range.0 = range.0.min(stream_id);
                range.1 = range.1.max(stream_id);
                // One insert can bridge at most one neighbour on each side.
                if index + 1 < self.ranges.len()
                    && self.ranges[index].1.saturating_add(1) >= self.ranges[index + 1].0
                {
                    let next = self.ranges.remove(index + 1);
                    self.ranges[index].1 = self.ranges[index].1.max(next.1);
                }
                if index > 0 && self.ranges[index - 1].1.saturating_add(1) >= self.ranges[index].0 {
                    let current = self.ranges.remove(index);
                    self.ranges[index - 1].1 = self.ranges[index - 1].1.max(current.1);
                }
            }
            Err(index) => self.ranges.insert(index, (stream_id, stream_id)),
        }
        while self.ranges.len() > M2_RETIRED_STREAM_RANGES {
            let absorbed = self.ranges.remove(1);
            self.ranges[0].1 = self.ranges[0].1.max(absorbed.1);
            self.coalesced_gaps = self.coalesced_gaps.saturating_add(1);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.ranges.len()
    }

    /// The number of retired IDs, saturating.  Diagnostics only.
    fn retired_count(&self) -> u64 {
        self.ranges.iter().fold(0_u64, |total, range| {
            total.saturating_add(range.1.saturating_sub(range.0).saturating_add(1))
        })
    }
}

/// A refresh challenge prepared before the bounded control writer had room.
/// The challenge and its absolute deadline are retained so a retry neither
/// refreshes the authorization window nor marks a stream in-flight before its
/// challenge is actually queued.
#[derive(Debug)]
struct PendingAuthorizationRefresh {
    challenge: AuthorizationChallenge,
    auth_deadline: DualDeadline,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct PendingCarrierControl {
    acknowledged: Option<u64>,
    released_window_bytes: usize,
    window_limit: Option<u64>,
}

/// Where a retained `STREAM_FORGET`'s proof stands.
///
/// The owner control message may arrive before the independent data carrier
/// delivers the final ACK.  While the proof is `Awaiting`, late ACK/control
/// progress remains processable; the full proof is revalidated before
/// removal and expires at the absolute deadline if the channels never
/// converge.  The deadline exists only while the proof is awaited.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ForgetProof {
    /// The proof validated, on arrival or on a later revalidation.
    Validated,
    /// The proof may still complete; it is given up at `deadline`.
    Awaiting { deadline: Instant },
}

/// A proof that is already validated cannot converge again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ForgetProofAlreadyValidated;

impl ForgetProof {
    fn pending(self) -> bool {
        matches!(self, Self::Awaiting { .. })
    }

    fn deadline(self) -> Option<Instant> {
        match self {
            Self::Validated => None,
            Self::Awaiting { deadline } => Some(deadline),
        }
    }

    /// Move an awaited proof's deadline, so a test can make its window
    /// elapse.  A validated proof has no deadline and is left alone.
    #[cfg(test)]
    fn set_awaited_deadline(&mut self, deadline: Instant) {
        if let Self::Awaiting { deadline: current } = self {
            *current = deadline;
        }
    }

    /// The only transition: an awaited proof validated.
    fn converged(&mut self) -> Result<(), ForgetProofAlreadyValidated> {
        match *self {
            Self::Awaiting { .. } => {
                *self = Self::Validated;
                Ok(())
            }
            Self::Validated => Err(ForgetProofAlreadyValidated),
        }
    }
}

#[derive(Clone, Debug)]
struct PendingStreamForget {
    forget: tunnel_protocol::rotation_control::StreamForget,
    carriers: Vec<CarrierKey>,
    /// Each carrier's drain-barrier phase; see `forget_barriers`.
    barriers: ForgetBarriers<CarrierKey>,
    /// Whether the owner's proof has been validated yet.
    proof: ForgetProof,
    /// A FORGET received after QUIESCE must remain in the immutable roster
    /// until the rotation returns to Active.  The stream can drain its
    /// carriers now, but reclamation waits for the roster reference to end.
    defer_reclamation: bool,
}

/// A proof-pending `STREAM_FORGET` ran out of its revalidation window while
/// its proof was still consistent (see `expired_stream_forget_proof_error`).
fn stream_forget_proof_expired() -> ClientError {
    ClientError::Transport {
        scope: crate::STREAM_FORGET_PROOF_SCOPE,
        detail: crate::STREAM_FORGET_PROOF_EXPIRED.to_owned(),
    }
}

/// The connection id of the stand-in `active` carrier the actor holds while a
/// retained recovery has no live data socket.  Its sender is closed from the
/// moment it is made, so it can never carry a frame.
const RECOVERY_PLACEHOLDER_CONNECTION_ID: &str = "recovery-placeholder";

/// A stand-in active carrier for the recovery window, carrying the receive
/// debts of the carrier it replaces so they survive to the successor (task
/// row M4-50).
fn recovery_placeholder(pending_controls: BTreeMap<u64, PendingCarrierControl>) -> Carrier {
    Carrier {
        key: CarrierKey::new(0, RECOVERY_PLACEHOLDER_CONNECTION_ID),
        local_addr: None,
        tx: mpsc::channel(1).0,
        pending_controls,
        reader_cancel: CancellationToken::new(),
        reader: None,
        writer: None,
    }
}

fn is_recovery_placeholder(key: &CarrierKey) -> bool {
    key.matches(0, RECOVERY_PLACEHOLDER_CONNECTION_ID)
}

impl PendingCarrierControl {
    /// Fold another carrier's outstanding receive controls into this one.
    fn absorb(&mut self, other: Self) -> Result<(), ClientError> {
        if let Some(acknowledged) = other.acknowledged {
            self.record_ack(acknowledged);
        }
        self.record_window(other.released_window_bytes)?;
        if let Some(limit) = other.window_limit {
            self.record_window_limit(limit);
        }
        Ok(())
    }

    fn record_ack(&mut self, acknowledged: u64) {
        self.acknowledged = Some(
            self.acknowledged
                .map_or(acknowledged, |current| current.max(acknowledged)),
        );
    }

    fn record_window(&mut self, released_bytes: usize) -> Result<(), ClientError> {
        self.released_window_bytes = self
            .released_window_bytes
            .checked_add(released_bytes)
            .ok_or_else(|| ClientError::Protocol("receive byte counter exhausted".to_owned()))?;
        Ok(())
    }

    fn record_window_limit(&mut self, limit: u64) {
        self.window_limit = Some(
            self.window_limit
                .map_or(limit, |current| current.max(limit)),
        );
    }

    const fn is_empty(self) -> bool {
        self.acknowledged.is_none()
            && self.released_window_bytes == 0
            && self.window_limit.is_none()
    }
}

fn has_pending_output_for_stream(
    pending_outputs: &VecDeque<PendingOutput>,
    stream_id: u64,
) -> bool {
    pending_outputs
        .iter()
        .any(|output| output.stream_id == stream_id)
}

fn should_ack_incoming_frame(kind: FrameKind) -> bool {
    matches!(kind, FrameKind::Data | FrameKind::Fin | FrameKind::Reset)
}

#[derive(Debug)]
struct M2Stream {
    export: super::ExportConfig,
    operation_id: String,
    service_id: String,
    operation: String,
    auth: AuthContext,
    sequence: StreamState,
    pending: VecDeque<BufferedInput>,
    pending_bytes: usize,
    record_buffer: Vec<u8>,
    record_expected: Option<usize>,
    /// Request-direction terminal state; see `stream_state`.
    input: InputState,
    /// Response-direction terminal state, including a RESET admitted to the
    /// actor or deferred queue but not yet sequenced; see `stream_state`.
    output: OutputState,
    /// Present for a raw bidirectional stream — `http-forward/1` or a
    /// filesystem 9P session; see `m2_http`.
    http: Option<DeviceHttpState>,
    /// Present only for a filesystem stream: the live authorization the
    /// provider reads before every host call.
    ///
    /// The connector confirms and invalidates it from the same places it moves
    /// `auth` below, so the provider's recheck after a queue wait sees exactly
    /// what the actor sees, without the provider ever holding the actor's lock
    /// or caching a decision.
    fs_authority: Option<std::sync::Arc<crate::fs_export::StreamAuthority>>,
    /// The relay refused this stream's refresh challenge because it had
    /// already ended the stream, and its terminal frame has not been taken
    /// from the data carrier yet.  The authorization is invalidated; the
    /// connector answers the relay's FIN with its own, and resets instead if
    /// a record arrives first or the refused challenge's deadline passes.
    /// See `finish_stream_closed_during_refresh`.
    peer_close_awaited: bool,
    /// The relay's RESET discarded a record this stream was withholding
    /// behind an unanswered challenge.  Read only when that challenge is
    /// then refused as `stream closed`; see `stream_closed_refusal_lost_nothing`.
    peer_reset_discarded_record: bool,
}

/// Consume as many complete length-prefixed echo records as are available.
/// The buffer is the logical stream reassembly buffer, so an outer DATA frame
/// may contain a record tail, a complete record, and the start of the next
/// record.  Only the incomplete suffix remains retained after this function.
fn parse_echo_records(
    buffer: &mut Vec<u8>,
    expected: &mut Option<usize>,
    canary: &str,
    payload: &[u8],
) -> Result<Vec<Vec<u8>>, ()> {
    buffer.extend_from_slice(payload);
    let mut responses = Vec::new();
    let mut response_bytes = 0_usize;
    loop {
        let record_length = match *expected {
            Some(length) => length,
            None => {
                if buffer.len() < M2_RECORD_HEADER_BYTES {
                    break;
                }
                let length =
                    u32::from_be_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]) as usize;
                if length > M2_MAX_RECORD_BYTES {
                    return Err(());
                }
                *expected = Some(length);
                length
            }
        };
        let complete_length = M2_RECORD_HEADER_BYTES.saturating_add(record_length);
        if buffer.len() < complete_length {
            break;
        }
        let record = buffer[M2_RECORD_HEADER_BYTES..complete_length].to_vec();
        buffer.drain(..complete_length);
        *expected = None;
        let response_length = canary.len().saturating_add(record.len());
        if response_length > M2_MAX_RECORD_BYTES.saturating_add(M2_MAX_CANARY_BYTES) {
            return Err(());
        }
        let total_response_length = M2_RECORD_HEADER_BYTES.saturating_add(response_length);
        response_bytes = response_bytes.saturating_add(total_response_length);
        if response_bytes > M2_MAX_RESPONSE_BATCH_BYTES {
            return Err(());
        }
        let mut response = Vec::with_capacity(total_response_length);
        response.extend_from_slice(&(response_length as u32).to_be_bytes());
        response.extend_from_slice(canary.as_bytes());
        response.extend_from_slice(&record);
        responses.push(response);
    }
    if buffer.len() > M2_MAX_REASSEMBLY_BYTES {
        return Err(());
    }
    Ok(responses)
}

impl M2Stream {
    fn is_streaming(&self) -> bool {
        self.operation == "echo_stream"
    }

    fn terminal(&self) -> bool {
        self.output.fin() || self.output.reset()
    }
}

/// Whether a new output of `kind` must be suppressed because the connector
/// already ended its direction.  Only an HTTP stream's RESET may follow its
/// FIN.
fn output_blocked(stream: &M2Stream, kind: FrameKind) -> bool {
    if stream.is_http() && kind == FrameKind::Reset {
        stream.output.reset()
    } else {
        stream.terminal()
    }
}

fn queue_reset_once(stream: &mut M2Stream) -> bool {
    // An HTTP response may complete (FIN) before its upload is aborted; the
    // protocol lets RESET follow FIN solely to reset the stream.
    let may_follow_fin = stream.is_http();
    stream
        .output
        .transition(OutputEvent::QueueReset { may_follow_fin })
        .is_ok()
}

fn physical_key_is_tracked(
    key: &CarrierKey,
    active: Option<&CarrierKey>,
    candidate: Option<&CarrierKey>,
    retiring: Option<&CarrierKey>,
) -> bool {
    [active, candidate, retiring]
        .into_iter()
        .flatten()
        .any(|tracked| tracked == key)
}

fn attempt_key_is_tracked(key: &CarrierKey, attempt: &RotationAttemptIdentity) -> bool {
    (attempt.old_generation == key.generation && attempt.old_connection_id == key.connection_id)
        || (attempt.new_generation == key.generation
            && attempt.new_connection_id == key.connection_id)
}

fn bounded_candidate_deadline(
    now_ms: u64,
    remaining_ms: u64,
    episode_deadline_ms: u64,
) -> Result<u64, ClientError> {
    let wire_deadline = now_ms
        .checked_add(remaining_ms)
        .ok_or_else(|| ClientError::Protocol("recovery prepare deadline overflow".to_owned()))?;
    let deadline = wire_deadline.min(episode_deadline_ms);
    if deadline <= now_ms {
        return Err(ClientError::Protocol(
            "recovery prepare deadline expired".to_owned(),
        ));
    }
    Ok(deadline)
}

#[derive(Debug)]
enum ActorEvent {
    Data(CarrierEvent),
}

struct M2Actor {
    config: RuntimeConfig,
    session: SessionInfo,
    owner_id: String,
    owner_fence: Option<OwnerFenceState>,
    rotation: RotationState,
    control_queue: OutboundQueue,
    pending_critical_controls: VecDeque<PendingCriticalControl>,
    pending_critical_control_bytes: usize,
    data_budget: Arc<QueueBudget>,
    events: mpsc::Sender<ActorEvent>,
    /// Registered in-process HTTP exports and their diagnostics.
    http_handlers: HttpHandlers,
    /// Bounded request channel from HTTP exchange tasks to this actor.
    http_requests: mpsc::Sender<HttpActorRequest>,
    active: Carrier,
    candidate: Option<Carrier>,
    retiring: Option<Carrier>,
    pending_candidate: Option<PendingCandidate>,
    pending_candidate_close: Option<(RotationAttemptIdentity, ClosureEvidence)>,
    /// The owner's WELCOME listed `rotate-candidate-failed-v1` (task rows
    /// E1-41, E1-51).  Without it nothing is reported and an opened
    /// candidate is not watched before its `DATA_READY`: an owner that does
    /// not know the message fails the control socket on it, and noticing a
    /// loss early would only freeze admission sooner with nobody to tell.
    reports_candidate_failure: bool,
    /// The attempt whose candidate loss was reported; one report an attempt.
    candidate_failure_reported: Option<RotationAttemptIdentity>,
    recovery: Option<RecoveryRuntime>,
    /// Retain the completed recovery handshake until its immutable episode
    /// deadline so duplicate READY/SNAPSHOT requests can be answered from the
    /// same bounded messages after activation.
    completed_recovery: Option<RecoveryRuntime>,
    control_journal: Option<ControlJournal>,
    rotation_journal: Option<ControlJournal>,
    rotation_journal_attempt: Option<RotationAttemptIdentity>,
    rotation_journal_deadline_ms: Option<u64>,
    rotation_prepare_message_id: Option<String>,
    phase_ids: RotationPhaseMessageIds,
    rotation_reply_cache: BTreeMap<String, ControlMessage>,
    completed_rotation: Option<RotationJournalTombstone>,
    recovery_requested: bool,
    /// The first active-carrier terminal event that started this recovery
    /// episode.  It is retained until verified activation so a later
    /// retained-recovery failure can explain the original data-loss trigger.
    first_recovery_trigger: Option<RecoveryTrigger>,
    /// Physical IDs released by RotationState during the current recovery
    /// episode. Closure evidence remains in `closed_for_recovery` for late
    /// event fencing, while this set prevents a later attempt from trying to
    /// release an already released historical carrier again.
    released_recovery_connections: BTreeSet<String>,
    /// The last recovery reset that crossed the fenced successor activation
    /// boundary.  This is retained as bounded identity metadata for the CLI
    /// status stream; it is cleared when a new recovery episode begins.
    last_recovery_reset_reason: Option<&'static str>,
    last_recovery_successor: Option<RotationAttemptIdentity>,
    /// Retain only the last bounded attempt timing after a verified reset so
    /// a coalesced watch stream still carries terminal recovery metadata.
    last_recovery_attempt: Option<u64>,
    last_recovery_attempt_started_at_ms: Option<u64>,
    last_recovery_attempt_deadline_ms: Option<u64>,
    closed_for_recovery: BTreeMap<String, ClosureEvidence>,
    streams: BTreeMap<u64, M2Stream>,
    open_journal: OpenJournal,
    // Parsed deferred OPEN trees are charged in a separate pool from the
    // canonical wire journal and released by their owned reservation token.
    pending_open_budget: Arc<QueueBudget>,
    pending_open: Option<PendingOpen>,
    // The head is retried atomically; later OPENs retain their receive-time
    // operation deadlines in FIFO order and are bounded by max_streams.
    pending_open_queue: VecDeque<PendingOpen>,
    // At most one prepared refresh exists per admitted stream, so this map is
    // bounded by the configured stream cap and cannot retain an unbounded
    // control burst.
    pending_authorization_refreshes: BTreeMap<u64, PendingAuthorizationRefresh>,
    admission: Admission,
    /// Streams ended because their operation authorization lapsed.
    auth_expired_streams: u64,
    /// OPEN refusals this session has sent, by fixed code (M7-C167).
    open_refusals_sent: crate::OpenRefusalCounts,
    /// Every `expire_stream` call, for the M6-C88 regression test.
    #[cfg(test)]
    expire_stream_calls: u64,
    /// Every snapshot `publish_status` sent, in order, for the M7-C123
    /// regression test.  The watch channel coalesces snapshots, so a torn
    /// intermediate one is only deterministically observable here.
    #[cfg(test)]
    published_statuses: (
        mpsc::UnboundedSender<ConnectionStatus>,
        mpsc::UnboundedReceiver<ConnectionStatus>,
    ),
    /// The history a test has collected from `published_statuses` so far.
    #[cfg(test)]
    published_history: Vec<ConnectionStatus>,
    pending_outputs: VecDeque<PendingOutput>,
    pending_output_bytes: usize,
    peer_fence: Option<FenceSnapshot>,
    local_fence: Option<FenceSnapshot>,
    sent_drain_proof: bool,
    quiesce: QuiesceStep<RotateQuiesce>,
    pending_retire: Option<RotateRetire>,
    pending_forgets: BTreeMap<u64, PendingStreamForget>,
    /// When this session first refused an OPEN because its retention (the
    /// OPEN journal, or the retained stream table full of terminal streams)
    /// was exhausted, reset by the next reclamation (task row M7-C95).
    open_retention_exhausted_since: Option<Instant>,
    /// When the M6-C120 read gate last stopped control reads, while it still
    /// holds them stopped.  The M7-C95 give-up clock does not run while reads
    /// are stopped: the `STREAM_FORGET`s that would reclaim retention arrive
    /// on control (task row M6-C148).
    open_retention_paused_at: Option<Instant>,
    /// Test-only record of the read gate's changes (task row M6-C148).
    #[cfg(test)]
    read_gate_probe: Option<super::WriterTestGate>,
    /// Highest terminal stream ID whose carrier barriers have completed.
    /// Relay stream IDs are allocated monotonically for a session, so this
    /// scalar keeps late frames from forgotten streams from creating an
    /// unknown-stream RESET without retaining an unbounded tombstone set.
    forgotten_stream_through: u64,
    /// Stream IDs whose OPEN journal state the session has reclaimed at the
    /// OPEN retry horizon, or refused without journaling.  A `STREAM_FORGET`
    /// naming one of these is benign; one naming an ID that was never here
    /// stays a protocol error.
    retired_streams: RetiredStreamIds,
    peer_fence_message_id: Option<String>,
    rotation_started: Instant,
    rotations_completed: u64,
    /// Sockets this session declared dead by the receive deadline.
    socket_receive_timeouts: u64,
    /// Late DATA_READY messages ignored because they named the rotation
    /// candidate this attempt had already closed
    /// (`is_closed_rotation_candidate_ready`; task row E1-63, item 5).
    late_candidate_readiness_ignored: u64,
    /// The filesystem mutation ledger, summed over completed exchanges.
    ///
    /// Folded in exactly once from the completed report slot at retirement or
    /// from `HttpActorRequest::Done`, then retained in every status snapshot.
    fs_counters: crate::FsCounters,
    status: watch::Sender<ConnectionStatus>,
    cancellation: CancellationToken,
    control_local_addr: Option<std::net::SocketAddr>,
}

struct PendingCriticalControl {
    message: Message,
    deadline: DualDeadline,
    bytes: usize,
}

mod admission;
use admission::{Admission, AdmissionEvent};
mod recovery_state;
use recovery_state::{RecoveryEvent, RecoveryProgress};
mod rotation_steps;
use rotation_steps::{QuiesceEvent, QuiesceStep, RotationPhaseMessageIds};

#[allow(clippy::too_many_arguments)]
async fn run_m2_session(
    config: RuntimeConfig,
    session: SessionInfo,
    welcome: tunnel_protocol::Welcome,
    owner_id: String,
    owner_fence: Option<OwnerFenceState>,
    rotation_config: RotationConfig,
    control_sink: ClientSink,
    mut control_stream: ClientStream,
    data_sink: ClientSink,
    data_stream: ClientStream,
    cancellation: CancellationToken,
    readiness: watch::Sender<Readiness>,
    status: watch::Sender<ConnectionStatus>,
    control_local_addr: Option<std::net::SocketAddr>,
    active_local_addr: Option<std::net::SocketAddr>,
    test_writer_gate: Option<super::WriterTestGate>,
    http_handlers: HttpHandlers,
) -> Result<(), ClientError> {
    let (events_tx, mut events_rx) = mpsc::channel(M2_EVENT_CAPACITY);
    // Each HTTP exchange task holds at most one outstanding request.
    let (http_requests_tx, mut http_requests_rx) =
        mpsc::channel(config.limits.max_streams.max(1).saturating_mul(2));
    let (writer_failure_tx, mut writer_failure_rx) = mpsc::channel(2);
    let (control_queue, control_receiver) = OutboundQueue::new(
        config.limits.max_queue_frames.min(16),
        M2_CONTROL_QUEUE_BYTES.min(config.limits.max_queue_bytes),
        cancellation.clone(),
    );
    #[cfg(test)]
    let read_gate_probe = test_writer_gate.clone();
    #[cfg(test)]
    let mut forget_tick_hook = read_gate_probe
        .clone()
        .filter(|gate| gate.forget_tick.get().is_some());
    let control_writer = tokio::spawn(super::writer_loop(
        WriterKind::Control,
        control_sink,
        control_receiver,
        writer_failure_tx.clone(),
        cancellation.clone(),
        test_writer_gate,
    ));
    let data_budget = Arc::new(QueueBudget {
        bytes: std::sync::atomic::AtomicUsize::new(0),
        maximum: config.limits.max_queue_bytes,
    });
    let active_key = CarrierKey::new(session.generation, welcome.connection_id.clone());
    let active = spawn_carrier(
        active_key,
        data_sink,
        data_stream,
        data_budget.clone(),
        events_tx.clone(),
        cancellation.clone(),
        active_local_addr,
    );
    let rotation = RotationState::new(
        session.session_id.clone(),
        owner_id.clone(),
        session.epoch,
        session.generation,
        welcome.connection_id.clone(),
        rotation_config,
    )
    .map_err(|error| ClientError::Protocol(format!("invalid rotation state: {error}")))?;
    let open_journal = OpenJournal::new(
        retained_stream_limit(config.limits.max_streams).max(1),
        config.limits.max_queue_bytes.min(MAX_JOURNAL_BYTES),
    );
    let pending_open_budget = Arc::new(QueueBudget {
        bytes: std::sync::atomic::AtomicUsize::new(0),
        maximum: pending_open_budget_max(config.limits.max_streams, config.limits.max_queue_bytes),
    });
    let mut actor = M2Actor {
        config,
        session,
        owner_id,
        owner_fence,
        rotation,
        control_queue,
        pending_critical_controls: VecDeque::new(),
        pending_critical_control_bytes: 0,
        data_budget,
        events: events_tx.clone(),
        http_handlers,
        http_requests: http_requests_tx,
        active,
        candidate: None,
        retiring: None,
        pending_candidate: None,
        pending_candidate_close: None,
        reports_candidate_failure: welcome
            .supported_features
            .iter()
            .any(|feature| feature == tunnel_protocol::ROTATE_CANDIDATE_FAILED_FEATURE),
        candidate_failure_reported: None,
        recovery: None,
        completed_recovery: None,
        control_journal: None,
        rotation_journal: None,
        rotation_journal_attempt: None,
        rotation_journal_deadline_ms: None,
        rotation_prepare_message_id: None,
        phase_ids: RotationPhaseMessageIds::default(),
        rotation_reply_cache: BTreeMap::new(),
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
        streams: BTreeMap::new(),
        open_journal,
        pending_open_budget,
        pending_open: None,
        pending_open_queue: VecDeque::new(),
        pending_authorization_refreshes: BTreeMap::new(),
        admission: Admission::Open,
        auth_expired_streams: 0,
        open_refusals_sent: crate::OpenRefusalCounts::default(),
        #[cfg(test)]
        expire_stream_calls: 0,
        #[cfg(test)]
        published_statuses: mpsc::unbounded_channel(),
        #[cfg(test)]
        published_history: Vec::new(),
        pending_outputs: VecDeque::new(),
        pending_output_bytes: 0,
        peer_fence: None,
        local_fence: None,
        sent_drain_proof: false,
        quiesce: QuiesceStep::Idle,
        pending_retire: None,
        pending_forgets: BTreeMap::new(),
        open_retention_exhausted_since: None,
        open_retention_paused_at: None,
        #[cfg(test)]
        read_gate_probe: read_gate_probe.clone(),
        forgotten_stream_through: 0,
        retired_streams: RetiredStreamIds::default(),
        peer_fence_message_id: None,
        rotation_started: Instant::now(),
        rotations_completed: 0,
        socket_receive_timeouts: 0,
        late_candidate_readiness_ignored: 0,
        fs_counters: crate::FsCounters::default(),
        status,
        cancellation: cancellation.clone(),
        control_local_addr,
    };
    actor.publish_status();
    #[cfg(test)]
    tests::c240_actor_loop::observe(&actor, None);
    let mut deadline_timer = tokio::time::interval_at(
        tokio::time::Instant::now() + M2_DEADLINE_POLL,
        M2_DEADLINE_POLL,
    );
    deadline_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut control_watch = Watched::new(&mut control_stream);
    let result = loop {
        // The same gate the control branch below is guarded by: note a pause
        // or a resume for the M7-C95 give-up clock (task row M6-C148).
        actor.observe_control_read_gate_at(Instant::now());
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => break Ok(()),
            Some(failure) = writer_failure_rx.recv() => break Err(ClientError::Transport {
                scope: match failure.0 {
                    WriterKind::Control => "control writer",
                    WriterKind::Data => "data writer",
                },
                detail: "writer stopped".to_owned(),
            }),
            _ = deadline_timer.tick() => {
                if let Err(error) = actor.flush_pending_open() {
                    break Err(error);
                }
                if let Err(error) = actor.flush_pending_critical_controls() {
                    break Err(error);
                }
                if let Err(error) = actor.flush_pending_carrier_controls() {
                    break Err(error);
                }
                if let Err(error) = actor.flush_pending_outputs().await {
                    break Err(error);
                }
                if let Err(error) = actor.retry_all_http_parked().await {
                    break Err(error);
                }
                if let Err(error) = actor.apply_pending_quiesce() {
                    break Err(error);
                }
                if actor.pending_open.is_none()
                    && let Err(error) = actor.retry_pending_retire().await
                {
                    break Err(error);
                }
                #[cfg(test)]
                if let Some(gate) = forget_tick_hook.take()
                    && let Some(hook) = gate.forget_tick.get()
                {
                    (hook.seed)(&mut actor);
                    hook.entered.notify_one();
                    hook.release.notified().await;
                }
                if let Err(error) = actor.retry_pending_forget_barriers() {
                    break Err(error);
                }
                // A deferred OPEN retains its own pair and deadline, while
                // maintenance and inbound critical controls continue to make
                // bounded progress. Refresh admission handles queue pressure
                // without changing a stream's authorization state early.
                if let Err(error) = actor.refresh_authorizations().await {
                    break Err(error);
                }
                if let Err(error) = actor.handle_rotation_deadline().await {
                    break Err(error);
                }
                if let Err(error) = actor.check_open_retention_exhaustion() {
                    break Err(error);
                }
            }
            // Back-pressure the owner rather than fail the session when the
            // critical spill is short of headroom (task row M6-C120).
            control = control_watch.next(), if actor.control_read_ready() => {
                if let Err(error) = actor.flush_pending_open() {
                    break Err(error);
                }
                if let Err(error) = actor.flush_pending_critical_controls() {
                    break Err(error);
                }
                match control {
                    Received::Item(Some(Ok(message))) => {
                        if let Err(error) = actor.handle_control_message(message).await {
                            break Err(error);
                        }
                    }
                    Received::Item(Some(Err(error))) => break Err(actor.control_lost_error(sanitize_error(&error.to_string()))),
                    Received::Item(None) => break Err(actor.control_lost_error("control socket closed".to_owned())),
                    // The relay's keepalive stopped arriving and nothing
                    // else did: the path is dead and no close will come.
                    Received::Silent => break Err(actor.control_silent_error()),
                }
            }
            Some(request) = http_requests_rx.recv() => {
                if let Err(error) = actor.handle_http_request(request).await {
                    break Err(error);
                }
            }
            event = events_rx.recv() => {
                let Some(event) = event else { break Err(ClientError::Transport { scope: "data actor", detail: "event channel closed".to_owned() }); };
                if let Err(error) = actor.handle_event(event).await {
                    break Err(error);
                }
            }
        }
        // HTTP exchanges' progress clocks pause for exactly the writer
        // freeze this event may have started or ended.
        actor.publish_http_freeze();
        #[cfg(test)]
        tests::c240_actor_loop::observe(&actor, None);
    };
    // Read before this loop cancels the token itself below: only a stop or a
    // dropped handle has cancelled it at this point.
    let result = m2_session_result(cancellation.is_cancelled(), result);
    readiness.send(Readiness::Stopping).ok();
    #[cfg(test)]
    tests::c240_actor_loop::phase("stopping");
    cancellation.cancel();
    actor.close_all_carriers().await;
    {
        // Preserve the original result-drop boundary before Closed publication.
        let _control_join = control_writer.await;
        #[cfg(test)]
        tests::c240_actor_loop::control_joined(matches!(
            _control_join,
            Ok(Ok(())) | Ok(Err(ClientError::Cancelled))
        ));
    }
    let reason = match &result {
        Ok(()) => "stopped".to_owned(),
        Err(ClientError::Cancelled) => "cancelled".to_owned(),
        Err(error) => error.safe_message(),
    };
    actor.publish_closed(reason.clone());
    readiness.send(Readiness::Closed { reason }).ok();
    #[cfg(test)]
    tests::c240_actor_loop::phase("closed");
    result
}

/// The M2 session's result once its loop has ended (task row M7-C84).
///
/// A stop cancels the shared token, and the carrier writers exit on that same
/// token.  The loop selects on cancellation first, but a stop that lands while
/// a deadline tick or an event is being handled resumes that body into a
/// writer that has already gone, so the body fails with, for example,
/// `stream forget barrier: data writer stopped before barrier completion`.
/// That error is the stop's own teardown, not a session fault, so once the
/// token was cancelled before the loop ended the session reports a stop, as
/// the M1 supervisor already does through `session_failure_result`.  Without
/// a stop every error still fails the session.
fn m2_session_result(
    cancellation_requested: bool,
    result: Result<(), ClientError>,
) -> Result<(), ClientError> {
    match result {
        Ok(()) => Ok(()),
        Err(error) => super::session_failure_result(cancellation_requested, error),
    }
}

fn spawn_carrier(
    key: CarrierKey,
    socket_sink: ClientSink,
    socket_stream: ClientStream,
    budget: Arc<QueueBudget>,
    events: mpsc::Sender<ActorEvent>,
    cancellation: CancellationToken,
    local_addr: Option<std::net::SocketAddr>,
) -> Carrier {
    let (tx, receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
    let reader_key = key.clone();
    let reader_events = events.clone();
    let reader_cancel = cancellation.child_token();
    let reader_cancel_for_carrier = reader_cancel.clone();
    let reader = tokio::spawn(async move {
        carrier_reader_loop(reader_key, socket_stream, reader_events, reader_cancel).await;
    });
    let writer_key = key.clone();
    let writer_events = events;
    let writer_cancel = cancellation;
    let writer = tokio::spawn(async move {
        carrier_writer_loop(
            writer_key,
            socket_sink,
            receiver,
            writer_events,
            writer_cancel,
        )
        .await;
    });
    let _ = budget;
    Carrier {
        key,
        local_addr,
        tx,
        pending_controls: BTreeMap::new(),
        reader_cancel: reader_cancel_for_carrier,
        reader: Some(reader),
        writer: Some(writer),
    }
}

async fn send_carrier_event(
    events: &mpsc::Sender<ActorEvent>,
    event: ActorEvent,
    cancellation: &CancellationToken,
) -> bool {
    tokio::select! {
        _ = cancellation.cancelled() => false,
        result = events.send(event) => result.is_ok(),
    }
}

async fn carrier_reader_loop(
    key: CarrierKey,
    stream: ClientStream,
    events: mpsc::Sender<ActorEvent>,
    cancellation: CancellationToken,
) {
    let mut stream = Watched::new(stream);
    let mut peer_closed = false;
    let mut silent = false;
    loop {
        let next = tokio::select! {
            _ = cancellation.cancelled() => break,
            item = stream.next() => item,
        };
        let next = match next {
            Received::Item(item) => item,
            // Every data socket has this reader, a rotation's candidate
            // included, so each is held to the deadline on its own.
            Received::Silent => {
                silent = true;
                break;
            }
        };
        match next {
            Some(Ok(Message::Close(_))) => {
                peer_closed = true;
                break;
            }
            Some(Ok(message)) => {
                if !send_carrier_event(
                    &events,
                    ActorEvent::Data(CarrierEvent::Message {
                        key: key.clone(),
                        message: Box::new(message),
                    }),
                    &cancellation,
                )
                .await
                {
                    return;
                }
            }
            Some(Err(_)) | None => break,
        }
    }
    let _ = send_carrier_event(
        &events,
        ActorEvent::Data(CarrierEvent::ReaderClosed {
            key,
            peer_closed,
            silent,
        }),
        &cancellation,
    )
    .await;
}

async fn carrier_writer_loop(
    key: CarrierKey,
    mut sink: ClientSink,
    mut receiver: mpsc::Receiver<CarrierCommand>,
    events: mpsc::Sender<ActorEvent>,
    cancellation: CancellationToken,
) {
    let mut explicit_close = false;
    loop {
        let command = tokio::select! {
            biased;
            _ = cancellation.cancelled() => {
                let _ = tokio::time::timeout(M2_CLOSE_TIMEOUT, sink.close()).await;
                break;
            }
            command = receiver.recv() => command,
        };
        let Some(command) = command else {
            let _ = tokio::time::timeout(M2_CLOSE_TIMEOUT, sink.close()).await;
            break;
        };
        match command {
            CarrierCommand::Frame(mut frame) => {
                let bytes = std::mem::take(&mut frame.bytes);
                let result = tokio::time::timeout(
                    M2_WRITER_TIMEOUT,
                    sink.send(Message::Binary(bytes.into())),
                )
                .await;
                match result {
                    Ok(Ok(())) => {}
                    _ => {
                        let _ = tokio::select! {
                            _ = cancellation.cancelled() => false,
                            result = events.send(ActorEvent::Data(CarrierEvent::WriterFailed {
                                key: key.clone(),
                                detail: "data writer stopped",
                            })) => result.is_ok(),
                        };
                        return;
                    }
                }
            }
            CarrierCommand::Barrier => {
                let _ = send_carrier_event(
                    &events,
                    ActorEvent::Data(CarrierEvent::BarrierComplete { key: key.clone() }),
                    &cancellation,
                )
                .await;
            }
            CarrierCommand::Close(reply) => {
                explicit_close = true;
                let _ = tokio::time::timeout(M2_CLOSE_TIMEOUT, sink.close()).await;
                let _ = reply.send(());
                break;
            }
        }
    }
    if !explicit_close {
        let _ = send_carrier_event(
            &events,
            ActorEvent::Data(CarrierEvent::WriterClosed { key }),
            &cancellation,
        )
        .await;
    }
}

impl M2Actor {
    fn now_ms(&self) -> u64 {
        self.rotation_started
            .elapsed()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64
    }

    fn carrier_role(&self, key: &CarrierKey) -> CarrierRole {
        if self.active.key == *key {
            return CarrierRole::Active;
        }
        if self
            .candidate
            .as_ref()
            .is_some_and(|carrier| carrier.key == *key)
        {
            return CarrierRole::Candidate;
        }
        if self
            .retiring
            .as_ref()
            .is_some_and(|carrier| carrier.key == *key)
        {
            return CarrierRole::Retiring;
        }
        if self.pending_candidate.as_ref().is_some_and(|pending| {
            pending.attempt.new_generation == key.generation
                && pending.attempt.new_connection_id == key.connection_id
        }) {
            return CarrierRole::PendingCandidate;
        }
        if self
            .pending_candidate_close
            .as_ref()
            .is_some_and(|(attempt, _)| {
                attempt.new_generation == key.generation
                    && attempt.new_connection_id == key.connection_id
            })
        {
            return CarrierRole::PendingCandidateClose;
        }
        if self.closed_for_recovery.contains_key(&key.connection_id) {
            return CarrierRole::RecoveryClosed;
        }
        CarrierRole::Unknown
    }

    /// Record only the first active-carrier terminal event while the session
    /// is still healthy.  Candidate/retiring events belong to a rotation
    /// attempt and must never be reported as the cause of a later recovery.
    fn remember_recovery_trigger(&mut self, class: RecoveryTriggerClass, key: &CarrierKey) {
        if self.first_recovery_trigger.is_some()
            || self.recovery_requested
            || self.recovery.is_some()
            || self.rotation.phase() != RotationPhase::Active
        {
            return;
        }
        let role = self.carrier_role(key);
        if role != CarrierRole::Active {
            return;
        }
        self.first_recovery_trigger = Some(RecoveryTrigger {
            class,
            role,
            generation: key.generation,
        });
    }

    /// A recovery episode is beginning on the owner's word.  If this
    /// connector saw no terminal event on its active carrier first, the
    /// owner's announcement is what the episode's diagnostics name: an
    /// episode with no recorded cause loses the context of every later
    /// failure in it (measured on a hosted Linux run of the E1-33 held-cut
    /// gate, where the exit read only "bounded rotation state failure").
    fn remember_owner_began_recovery(&mut self, generation: u64) {
        if self.first_recovery_trigger.is_none() {
            self.first_recovery_trigger = Some(RecoveryTrigger {
                class: RecoveryTriggerClass::OwnerBegan,
                role: CarrierRole::Active,
                generation,
            });
        }
    }

    fn retained_recovery_detail(&self, detail: &str) -> String {
        self.first_recovery_trigger
            .map_or_else(|| detail.to_owned(), |trigger| trigger.append_to(detail))
    }

    /// Return the aggregate bytes retained by every M2 data path.  Sequence
    /// replay, receive gaps/ready frames, authorization buffering, record
    /// reassembly, deferred output and carrier queues all draw from the same
    /// configured ceiling; per-stream sequence limits are only a second,
    /// local guard.
    fn aggregate_retained_bytes(&self) -> usize {
        let mut total = self
            .data_budget
            .current()
            .saturating_add(self.pending_output_bytes);
        for stream in self.streams.values() {
            total = total
                .saturating_add(stream.pending_bytes)
                .saturating_add(stream.record_buffer.len())
                .saturating_add(
                    stream
                        .http
                        .as_ref()
                        .map_or(0, DeviceHttpState::retained_bytes),
                );
            for direction in [Direction::ConnectorToRelay, Direction::RelayToConnector] {
                let state = stream.sequence.direction(direction);
                total = total
                    .saturating_add(state.replay_bytes())
                    .saturating_add(state.reorder_bytes())
                    .saturating_add(state.ready_bytes());
            }
        }
        total
    }

    fn ensure_bulk_retained_capacity(&self, additional: usize) -> Result<(), ClientError> {
        self.ensure_retained_capacity_with_reserve(additional, true)
    }

    fn ensure_retained_capacity_with_reserve(
        &self,
        additional: usize,
        preserve_critical_bytes: bool,
    ) -> Result<(), ClientError> {
        let reserved = if preserve_critical_bytes {
            critical_reserved_bytes(self.config.limits.max_queue_bytes)
        } else {
            0
        };
        let maximum = self.config.limits.max_queue_bytes.saturating_sub(reserved);
        if self
            .aggregate_retained_bytes()
            .checked_add(additional)
            .is_none_or(|total| total > maximum)
        {
            #[cfg(test)]
            tests::c240_actor_loop::observe(self, Some(additional));
            return Err(ClientError::QueueLimit);
        }
        Ok(())
    }

    async fn handle_rotation_deadline(&mut self) -> Result<(), ClientError> {
        let now = self.now_ms();
        if self
            .pending_candidate
            .as_ref()
            .is_some_and(|pending| now >= pending.deadline_ms)
        {
            return self.expire_pending_candidate().await;
        }
        if self.poll_unattached_candidate() {
            return self.lose_unattached_candidate().await;
        }
        if self.recovery.as_ref().is_some_and(|recovery| {
            recovery
                .attempt_deadline_ms
                .is_some_and(|deadline| now >= deadline)
        }) {
            if self.pending_candidate.is_some() {
                return self.expire_pending_candidate().await;
            }
            return Err(ClientError::Transport {
                scope: "retained recovery",
                detail: self.retained_recovery_detail("recovery candidate phase deadline expired"),
            });
        }
        let before = self.rotation.phase();
        let after = self.rotation.tick(now);
        match after {
            RotationPhase::Aborting if before != RotationPhase::Aborting => {
                // The owner still decides whether the known-uncommitted
                // attempt is aborted.  Freeze old writes until that decision
                // arrives; the overlap deadline must never revive them.
                self.admission.apply(AdmissionEvent::Freeze);
                self.publish_status();
            }
            RotationPhase::Recovering
                if before != RotationPhase::Recovering && self.recovery.is_none() =>
            {
                return Err(ClientError::Transport {
                    scope: "data rotation",
                    detail: if self.pending_candidate_close.is_some() {
                        "candidate abort owner decision not received before overlap deadline"
                    } else {
                        "rotation deadline requires retained recovery"
                    }
                    .to_owned(),
                });
            }
            RotationPhase::Recovering
                if self
                    .recovery
                    .as_ref()
                    .is_some_and(|recovery| self.now_ms() >= recovery.deadline_ms) =>
            {
                return Err(ClientError::Transport {
                    scope: "retained recovery",
                    detail: self.retained_recovery_detail("recovery episode deadline expired"),
                });
            }
            RotationPhase::Retiring
                if self.retiring.is_some() && self.rotation.status().deadline_forced_retirement =>
            {
                // protocol.md, absolute overlap deadline: "after commit,
                // forcibly close any old transport still lingering".  The
                // machine records the forced retirement without leaving
                // `Retiring`; the connector releases its own half here rather
                // than waiting for the owner's forced COMPLETE.  The carrier
                // guard makes this arm fire exactly once per attempt.
                self.force_retire_at_overlap_deadline().await?;
            }
            RotationPhase::Closed => {
                return Err(ClientError::Transport {
                    scope: "data rotation",
                    detail: "rotation state closed".to_owned(),
                });
            }
            _ => {}
        }
        Ok(())
    }

    fn publish_status(&self) {
        let rotation_status = self.rotation.status();
        let mut emitted = 0_u64;
        let mut received = 0_u64;
        let mut replay_frames = 0_usize;
        let mut replay_bytes = 0_usize;
        for stream in self.streams.values() {
            for direction in [Direction::ConnectorToRelay, Direction::RelayToConnector] {
                let state = stream.sequence.direction(direction);
                emitted = emitted.saturating_add(state.last_emitted());
                received = received.saturating_add(state.recv_contiguous());
                replay_frames = replay_frames.saturating_add(state.replay_len());
                replay_bytes = replay_bytes.saturating_add(state.replay_bytes());
            }
        }
        let candidate = self
            .candidate
            .as_ref()
            .map(|carrier| (carrier.key.generation, carrier.key.connection_id.clone()));
        let pending_candidate = self.pending_candidate.as_ref().map(|pending| {
            (
                pending.attempt.new_generation,
                pending.attempt.new_connection_id.clone(),
            )
        });
        let candidate = candidate.or(pending_candidate);
        let candidate_local_addr = self
            .candidate
            .as_ref()
            .and_then(|carrier| carrier.local_addr)
            .or_else(|| {
                self.pending_candidate
                    .as_ref()
                    .and_then(|pending| pending.local_addr)
            });
        let recovery_attempt = self
            .recovery
            .as_ref()
            .map(|recovery| recovery.begin.attempt_no)
            .or(self.last_recovery_attempt);
        // These timestamps come directly from RotationState::status().  The
        // state machine caps every recovery attempt with the immutable
        // episode deadline, so diagnostics can measure observed spacing
        // without mirroring a documented delay constant.
        let recovery_attempt_started_at_ms = self
            .recovery
            .as_ref()
            .and(rotation_status.started_at_ms)
            .or(self.last_recovery_attempt_started_at_ms);
        let recovery_attempt_deadline_ms = self
            .recovery
            .as_ref()
            .and(rotation_status.deadline_ms)
            .or(self.last_recovery_attempt_deadline_ms);
        // A completed episode is reported only once its verified reset
        // marker is recorded (M7-C123).  Activation moves the attempt into
        // `completed_recovery` and then flushes queued output, which
        // publishes, before it records the marker and the attempt number
        // alongside it; reporting the completed episode's deadline and
        // closure roster in that window tore the snapshot into closures
        // without an attempt.  Gated on the marker, that window publishes no
        // recovery fields at all, and the next snapshot publishes all of them.
        let completed_recovery = self
            .completed_recovery
            .as_ref()
            .filter(|_| self.last_recovery_reset_reason.is_some());
        let recovery_episode_deadline_ms = self
            .recovery
            .as_ref()
            .map(|recovery| recovery.deadline_ms)
            .or_else(|| completed_recovery.map(|recovery| recovery.deadline_ms));
        let recovery_closed_connection_ids = self
            .recovery
            .as_ref()
            .map(|recovery| recovery.local_closed.closed_connection_ids.clone())
            .or_else(|| {
                completed_recovery
                    .map(|recovery| recovery.local_closed.closed_connection_ids.clone())
            })
            .unwrap_or_default();
        let recovery_identity = self
            .recovery
            .as_ref()
            .map(|recovery| recovery.begin.attempt.clone())
            .or_else(|| self.last_recovery_successor.clone());
        let phase = match rotation_status.phase {
            RotationPhase::Active => "active",
            RotationPhase::Preparing => "preparing",
            RotationPhase::Quiescing => "quiescing",
            RotationPhase::Draining => "draining",
            RotationPhase::Committing => "committing",
            RotationPhase::Retiring => "retiring",
            RotationPhase::Aborting => "aborting",
            RotationPhase::Recovering => "recovering",
            RotationPhase::Closed => "closed",
        };
        // What this connector's drain proof is waiting for (M6-C195): owner
        // fence entries naming a stream this connector holds no state for
        // (all of them, and those fenced above zero), and entries whose
        // received cursor is still below the fence.
        let mut drain_wait_unknown_streams = 0_usize;
        let mut drain_wait_unknown_nonzero_streams = 0_usize;
        let mut drain_wait_below_fence_streams = 0_usize;
        if rotation_status.phase == RotationPhase::Draining
            && !self.sent_drain_proof
            && let Some(fence) = self.peer_fence.as_ref()
        {
            for entry in &fence.entries {
                match self.streams.get(&entry.stream_id) {
                    None => {
                        drain_wait_unknown_streams += 1;
                        if entry.last_emitted > 0 {
                            drain_wait_unknown_nonzero_streams += 1;
                        }
                    }
                    Some(stream)
                        if stream
                            .sequence
                            .direction(Direction::RelayToConnector)
                            .recv_contiguous()
                            < entry.last_emitted =>
                    {
                        drain_wait_below_fence_streams += 1;
                    }
                    Some(_) => {}
                }
            }
        }
        let status = ConnectionStatus {
            phase: phase.to_owned(),
            session_id: Some(self.session.session_id.clone()),
            epoch: Some(self.session.epoch),
            active_generation: Some(rotation_status.active_generation),
            active_connection_id: Some(rotation_status.active_connection_id.clone()),
            candidate_generation: candidate.as_ref().map(|(generation, _)| *generation),
            candidate_connection_id: candidate.map(|(_, connection_id)| connection_id),
            rotation_id: rotation_status
                .attempt
                .as_ref()
                .map(|attempt| attempt.rotation_id.clone()),
            streams: self.streams.len(),
            open_journal_entries: self.open_journal.entry_count(),
            open_journal_stream_ids: self
                .open_journal
                .stream_ids(crate::OPEN_JOURNAL_STREAM_IDS_REPORTED),
            open_streams_retired: self.retired_streams.retired_count(),
            open_retired_ranges_coalesced: self.retired_streams.coalesced_gaps,
            emitted_sequences: emitted,
            received_sequences: received,
            stream_auth: crate::StreamAuthCounters {
                unconfirmed_streams: self
                    .streams
                    .values()
                    .filter(|stream| !stream.auth.confirmed())
                    .count(),
                refreshes_in_flight: self
                    .streams
                    .values()
                    .filter(|stream| stream.auth.refresh_in_flight())
                    .count(),
                buffered_inputs: self
                    .streams
                    .values()
                    .map(|stream| stream.pending.len())
                    .sum(),
                expired_streams: self.auth_expired_streams,
            },
            drain_fences: rotation_status
                .writers_frozen
                .iter()
                .filter(|frozen| **frozen)
                .count(),
            drain_acks: rotation_status
                .drain_proofs
                .iter()
                .filter(|drained| **drained)
                .count(),
            drain_wait_unknown_streams,
            drain_wait_unknown_nonzero_streams,
            drain_wait_below_fence_streams,
            replay_frames,
            replay_bytes,
            queue_frames: self.pending_outputs.len(),
            queue_bytes: self.aggregate_retained_bytes(),
            rotations_completed: self.rotations_completed,
            socket_receive_timeouts: self.socket_receive_timeouts,
            late_candidate_readiness_ignored: self.late_candidate_readiness_ignored,
            fs: self.fs_counters,
            open_refusals_sent: self.open_refusals_sent,
            recovery_attempt,
            recovery_attempt_started_at_ms,
            recovery_attempt_deadline_ms,
            recovery_episode_deadline_ms,
            recovery_closed_connection_ids,
            recovery_reset_reason: self.last_recovery_reset_reason,
            recovery_old_generation: recovery_identity
                .as_ref()
                .map(|attempt| attempt.old_generation),
            recovery_old_connection_id: recovery_identity
                .as_ref()
                .map(|attempt| attempt.old_connection_id.clone()),
            recovery_successor_generation: recovery_identity
                .as_ref()
                .map(|attempt| attempt.new_generation),
            recovery_successor_connection_id: recovery_identity
                .as_ref()
                .map(|attempt| attempt.new_connection_id.clone()),
            control_local_addr: self.control_local_addr,
            active_local_addr: self.active.local_addr,
            candidate_local_addr,
        };
        #[cfg(test)]
        let _ = self.published_statuses.0.send(status.clone());
        let _ = self.status.send(status);
    }

    fn publish_closed(&self, reason: String) {
        let mut status = self.status.borrow().clone();
        status.phase = if reason == "stopped" || reason == "cancelled" {
            "closed".to_owned()
        } else {
            "failed".to_owned()
        };
        let _ = self.status.send(status);
    }

    fn encode_control_message(message: &ControlMessage) -> Result<Message, ClientError> {
        let bytes =
            encode_control(message).map_err(|error| ClientError::Protocol(error.to_string()))?;
        let text = String::from_utf8(bytes).map_err(|_| {
            ClientError::Protocol("control codec produced non-UTF-8 JSON".to_owned())
        })?;
        Ok(Message::Text(text.into()))
    }

    fn send_control(
        &self,
        message: ControlMessage,
        deadline: Option<DualDeadline>,
    ) -> Result<(), ClientError> {
        // Preserve the response order established by a deferred OPEN or a
        // previously spilled critical response. Callers that already have a
        // bounded retry path (notably authorization refresh) convert this
        // queue-full result into their retained state.
        if self.pending_open.is_some() || !self.pending_critical_controls.is_empty() {
            return Err(ClientError::QueueLimit);
        }
        self.control_queue
            .try_send_with_deadline(Self::encode_control_message(&message)?, deadline)
    }

    fn critical_control_deadline(&self) -> Result<DualDeadline, ClientError> {
        DualDeadline::new(
            Instant::now(),
            SystemTime::now(),
            M2_CRITICAL_CONTROL_TIMEOUT,
        )
        .ok_or_else(|| ClientError::Protocol("critical control deadline overflow".to_owned()))
    }

    /// Queue a response that must remain ordered behind a deferred OPEN. The
    /// writer queue stays fixed at its configured bound; only a bounded,
    /// byte-accounted spill is retained while the atomic OPEN pair waits for
    /// two permits. A full spill still fails closed instead of growing with
    /// inbound control traffic. Every spilled response has an absolute
    /// fallback deadline, including responses whose caller did not already
    /// carry an authorization deadline.
    fn send_critical_control(
        &mut self,
        message: ControlMessage,
        deadline: Option<DualDeadline>,
    ) -> Result<(), ClientError> {
        self.send_critical_message(Self::encode_control_message(&message)?, deadline)
    }

    fn send_critical_message(
        &mut self,
        encoded: Message,
        deadline: Option<DualDeadline>,
    ) -> Result<(), ClientError> {
        if self.pending_open.is_some() || !self.pending_critical_controls.is_empty() {
            let deadline = match deadline {
                Some(deadline) => deadline,
                None => self.critical_control_deadline()?,
            };
            return self.defer_critical_control(encoded, deadline);
        }
        match self
            .control_queue
            .try_send_with_deadline(encoded.clone(), deadline)
        {
            Ok(()) => Ok(()),
            Err(ClientError::QueueLimit) => {
                let deadline = match deadline {
                    Some(deadline) => deadline,
                    None => self.critical_control_deadline()?,
                };
                self.defer_critical_control(encoded, deadline)
            }
            Err(error) => Err(error),
        }
    }

    /// The critical spill's frame bound: the fixed critical allowance plus
    /// one OPEN refusal per retained stream slot (task row M6-C120).
    fn pending_critical_control_frame_limit(&self) -> usize {
        M2_PENDING_CRITICAL_CONTROL_FRAMES
            .saturating_add(retained_stream_limit(self.config.limits.max_streams))
    }

    /// The critical spill's byte bound, sized like its frame bound.
    fn pending_critical_control_byte_limit(&self) -> usize {
        M2_PENDING_CRITICAL_CONTROL_BYTES
            .max(M2_CRITICAL_READ_HEADROOM_BYTES)
            .saturating_add(
                retained_stream_limit(self.config.limits.max_streams)
                    .saturating_mul(M2_PENDING_OPEN_REFUSAL_SPILL_BYTES),
            )
    }

    /// Whether the actor may read the next inbound control message.  One
    /// inbound message spills at most two critical replies of up to one
    /// maximum control frame each, so reading stops while fewer than the
    /// fixed critical allowance of frames, or two maximum frames of bytes,
    /// remain; the writer drains the spill on the deadline tick and reading
    /// resumes (task row M6-C120).
    fn control_read_ready(&self) -> bool {
        self.pending_critical_controls
            .len()
            .saturating_add(M2_PENDING_CRITICAL_CONTROL_FRAMES)
            <= self.pending_critical_control_frame_limit()
            && self
                .pending_critical_control_bytes
                .saturating_add(M2_CRITICAL_READ_HEADROOM_BYTES)
                <= self.pending_critical_control_byte_limit()
    }

    fn defer_critical_control(
        &mut self,
        message: Message,
        deadline: DualDeadline,
    ) -> Result<(), ClientError> {
        let bytes = super::message_size(&message);
        if self.pending_critical_controls.len() >= self.pending_critical_control_frame_limit()
            || self
                .pending_critical_control_bytes
                .checked_add(bytes)
                .is_none_or(|total| total > self.pending_critical_control_byte_limit())
        {
            return Err(ClientError::QueueLimit);
        }
        self.pending_critical_control_bytes =
            self.pending_critical_control_bytes.saturating_add(bytes);
        self.pending_critical_controls
            .push_back(PendingCriticalControl {
                message,
                deadline,
                bytes,
            });
        Ok(())
    }

    fn open_response_bytes(responses: &[Message]) -> Result<usize, ClientError> {
        responses.iter().try_fold(0_usize, |total, response| {
            total
                .checked_add(M2_OPEN_JOURNAL_RESPONSE_OVERHEAD)
                .and_then(|value| value.checked_add(super::message_size(response)))
                .ok_or(ClientError::QueueLimit)
        })
    }

    fn complete_open_journal(
        &mut self,
        request_id: &str,
        responses: Vec<Message>,
        deadlines: Vec<Option<DualDeadline>>,
    ) -> Result<(), ClientError> {
        let response_bytes = match Self::open_response_bytes(&responses) {
            Ok(response_bytes) => response_bytes,
            Err(ClientError::QueueLimit) => {
                return Err(self.open_retention_failure(request_id));
            }
            Err(error) => return Err(error),
        };
        match self
            .open_journal
            .complete(request_id, responses, deadlines, response_bytes)
        {
            Ok(()) => Ok(()),
            Err(OpenJournalError::Capacity | OpenJournalError::TombstoneCapacity) => {
                Err(self.open_retention_failure(request_id))
            }
            Err(
                OpenJournalError::ConflictingMessage
                | OpenJournalError::MissingMessage
                | OpenJournalError::ConflictingResponse,
            ) => Err(ClientError::Protocol(
                "OPEN journal completion changed after response admission".to_owned(),
            )),
        }
    }

    fn open_retention_failure(&mut self, request_id: &str) -> ClientError {
        match self.open_journal.compact(request_id) {
            Ok(()) => ClientError::OpenRetentionFull,
            Err(_) => ClientError::Protocol("OPEN journal retention transition failed".to_owned()),
        }
    }

    fn replay_open_responses(
        &mut self,
        responses: Vec<Message>,
        deadlines: Vec<Option<DualDeadline>>,
    ) -> Result<(), ClientError> {
        if responses.len() != 1 || deadlines.len() != 1 {
            return Err(ClientError::Protocol(
                "OPEN journal retained an invalid completed response".to_owned(),
            ));
        }
        let response = responses
            .into_iter()
            .next()
            .expect("one response was checked above");
        self.send_critical_message(response, deadlines[0])
    }

    /// Inspect deferred critical controls for expiry even while a pending OPEN
    /// remains the head. Enqueue them only after that atomic pair is admitted,
    /// preserving inbound response order and preventing one-slot
    /// PONG/rotation replies from starving the two-slot OPEN reservation;
    /// expired spill is reported as a bounded control failure rather than
    /// being reported as delivered.
    fn flush_pending_critical_controls(&mut self) -> Result<(), ClientError> {
        loop {
            if self
                .pending_critical_controls
                .front()
                .is_some_and(|pending| pending.deadline.expired())
            {
                let pending = self
                    .pending_critical_controls
                    .pop_front()
                    .expect("critical spill front was checked above");
                self.pending_critical_control_bytes = self
                    .pending_critical_control_bytes
                    .saturating_sub(pending.bytes);
                return Err(ClientError::Transport {
                    scope: "control response",
                    detail: "critical response deadline expired".to_owned(),
                });
            }
            if self.pending_open.is_some() {
                return Ok(());
            }
            let Some(pending) = self.pending_critical_controls.pop_front() else {
                return Ok(());
            };
            match self
                .control_queue
                .try_send_with_deadline(pending.message.clone(), Some(pending.deadline))
            {
                Ok(()) => {
                    self.pending_critical_control_bytes = self
                        .pending_critical_control_bytes
                        .saturating_sub(pending.bytes);
                }
                Err(ClientError::QueueLimit) => {
                    self.pending_critical_controls.push_front(pending);
                    return Ok(());
                }
                Err(error) => {
                    self.pending_critical_control_bytes = self
                        .pending_critical_control_bytes
                        .saturating_sub(pending.bytes);
                    return Err(error);
                }
            }
        }
    }

    fn is_rotation_journal_message(message: &ControlMessage) -> bool {
        matches!(
            message,
            ControlMessage::DataReady(_)
                | ControlMessage::RotatePrepare(_)
                | ControlMessage::RotateQuiesce(_)
                | ControlMessage::RotateFrozen(_)
                | ControlMessage::RotateDrained(_)
                | ControlMessage::RotateCommit(_)
                | ControlMessage::RotateCommitted(_)
                | ControlMessage::RotateRetire(_)
                | ControlMessage::RotateRetired(_)
                | ControlMessage::RotateComplete(_)
                | ControlMessage::RotateAbort(_)
                | ControlMessage::RotateAborted(_)
        )
    }

    fn should_journal_rotation(&self, message: &ControlMessage) -> bool {
        if !Self::is_rotation_journal_message(message) {
            return false;
        }
        match message {
            // Recovery has its own immutable episode journal.  A recovery
            // candidate must not leave a normal-rotation journal anchored to
            // its greater generation after the episode returns to Active.
            ControlMessage::RotatePrepare(prepare) => matches!(
                &prepare.attachment_purpose,
                DataAttachmentPurpose::RotationCandidate
            ),
            // A late readiness for a recovery candidate this episode already
            // released is not an ordinary rotation message either: it goes
            // unjournaled to `handle_candidate_ready`, which ignores exactly
            // that carrier (task row M7-C99).
            ControlMessage::DataReady(ready) => {
                !self.is_recovery_rotation_message(message)
                    && !self.is_released_recovery_candidate_ready(ready)
                    && !self.is_closed_rotation_candidate_ready(ready)
            }
            _ => true,
        }
    }

    /// A DATA_READY naming a recovery candidate that this episode has already
    /// closed.  The relay attaches a recovery candidate and queues its
    /// DATA_READY on the control socket; the candidate's data socket can be
    /// lost before its handshake response reaches this connector, and that
    /// loss travels on a different socket, so it can be observed first.  The
    /// readiness is then late, not foreign.
    fn is_released_recovery_candidate_ready(&self, ready: &DataReady) -> bool {
        self.pending_candidate.is_none()
            && self.recovery.is_some()
            && ready.session_id == self.session.session_id
            && ready.epoch == self.session.epoch
            && self
                .closed_for_recovery
                .contains_key(ready.connection_id.as_str())
    }

    /// A DATA_READY naming the rotation candidate this attempt has already
    /// closed and is holding for the owner's ROTATE_ABORT.  A relay queues a
    /// candidate's DATA_READY on the control socket before it attaches the
    /// candidate, so a candidate that attached and was then lost has its
    /// readiness in flight on another socket, and the loss can be observed
    /// first: by `poll_unattached_candidate`, or by a dial that failed after
    /// a relay redeemed its ticket.  The readiness is then late, not
    /// foreign.  It must name the held closure's generation and connection
    /// and answer this attempt's ROTATE_PREPARE; nothing is remembered for
    /// it beyond the closure and the PREPARE ID the attempt already holds,
    /// and both go when the attempt ends.
    fn is_closed_rotation_candidate_ready(&self, ready: &DataReady) -> bool {
        self.pending_candidate.is_none()
            && ready.session_id == self.session.session_id
            && ready.epoch == self.session.epoch
            && self
                .pending_candidate_close
                .as_ref()
                .is_some_and(|(attempt, _)| {
                    ready.generation == attempt.new_generation
                        && ready.connection_id == attempt.new_connection_id
                        && self.rotation.status().attempt.as_ref() == Some(attempt)
                })
            && self.rotation_prepare_message_id.as_deref() == Some(ready.reply_to.as_str())
    }

    fn is_recovery_rotation_message(&self, message: &ControlMessage) -> bool {
        match message {
            ControlMessage::RotatePrepare(prepare) => matches!(
                &prepare.attachment_purpose,
                DataAttachmentPurpose::Recovery { .. }
            ),
            ControlMessage::DataReady(ready) => {
                let active = self.pending_candidate.as_ref().is_some_and(|pending| {
                    pending.recovery
                        && pending.attempt.new_generation == ready.generation
                        && pending.attempt.new_connection_id == ready.connection_id
                        && pending.prepare_message_id == ready.reply_to
                });
                let completed = self.completed_recovery.as_ref().is_some_and(|recovery| {
                    recovery
                        .progress
                        .prepare_message_id()
                        .is_some_and(|prepare_id| prepare_id == ready.reply_to)
                        && recovery.begin.attempt.new_generation == ready.generation
                        && recovery.begin.attempt.new_connection_id == ready.connection_id
                });
                active || completed
            }
            _ => false,
        }
    }

    fn rotation_message_attempt(
        &self,
        message: &ControlMessage,
    ) -> Option<RotationAttemptIdentity> {
        match message {
            ControlMessage::RotatePrepare(value) => Some(value.attempt.clone()),
            ControlMessage::RotateQuiesce(value) => Some(value.attempt.clone()),
            ControlMessage::RotateFrozen(value) => Some(value.attempt.clone()),
            ControlMessage::RotateDrained(value) => Some(value.attempt.clone()),
            ControlMessage::RotateCommit(value) => Some(value.attempt.clone()),
            ControlMessage::RotateCommitted(value) => Some(value.attempt.clone()),
            ControlMessage::RotateRetire(value) => Some(value.attempt.clone()),
            ControlMessage::RotateRetired(value) => Some(value.attempt.clone()),
            ControlMessage::RotateComplete(value) => Some(value.attempt.clone()),
            ControlMessage::RotateAbort(value) => Some(value.attempt.clone()),
            ControlMessage::RotateAborted(value) => Some(value.attempt.clone()),
            _ => None,
        }
    }

    fn rotation_message_remaining(message: &ControlMessage) -> Option<u64> {
        match message {
            ControlMessage::RotatePrepare(value) => Some(value.remaining_ms),
            ControlMessage::RotateQuiesce(value) => Some(value.remaining_ms),
            ControlMessage::RotateAbort(value) => Some(value.remaining_ms),
            _ => None,
        }
    }

    fn validate_rotation_deadline(
        &self,
        message: &ControlMessage,
        scope: RotationJournalScope,
    ) -> Result<(), ClientError> {
        let Some(remaining_ms) = Self::rotation_message_remaining(message) else {
            return Ok(());
        };
        let now = self.now_ms();
        if remaining_ms == 0 {
            return Err(ClientError::Protocol(
                "rotation message has an empty remaining deadline".to_owned(),
            ));
        }
        let _deadline = match scope {
            RotationJournalScope::Active => self
                .rotation_journal_deadline_ms
                .or_else(|| self.rotation.status().deadline_ms)
                .or_else(|| match message {
                    ControlMessage::RotatePrepare(prepare) => {
                        self.rotation_deadline_cap(now, prepare.remaining_ms)
                    }
                    _ => None,
                }),
            RotationJournalScope::Completed => self
                .completed_rotation
                .as_ref()
                .map(|completed| completed.deadline_ms),
        }
        .ok_or_else(|| {
            ClientError::Protocol("rotation message has no immutable deadline".to_owned())
        })?;
        // `remaining_ms` is measured by the sender and can be slightly later
        // than this actor's monotonic sample after transit.  The journal's
        // first local deadline remains authoritative; later values are never
        // used to extend it.  Only the first PREPARE needs an overflow check
        // because it establishes that immutable local deadline.
        if matches!(message, ControlMessage::RotatePrepare(_))
            && self.rotation_journal_deadline_ms.is_none()
            && self.rotation.status().deadline_ms.is_none()
        {
            self.rotation_deadline_cap(now, remaining_ms)
                .ok_or_else(|| {
                    ClientError::Protocol("rotation message deadline overflow".to_owned())
                })?;
        }
        Ok(())
    }

    fn rotation_deadline_cap(&self, now_ms: u64, remaining_ms: u64) -> Option<u64> {
        now_ms.checked_add(remaining_ms.min(self.rotation.config().overlap_timeout_ms))
    }

    /// Validate the complete physical/session identity before the message ID
    /// enters the rotation journal.  This keeps a stale message from filling
    /// the bounded journal and, more importantly, prevents a duplicate ID from
    /// being used to bypass a newer attempt's phase checks.
    fn rotation_journal_scope(
        &self,
        message: &ControlMessage,
    ) -> Result<RotationJournalScope, ClientError> {
        let now = self.now_ms();
        if let ControlMessage::DataReady(ready) = message {
            if ready.session_id != self.session.session_id || ready.epoch != self.session.epoch {
                return Err(ClientError::Protocol(
                    "DATA_READY session identity mismatch".to_owned(),
                ));
            }
            if let Some(pending) = self.pending_candidate.as_ref()
                && ready.generation == pending.attempt.new_generation
                && ready.connection_id == pending.attempt.new_connection_id
                && ready.reply_to == pending.prepare_message_id
                && self
                    .rotation
                    .status()
                    .attempt
                    .as_ref()
                    .is_some_and(|attempt| attempt == &pending.attempt)
            {
                return Ok(RotationJournalScope::Active);
            }
            if let Some(completed) = self.completed_rotation.as_ref()
                && now < completed.deadline_ms
                && ready.generation == completed.attempt.new_generation
                && ready.connection_id == completed.attempt.new_connection_id
                && completed
                    .prepare_message_id
                    .as_deref()
                    .is_some_and(|prepare_id| prepare_id == ready.reply_to)
            {
                return Ok(RotationJournalScope::Completed);
            }
            return Err(ClientError::Protocol(
                "DATA_READY does not bind a known rotation candidate".to_owned(),
            ));
        }

        let attempt = self.rotation_message_attempt(message).ok_or_else(|| {
            ClientError::Protocol("rotation journal received an untyped message".to_owned())
        })?;
        if attempt.session_id != self.session.session_id
            || attempt.epoch != self.session.epoch
            || attempt.owner_id != self.owner_id
        {
            return Err(ClientError::Protocol(
                "rotation message session identity mismatch".to_owned(),
            ));
        }
        if let Some(completed) = self.completed_rotation.as_ref()
            && completed.attempt == attempt
        {
            if now >= completed.deadline_ms {
                return Err(ClientError::Protocol(
                    "rotation duplicate arrived after its retention deadline".to_owned(),
                ));
            }
            return Ok(RotationJournalScope::Completed);
        }
        if self
            .rotation
            .status()
            .attempt
            .as_ref()
            .is_some_and(|current| current == &attempt)
        {
            return Ok(RotationJournalScope::Active);
        }

        // The first PREPARE arrives while RotationState is still Active; it
        // is the message that creates the state-machine attempt.
        if matches!(message, ControlMessage::RotatePrepare(_))
            && self.rotation.phase() == RotationPhase::Active
            && attempt.old_generation == self.rotation.active_generation()
            && attempt.old_connection_id == self.rotation.active_connection_id()
        {
            if self
                .completed_rotation
                .as_ref()
                .is_some_and(|completed| now < completed.deadline_ms)
            {
                return Err(ClientError::Protocol(
                    "previous rotation journal is still retained".to_owned(),
                ));
            }
            return Ok(RotationJournalScope::Active);
        }
        Err(ClientError::Protocol(
            "rotation message does not bind the active attempt".to_owned(),
        ))
    }

    fn observe_rotation_message(
        &mut self,
        message: &ControlMessage,
        scope: RotationJournalScope,
    ) -> Result<JournalObservation, ClientError> {
        let canonical =
            encode_control(message).map_err(|error| ClientError::Protocol(error.to_string()))?;
        let now = self.now_ms();
        match scope {
            RotationJournalScope::Completed => {
                let completed = self.completed_rotation.as_mut().ok_or_else(|| {
                    ClientError::Protocol("completed rotation journal disappeared".to_owned())
                })?;
                completed
                    .journal
                    .observe(message.message_id(), &canonical, now)
                    .map_err(|error| {
                        ClientError::Protocol(format!("rotation journal rejected: {error}"))
                    })
            }
            RotationJournalScope::Active => {
                let attempt = self
                    .rotation_message_attempt(message)
                    .or_else(|| {
                        self.pending_candidate
                            .as_ref()
                            .map(|pending| pending.attempt.clone())
                    })
                    .ok_or_else(|| {
                        ClientError::Protocol(
                            "active rotation message has no attempt identity".to_owned(),
                        )
                    })?;
                if let Some(existing) = self.rotation_journal_attempt.as_ref()
                    && existing != &attempt
                {
                    return Err(ClientError::Protocol(
                        "rotation journal attempt changed".to_owned(),
                    ));
                }
                if self.rotation_journal.is_none() {
                    // A stale completed tombstone may safely be released only
                    // when its immutable overlap deadline has elapsed.
                    if self
                        .completed_rotation
                        .as_ref()
                        .is_some_and(|completed| now >= completed.deadline_ms)
                    {
                        self.completed_rotation = None;
                    }
                    let deadline = self
                        .rotation_journal_deadline_ms
                        .or_else(|| self.rotation.status().deadline_ms)
                        .or_else(|| match message {
                            ControlMessage::RotatePrepare(prepare) => {
                                self.rotation_deadline_cap(now, prepare.remaining_ms)
                            }
                            _ => None,
                        })
                        .ok_or_else(|| {
                            ClientError::Protocol(
                                "rotation journal has no immutable deadline".to_owned(),
                            )
                        })?;
                    if deadline <= now {
                        return Err(ClientError::Protocol(
                            "rotation journal deadline already expired".to_owned(),
                        ));
                    }
                    let max_bytes = self.config.limits.max_queue_bytes.min(4 * 1024 * 1024);
                    let journal =
                        ControlJournal::new(128, max_bytes, now, deadline).map_err(|error| {
                            ClientError::Protocol(format!("rotation journal unavailable: {error}"))
                        })?;
                    self.rotation_journal = Some(journal);
                    self.rotation_journal_attempt = Some(attempt);
                    self.rotation_journal_deadline_ms = Some(deadline);
                }
                self.rotation_journal
                    .as_mut()
                    .expect("rotation journal initialized above")
                    .observe(message.message_id(), &canonical, now)
                    .map_err(|error| {
                        ClientError::Protocol(format!("rotation journal rejected: {error}"))
                    })
            }
        }
    }

    fn complete_rotation_message(
        &mut self,
        request_id: &str,
        response: Option<&ControlMessage>,
    ) -> Result<(), ClientError> {
        let encoded = match response {
            Some(response) => encode_control(response)
                .map_err(|error| ClientError::Protocol(error.to_string()))?,
            None => Vec::new(),
        };
        let now = self.now_ms();
        let Some(journal) = self.rotation_journal.as_mut() else {
            return Err(ClientError::Protocol(
                "rotation response was not journaled".to_owned(),
            ));
        };
        journal
            .complete(request_id, &encoded, now)
            .map_err(|error| {
                ClientError::Protocol(format!("rotation journal completion failed: {error}"))
            })
    }

    fn send_rotation_reply(
        &mut self,
        request_id: &str,
        response: ControlMessage,
    ) -> Result<(), ClientError> {
        self.rotation_reply_cache
            .insert(request_id.to_owned(), response.clone());
        // Complete the journal before queueing the reply.  If the queue is
        // already closing, the actor fails and no later duplicate can apply
        // the transition a second time.
        self.complete_rotation_message(request_id, Some(&response))?;
        self.send_critical_control(response, None)
    }

    fn resend_rotation_reply(
        &mut self,
        message_id: &str,
        scope: RotationJournalScope,
    ) -> Result<(), ClientError> {
        let response = match scope {
            RotationJournalScope::Active => self.rotation_reply_cache.get(message_id).cloned(),
            RotationJournalScope::Completed => self
                .completed_rotation
                .as_ref()
                .and_then(|completed| completed.replies.get(message_id).cloned()),
        };
        if let Some(response) = response {
            self.send_critical_control(response, None)?;
        }
        Ok(())
    }

    fn finish_rotation_tombstone(&mut self) -> Result<(), ClientError> {
        let Some(journal) = self.rotation_journal.take() else {
            return Ok(());
        };
        let attempt = self.rotation_journal_attempt.take().ok_or_else(|| {
            ClientError::Protocol("rotation journal lost its attempt identity".to_owned())
        })?;
        let deadline_ms = self.rotation_journal_deadline_ms.take().ok_or_else(|| {
            ClientError::Protocol("rotation journal lost its deadline".to_owned())
        })?;
        if self
            .completed_rotation
            .as_ref()
            .is_some_and(|completed| self.now_ms() < completed.deadline_ms)
        {
            return Err(ClientError::Protocol(
                "completed rotation journal would be evicted before its deadline".to_owned(),
            ));
        }
        let replies = std::mem::take(&mut self.rotation_reply_cache);
        let prepare_message_id = self.rotation_prepare_message_id.take();
        self.phase_ids.clear();
        self.completed_rotation = Some(RotationJournalTombstone {
            attempt,
            deadline_ms,
            prepare_message_id,
            journal,
            replies,
        });
        Ok(())
    }

    async fn handle_rotation_control(
        &mut self,
        message: ControlMessage,
    ) -> Result<(), ClientError> {
        let scope = self.rotation_journal_scope(&message)?;
        self.validate_rotation_deadline(&message, scope)?;
        let observation = self.observe_rotation_message(&message, scope)?;
        match observation {
            JournalObservation::CompletedDuplicate => {
                self.resend_rotation_reply(message.message_id(), scope)?;
                return Ok(());
            }
            JournalObservation::PendingDuplicate => return Ok(()),
            JournalObservation::New => {
                if scope == RotationJournalScope::Completed {
                    return Err(ClientError::Protocol(
                        "new message arrived for a completed rotation".to_owned(),
                    ));
                }
            }
        }
        let request_id = message.message_id().to_owned();
        self.handle_control_unjournaled(message.clone()).await?;
        // Replies sent asynchronously by the barrier/drain path have already
        // completed this entry.  All other phase messages are one-way and get
        // an explicit empty completion so a retry never invokes the handler.
        if !self.rotation_reply_cache.contains_key(&request_id) {
            match message {
                ControlMessage::RotateQuiesce(_) | ControlMessage::RotateFrozen(_) => {}
                _ => self.complete_rotation_message(&request_id, None)?,
            }
        }
        if matches!(
            message,
            ControlMessage::RotateComplete(_) | ControlMessage::RotateAborted(_)
        ) {
            self.finish_rotation_tombstone()?;
        }
        Ok(())
    }

    /// Observe a fully validated recovery request before mutating any actor
    /// state.  The journal has the same immutable episode deadline as the
    /// rotation state and retains bounded canonical fingerprints so a retry
    /// can be answered without applying its effects a second time.
    fn observe_recovery_message(
        &mut self,
        message: &ControlMessage,
        deadline_ms: u64,
    ) -> Result<JournalObservation, ClientError> {
        let canonical =
            encode_control(message).map_err(|error| ClientError::Protocol(error.to_string()))?;
        let now = self.now_ms();
        if self.control_journal.is_none() {
            let max_bytes = self.config.limits.max_queue_bytes.min(4 * 1024 * 1024);
            self.control_journal = Some(
                ControlJournal::new(128, max_bytes, now, deadline_ms).map_err(|error| {
                    ClientError::Protocol(format!("control journal unavailable: {error}"))
                })?,
            );
        }
        self.control_journal
            .as_mut()
            .expect("control journal was initialized above")
            .observe(message.message_id(), &canonical, now)
            .map_err(|error| ClientError::Protocol(format!("control journal rejected: {error}")))
    }

    fn complete_recovery_message(
        &mut self,
        request_id: &str,
        response: Option<&ControlMessage>,
    ) -> Result<(), ClientError> {
        let encoded = match response {
            Some(response) => encode_control(response)
                .map_err(|error| ClientError::Protocol(error.to_string()))?,
            None => Vec::new(),
        };
        let now = self.now_ms();
        let Some(journal) = self.control_journal.as_mut() else {
            return Err(ClientError::Protocol(
                "recovery response was not journaled".to_owned(),
            ));
        };
        journal
            .complete(request_id, &encoded, now)
            .map_err(|error| {
                ClientError::Protocol(format!("control journal completion failed: {error}"))
            })
    }

    fn recovery_rotation_scope(
        &self,
        message: &ControlMessage,
    ) -> Result<RotationJournalScope, ClientError> {
        let now = self.now_ms();
        match message {
            ControlMessage::RotatePrepare(prepare) => {
                let DataAttachmentPurpose::Recovery {
                    episode_id,
                    attempt_no,
                    closure_digest,
                } = &prepare.attachment_purpose
                else {
                    return Err(ClientError::Protocol(
                        "ordinary rotation message entered recovery journal".to_owned(),
                    ));
                };
                if let Some(recovery) = self.recovery.as_ref()
                    && now < recovery.deadline_ms
                    && prepare.attempt == recovery.begin.attempt
                    && prepare.reply_to == recovery.local_closed.message_id.as_str()
                    && episode_id == &recovery.begin.episode_id
                    && *attempt_no == recovery.begin.attempt_no
                    && recovery.progress.combined_digest() == Some(closure_digest.as_str())
                {
                    return Ok(RotationJournalScope::Active);
                }
                if let Some(recovery) = self.completed_recovery.as_ref()
                    && now < recovery.deadline_ms
                    && prepare.attempt == recovery.begin.attempt
                    && prepare.reply_to == recovery.local_closed.message_id.as_str()
                    && episode_id == &recovery.begin.episode_id
                    && *attempt_no == recovery.begin.attempt_no
                    && recovery.progress.combined_digest() == Some(closure_digest.as_str())
                {
                    return Ok(RotationJournalScope::Completed);
                }
                Err(ClientError::Protocol(
                    "recovery candidate PREPARE does not bind the episode".to_owned(),
                ))
            }
            ControlMessage::DataReady(ready) => {
                if ready.session_id != self.session.session_id || ready.epoch != self.session.epoch
                {
                    return Err(ClientError::Protocol(
                        "recovery DATA_READY session identity mismatch".to_owned(),
                    ));
                }
                if let Some(pending) = self.pending_candidate.as_ref()
                    && pending.recovery
                    && pending.attempt.new_generation == ready.generation
                    && pending.attempt.new_connection_id == ready.connection_id
                    && pending.prepare_message_id == ready.reply_to
                    && self
                        .recovery
                        .as_ref()
                        .is_some_and(|recovery| now < recovery.deadline_ms)
                {
                    return Ok(RotationJournalScope::Active);
                }
                if let Some(recovery) = self.completed_recovery.as_ref()
                    && now < recovery.deadline_ms
                    && recovery.begin.attempt.new_generation == ready.generation
                    && recovery.begin.attempt.new_connection_id == ready.connection_id
                    && recovery
                        .progress
                        .prepare_message_id()
                        .is_some_and(|prepare_id| prepare_id == ready.reply_to)
                {
                    return Ok(RotationJournalScope::Completed);
                }
                Err(ClientError::Protocol(
                    "recovery DATA_READY does not bind the candidate".to_owned(),
                ))
            }
            _ => Err(ClientError::Protocol(
                "unexpected recovery rotation message".to_owned(),
            )),
        }
    }

    async fn handle_recovery_rotation_control(
        &mut self,
        message: ControlMessage,
    ) -> Result<(), ClientError> {
        let scope = self.recovery_rotation_scope(&message)?;
        let deadline_ms = match scope {
            RotationJournalScope::Active => self
                .recovery
                .as_ref()
                .map(|recovery| recovery.deadline_ms)
                .ok_or_else(|| {
                    ClientError::Protocol("active recovery journal disappeared".to_owned())
                })?,
            RotationJournalScope::Completed => self
                .completed_recovery
                .as_ref()
                .map(|recovery| recovery.deadline_ms)
                .ok_or_else(|| {
                    ClientError::Protocol("completed recovery journal disappeared".to_owned())
                })?,
        };
        let observation = self.observe_recovery_message(&message, deadline_ms)?;
        match observation {
            JournalObservation::CompletedDuplicate | JournalObservation::PendingDuplicate => {
                return Ok(());
            }
            JournalObservation::New if scope == RotationJournalScope::Completed => {
                return Err(ClientError::Protocol(
                    "new message arrived for a completed recovery candidate".to_owned(),
                ));
            }
            JournalObservation::New => {}
        }
        let request_id = message.message_id().to_owned();
        self.handle_control_unjournaled(message).await?;
        self.complete_recovery_message(&request_id, None)
    }

    fn resend_recovery_reply(&mut self, message: &ControlMessage) -> Result<(), ClientError> {
        let recovery = self.recovery.as_ref().or(self.completed_recovery.as_ref());
        let reply = match message {
            ControlMessage::RecoveryBegin(_) => recovery
                .map(|recovery| ControlMessage::RecoveryClosed(recovery.local_closed.clone())),
            ControlMessage::Resume(resume) => recovery.and_then(|recovery| {
                let index = direction_index(resume.direction);
                match resume.stage {
                    ResumeStage::Snapshot => recovery
                        .progress
                        .snapshot_reply(index)
                        .cloned()
                        .map(ControlMessage::Resumed),
                    ResumeStage::Ready => recovery
                        .progress
                        .ready_reply(index)
                        .cloned()
                        .map(ControlMessage::Resumed),
                }
            }),
            _ => None,
        };
        if let Some(reply) = reply {
            self.send_critical_control(reply, None)?;
        }
        Ok(())
    }

    async fn handle_event(&mut self, event: ActorEvent) -> Result<(), ClientError> {
        match event {
            ActorEvent::Data(event) => self.handle_carrier_event(event).await,
        }
    }

    async fn handle_control_message(&mut self, message: Message) -> Result<(), ClientError> {
        match message {
            Message::Text(text) => {
                let control = decode_control(text.as_bytes())
                    .map_err(|error| ClientError::Protocol(error.to_string()))?;
                self.handle_control(control).await
            }
            Message::Binary(_) => Err(ClientError::Protocol(
                "binary message on control socket".to_owned(),
            )),
            // The WebSocket layer has already queued the Pong ("Who answers
            // the relay's WebSocket Ping", above).  Nothing is sent from here.
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => Ok(()),
            Message::Close(_) => Err(self.control_lost_error("control socket closed".to_owned())),
        }
    }

    /// Classify a lost control socket.  Outside recovery it is the generic
    /// control transport failure.  During a retained recovery episode the
    /// coordinator (relay) is the only endpoint that can end the episode,
    /// for example after the last permitted candidate attempt failed, so
    /// the terminal diagnostic must keep the original data-carrier trigger
    /// and the attempt number instead of collapsing into an anonymous
    /// control failure that looks like a fresh abnormal close.
    /// The control socket passed its receive deadline: counted, published,
    /// and a retryable transport error whatever else the session was doing.
    fn control_silent_error(&mut self) -> ClientError {
        self.socket_receive_timeouts = self.socket_receive_timeouts.saturating_add(1);
        self.publish_status();
        ClientError::Transport {
            scope: crate::DEVICE_SOCKET_SILENT_SCOPE,
            detail: format!(
                "no frame arrived on the control socket for {} s after the relay's keepalive started",
                crate::DEVICE_SOCKET_RECEIVE_TIMEOUT.as_secs()
            ),
        }
    }

    fn control_lost_error(&self, detail: String) -> ClientError {
        let Some(recovery) = self.recovery.as_ref() else {
            return ClientError::Transport {
                scope: "control read",
                detail,
            };
        };
        let detail =
            self.retained_recovery_detail("control socket closed during retained recovery");
        ClientError::Transport {
            scope: "retained recovery",
            detail: format!("{detail}; recovery_attempt={}", recovery.begin.attempt_no),
        }
    }

    async fn handle_control(&mut self, message: ControlMessage) -> Result<(), ClientError> {
        // M6-06: a `test-hooks` build can drop a named inbound rotation step
        // so the shutdown gate can pin a phase; a constant `false` otherwise.
        if crate::rotation_hooks::holds(message.kind_name()) {
            return Ok(());
        }
        if self.is_recovery_rotation_message(&message) {
            return self.handle_recovery_rotation_control(message).await;
        }
        if self.should_journal_rotation(&message) {
            return self.handle_rotation_control(message).await;
        }
        self.handle_control_unjournaled(message).await
    }

    async fn handle_control_unjournaled(
        &mut self,
        message: ControlMessage,
    ) -> Result<(), ClientError> {
        match message {
            ControlMessage::Open(open) => self.handle_open(open),
            ControlMessage::AuthorizationConfirmed(confirmed) => {
                self.handle_authorization_confirmed(confirmed).await
            }
            ControlMessage::AuthorizationInvalidated(invalidated) => {
                self.handle_authorization_invalidated(invalidated).await
            }
            ControlMessage::Cancel(cancel) => self.handle_cancel(cancel).await,
            ControlMessage::Ping(ping) => self.handle_ping(ping),
            ControlMessage::DataReady(ready) => self.handle_candidate_ready(ready).await,
            ControlMessage::RotatePrepare(prepare) => self.handle_rotate_prepare(prepare).await,
            ControlMessage::RotateQuiesce(quiesce) => self.handle_rotate_quiesce(quiesce),
            ControlMessage::RotateFrozen(frozen) => self.handle_rotate_frozen(frozen),
            ControlMessage::RotateDrained(drained) => self.handle_rotate_drained(drained),
            ControlMessage::RotateCommit(commit) => self.handle_rotate_commit(commit).await,
            ControlMessage::RotateCommitted(committed) => self.handle_rotate_committed(committed),
            ControlMessage::RotateRetire(retire) => self.handle_rotate_retire(retire).await,
            ControlMessage::RotateRetired(retired) => self.handle_rotate_retired(retired),
            ControlMessage::RotateComplete(complete) => self.handle_rotate_complete(complete).await,
            ControlMessage::RotateAbort(abort) => self.handle_rotate_abort(abort).await,
            ControlMessage::RotateAborted(aborted) => self.handle_rotate_aborted(aborted).await,
            ControlMessage::Resume(resume) => self.handle_resume(resume).await,
            ControlMessage::Resumed(resumed) => self.handle_resumed(resumed),
            ControlMessage::GoAway(goaway) => {
                if goaway.session_id == self.session.session_id
                    && goaway.epoch == self.session.epoch
                {
                    self.admission.apply(AdmissionEvent::GoAway);
                }
                Ok(())
            }
            ControlMessage::Welcome(_)
            | ControlMessage::Opened(_)
            | ControlMessage::Rejected(_)
            | ControlMessage::Hello(_)
            | ControlMessage::Pong(_)
            | ControlMessage::AuthorizationChallenge(_) => Ok(()),
            ControlMessage::StreamForget(forget) => self.handle_stream_forget(forget),
            ControlMessage::PrincipalSessionsEnd(end) => {
                // M3-16: advisory and idempotent.  A message for another
                // session or epoch is stale and ignored; authorization itself
                // is enforced by the relay on every request, not here.
                if end.session_id == self.session.session_id && end.epoch == self.session.epoch {
                    // The count lands in the export's `sessions_revoked`.
                    let _ = self
                        .http_handlers
                        .end_principal_sessions(&end.service_id, &end.principal_binding);
                }
                Ok(())
            }
            ControlMessage::RecoveryBegin(begin) => self.handle_recovery_begin(begin).await,
            ControlMessage::RecoveryClosed(closed) => self.handle_recovery_closed(closed),
            ControlMessage::OwnerFence(_) | ControlMessage::OwnerFenced(_) => {
                if self.owner_fence.is_some() {
                    Err(ClientError::Protocol(
                        "owner fencing requires a fresh control session".to_owned(),
                    ))
                } else {
                    Err(ClientError::Protocol(
                        "OWNER_FENCE was not negotiated for this session".to_owned(),
                    ))
                }
            }
            ControlMessage::RotateRequest(_) => Err(ClientError::Protocol(
                "connector received an unsolicited ROTATE_REQUEST".to_owned(),
            )),
            // Connector to owner only (task rows E1-41, E1-51).
            ControlMessage::RotateCandidateFailed(_) => Err(ClientError::Protocol(
                "connector received a ROTATE_CANDIDATE_FAILED".to_owned(),
            )),
            // Only the device reports adapter outcomes; the owner never sends
            // RESULT_STATUS to a connector.
            ControlMessage::ResultStatus(_) => Err(ClientError::Protocol(
                "connector received an unsolicited RESULT_STATUS".to_owned(),
            )),
        }
    }

    async fn handle_recovery_begin(&mut self, begin: RecoveryBegin) -> Result<(), ClientError> {
        if begin.attempt.session_id != self.session.session_id
            || begin.attempt.epoch != self.session.epoch
            || begin.attempt.owner_id != self.owner_id
        {
            return Err(ClientError::Protocol(
                "RECOVERY_BEGIN session identity mismatch".to_owned(),
            ));
        }
        let now = self.now_ms();
        if begin.remaining_ms == 0
            || begin.remaining_ms > self.rotation.config().recovery_timeout_ms
        {
            return Err(ClientError::Protocol(
                "RECOVERY_BEGIN exceeds the local recovery budget".to_owned(),
            ));
        }
        // A completed episode is retained as a bounded tombstone.  An exact
        // retransmission gets the cached closure record; a mutation of that
        // episode/attempt is stale and cannot start another teardown.  A
        // different episode may begin only after that episode's successor
        // was activated, which is when its record moved here; it may begin
        // inside an ordinary rotation the successor has since started, and
        // then supersedes that attempt below (task row M6-C274: requiring
        // `Active` here ended the session on a second carrier loss that fell
        // inside a rotation).
        if let Some(completed) = self.completed_recovery.as_ref() {
            if begin.episode_id == completed.begin.episode_id {
                if begin == completed.begin {
                    if now >= completed.deadline_ms {
                        return Err(ClientError::Protocol(
                            "RECOVERY_BEGIN arrived after the retained episode deadline".to_owned(),
                        ));
                    }
                    self.resend_recovery_reply(&ControlMessage::RecoveryBegin(begin))?;
                    return Ok(());
                }
                return Err(ClientError::Protocol(
                    "RECOVERY_BEGIN changed a completed recovery episode".to_owned(),
                ));
            }
            if self.rotation.phase() == RotationPhase::Recovering {
                return Err(ClientError::Protocol(
                    "RECOVERY_BEGIN changed while a recovery episode is active".to_owned(),
                ));
            }
            self.completed_recovery = None;
            self.control_journal = None;
        }
        if let Some(existing) = self.recovery.as_ref() {
            if begin.episode_id != existing.begin.episode_id
                || begin.roster != existing.begin.roster
            {
                return Err(ClientError::Protocol(
                    "RECOVERY_BEGIN changed the immutable episode roster".to_owned(),
                ));
            }
            if begin.attempt_no < existing.begin.attempt_no
                || (begin.attempt_no == existing.begin.attempt_no && begin != existing.begin)
                || begin.attempt_no > existing.begin.attempt_no.saturating_add(1)
            {
                return Err(ClientError::Protocol(
                    "RECOVERY_BEGIN attempt is not the current retry".to_owned(),
                ));
            }
            if begin.attempt_no > existing.begin.attempt_no
                && (begin.attempt.old_generation != existing.begin.attempt.old_generation
                    || begin.attempt.old_connection_id != existing.begin.attempt.old_connection_id)
            {
                return Err(ClientError::Protocol(
                    "RECOVERY_BEGIN changed the retained transport anchor".to_owned(),
                ));
            }
        }
        let previous_deadline = self.recovery.as_ref().map(|recovery| recovery.deadline_ms);
        let episode_deadline_ms = match previous_deadline {
            Some(deadline) => {
                if now >= deadline {
                    return Err(ClientError::Protocol(
                        "RECOVERY_BEGIN arrived after the retained episode deadline".to_owned(),
                    ));
                }
                // The retained absolute episode deadline is authoritative and
                // is returned unchanged, so a retry's remaining-duration
                // sample can never extend this endpoint's budget; it is
                // clamped here instead of failing the session.  The two
                // endpoints keep independent monotonic clocks, and each
                // attempt's RECOVERY_BEGIN is processed with its own latency
                // -- attempt one is the slowest, because this actor is still
                // releasing the lost carrier's reader/writer tasks while it
                // arrives.  Comparing a later sample against the remaining
                // budget therefore measures latency skew, not a coordinator
                // trying to win more time.  `remaining_ms` is still required
                // to be nonzero and within the protocol recovery bound above,
                // and an already-expired episode still fails closed.
                deadline
            }
            None => now
                .checked_add(begin.remaining_ms)
                .ok_or_else(|| ClientError::Protocol("recovery deadline overflow".to_owned()))?,
        };
        let observed = self.observe_recovery_message(
            &ControlMessage::RecoveryBegin(begin.clone()),
            episode_deadline_ms,
        )?;
        if !matches!(observed, JournalObservation::New) {
            if self
                .recovery
                .as_ref()
                .is_some_and(|recovery| recovery.begin == begin)
            {
                self.resend_recovery_reply(&ControlMessage::RecoveryBegin(begin))?;
                return Ok(());
            }
            return Err(ClientError::Protocol(
                "RECOVERY_BEGIN duplicate has no matching retained state".to_owned(),
            ));
        }
        let previous_authenticated_closed_ids = if let Some(existing) = self.recovery.as_ref() {
            if self.rotation.phase() != RotationPhase::Recovering {
                return Err(ClientError::Protocol(
                    "RECOVERY_BEGIN changed an active recovery episode".to_owned(),
                ));
            }
            existing.authenticated_closed_connection_ids.clone()
        } else {
            BTreeSet::new()
        };
        let released_before_begin = self.released_recovery_connections.clone();

        // A recovery begin is the authenticated handoff point.  The state
        // machine must first enter Recovering, then every old carrier and
        // reserved candidate must be joined and released before the new
        // attempt is allocated.
        if self.rotation.phase() == RotationPhase::Active {
            self.rotation
                .transport_lost(&begin.attempt, now, RecoveryReason::OldTransportLost)
                .map_err(|error| {
                    ClientError::Protocol(format!("recovery transport loss rejected: {error}"))
                })?;
        } else if self.rotation.phase() != RotationPhase::Recovering {
            let current = self.rotation.status().attempt.ok_or_else(|| {
                ClientError::Protocol("recovery begin without a rotation anchor".to_owned())
            })?;
            self.rotation
                .transport_lost(&current, now, RecoveryReason::OldTransportLost)
                .map_err(|error| {
                    ClientError::Protocol(format!("recovery transport loss rejected: {error}"))
                })?;
        }

        self.discard_superseded_rotation_steps();
        let closed = self.close_all_carriers_for_recovery().await?;
        for (connection_id, evidence) in &closed {
            if released_before_begin.contains(connection_id) {
                continue;
            }
            self.rotation
                .close_for_recovery(connection_id.clone(), evidence.clone(), self.now_ms())
                .map_err(|error| {
                    ClientError::Protocol(format!("recovery closure rejected: {error}"))
                })?;
            self.released_recovery_connections
                .insert(connection_id.clone());
        }
        let mut closed_connection_ids = closed
            .keys()
            .filter(|connection_id| {
                !previous_authenticated_closed_ids.contains(connection_id.as_str())
            })
            .cloned()
            .collect::<Vec<_>>();
        if closed_connection_ids.len() > 2 {
            return Err(ClientError::Protocol(
                "recovery closure set exceeds the current physical bound".to_owned(),
            ));
        }
        closed_connection_ids.sort();
        // A new episode invalidates the previous reset marker.  The status
        // stream must describe the current attempt until a new fenced
        // successor crosses the activation boundary.
        self.last_recovery_reset_reason = None;
        self.last_recovery_successor = None;
        self.last_recovery_attempt = None;
        self.last_recovery_attempt_started_at_ms = None;
        self.last_recovery_attempt_deadline_ms = None;
        self.recovery = None;
        self.rotation
            .begin_recovery(
                begin.attempt.clone(),
                begin.roster.clone(),
                self.now_ms(),
                RecoveryReason::OldTransportLost,
                episode_deadline_ms,
            )
            .map_err(|error| ClientError::Protocol(format!("recovery begin rejected: {error}")))?;

        let local_snapshots = self.local_resume_snapshots(&begin.roster)?;
        let mut local_closed = RecoveryClosed {
            message_id: message_id(),
            reply_to: begin.message_id.clone(),
            attempt: begin.attempt.clone(),
            episode_id: begin.episode_id.clone(),
            attempt_no: begin.attempt_no,
            closed_connection_ids,
            closure_digest: String::new(),
        };
        local_closed.closure_digest = local_closed
            .closure_digest_for(RecoverySide::Connector)
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        let recovery = RecoveryRuntime {
            begin: begin.clone(),
            local_closed: local_closed.clone(),
            progress: RecoveryProgress::begun(),
            deadline_ms: episode_deadline_ms,
            authenticated_closed_connection_ids: previous_authenticated_closed_ids,
            local_snapshots,
            remote_snapshots: [BTreeMap::new(), BTreeMap::new()],
            remote_ready_snapshots: [BTreeMap::new(), BTreeMap::new()],
            local_plans: BTreeMap::new(),
            peer_snapshots: BTreeMap::new(),
            attempt_deadline_ms: None,
        };
        self.closed_for_recovery = closed;
        if self.recovery.is_none() {
            self.remember_owner_began_recovery(begin.attempt.old_generation);
        }
        self.recovery = Some(recovery);
        self.recovery_requested = false;
        self.admission.apply(AdmissionEvent::Freeze);
        let response = ControlMessage::RecoveryClosed(local_closed);
        self.send_critical_control(response.clone(), None)?;
        self.complete_recovery_message(&begin.message_id, Some(&response))?;
        self.publish_status();
        Ok(())
    }

    /// Recovery supersedes the ordinary rotation it interrupts: that attempt
    /// never reaches COMMIT, COMPLETE or ABORT, the three places its
    /// per-attempt runtime state is otherwise released, so it is released
    /// here (task row M6-C274).  Each item is one the next ordinary rotation
    /// or the deadline tick would otherwise read as its own:
    ///
    /// * a held QUIESCE.  The next rotation's QUIESCE is refused as a
    ///   "semantic duplicate" of it, or installing that rotation's candidate
    ///   re-applies it against the wrong attempt.  While it records a fence
    ///   barrier queued on the carrier that was lost, forget barriers skip
    ///   the active carrier and STREAM_FORGET never reclaims its stream;
    /// * a deferred ROTATE_RETIRE.  Recovery closes the old carrier itself
    ///   and attests it in RECOVERY_CLOSED; the next deadline tick would
    ///   retry the RETIRE against the recovery attempt and end the session;
    /// * the attempt's control journal and cached replies.  They are bound
    ///   to the superseded attempt, so the next rotation's ROTATE_PREPARE is
    ///   refused with "rotation journal attempt changed".  No tombstone is
    ///   kept: the owner sends nothing more for an attempt it has replaced
    ///   with RECOVERY_BEGIN on the same ordered control socket, and a
    ///   retained tombstone would refuse the next PREPARE until it expired.
    ///
    /// A retried RECOVERY_BEGIN passes through here again and finds nothing:
    /// no ordinary rotation can start inside an episode.
    fn discard_superseded_rotation_steps(&mut self) {
        self.clear_quiesce_step();
        self.pending_retire = None;
        self.rotation_journal = None;
        self.rotation_journal_attempt = None;
        self.rotation_journal_deadline_ms = None;
        self.rotation_reply_cache.clear();
    }

    fn handle_recovery_closed(&mut self, closed: RecoveryClosed) -> Result<(), ClientError> {
        if self.recovery.is_none() {
            let Some(completed) = self.completed_recovery.as_ref() else {
                return Err(ClientError::Protocol(
                    "RECOVERY_CLOSED without RECOVERY_BEGIN".to_owned(),
                ));
            };
            if self.now_ms() >= completed.deadline_ms
                || closed.reply_to != completed.begin.message_id
                || closed.attempt != completed.begin.attempt
                || closed.episode_id != completed.begin.episode_id
                || closed.attempt_no != completed.begin.attempt_no
                || closed.closed_connection_ids != completed.local_closed.closed_connection_ids
            {
                return Err(ClientError::Protocol(
                    "RECOVERY_CLOSED changed the completed recovery episode".to_owned(),
                ));
            }
            closed
                .verify_closure_digest(RecoverySide::Relay)
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
            let deadline_ms = completed.deadline_ms;
            let observed = self
                .observe_recovery_message(&ControlMessage::RecoveryClosed(closed), deadline_ms)?;
            if !matches!(observed, JournalObservation::New) {
                return Ok(());
            }
            return Err(ClientError::Protocol(
                "completed RECOVERY_CLOSED was not retained in the journal".to_owned(),
            ));
        }
        let Some(recovery) = self.recovery.as_ref() else {
            return Err(ClientError::Protocol(
                "RECOVERY_CLOSED without RECOVERY_BEGIN".to_owned(),
            ));
        };
        if closed.reply_to != recovery.begin.message_id
            || closed.attempt != recovery.begin.attempt
            || closed.episode_id != recovery.begin.episode_id
            || closed.attempt_no != recovery.begin.attempt_no
        {
            return Err(ClientError::Protocol(
                "RECOVERY_CLOSED context mismatch".to_owned(),
            ));
        }
        // The digest authenticates the peer's record, while the actor-owned
        // closure map proves which physical IDs this endpoint actually
        // allocated before teardown.  Require the peer to attest that exact
        // sorted set; accepting a digest for an extra, omitted, or duplicated
        // ID would let a failed candidate be silently dropped from the
        // bilateral closure proof.
        let mut expected_ids = recovery.local_closed.closed_connection_ids.clone();
        expected_ids.sort();
        let mut peer_ids = closed.closed_connection_ids.clone();
        peer_ids.sort();
        if peer_ids != expected_ids
            || expected_ids
                .iter()
                .any(|connection_id| !self.closed_for_recovery.contains_key(connection_id))
        {
            return Err(ClientError::Protocol(
                "RECOVERY_CLOSED physical connection set mismatch".to_owned(),
            ));
        }
        closed
            .verify_closure_digest(RecoverySide::Relay)
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        let observed = self.observe_recovery_message(
            &ControlMessage::RecoveryClosed(closed.clone()),
            recovery.deadline_ms,
        )?;
        if !matches!(observed, JournalObservation::New) {
            return Ok(());
        }
        let closed_message_id = {
            let recovery = self
                .recovery
                .as_mut()
                .expect("recovery context was checked above");
            if recovery.progress.peer_closed().is_some() {
                return Err(ClientError::Protocol(
                    "RECOVERY_CLOSED changed after acknowledgement".to_owned(),
                ));
            }
            let digest = combined_closure_digest(&closed, &recovery.local_closed)
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
            let message_id = closed.message_id.clone();
            recovery
                .authenticated_closed_connection_ids
                .extend(closed.closed_connection_ids.iter().cloned());
            recovery
                .progress
                .transition(RecoveryEvent::PeerClosed {
                    peer_closed: closed,
                    combined_digest: digest,
                })
                .map_err(|illegal| ClientError::Protocol(illegal.detail()))?;
            message_id
        };
        self.complete_recovery_message(&closed_message_id, None)?;
        self.publish_status();
        Ok(())
    }

    fn local_resume_snapshots(
        &self,
        roster: &tunnel_protocol::rotation_control::StreamRoster,
    ) -> Result<[BTreeMap<u64, ResumeDirectionState>; 2], ClientError> {
        let mut snapshots = [BTreeMap::new(), BTreeMap::new()];
        for stream_id in &roster.stream_ids {
            let stream = self.streams.get(stream_id).ok_or_else(|| {
                ClientError::Protocol(format!(
                    "recovery roster contains unknown stream {stream_id}"
                ))
            })?;
            let snapshot = stream.sequence.snapshot();
            for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
                let state = ResumeDirectionState::from_sequence_snapshot(
                    *stream_id,
                    snapshot.direction(direction),
                )
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
                snapshots[direction_index(direction)].insert(*stream_id, state);
            }
        }
        Ok(snapshots)
    }

    fn validate_open_context(&self, open: &Open) -> Result<(), ClientError> {
        if open.session_id != self.session.session_id || open.epoch != self.session.epoch {
            return Err(ClientError::Protocol(
                "OPEN context does not match the authenticated session".to_owned(),
            ));
        }
        Ok(())
    }

    fn reserve_pending_open(&self, open: &Open) -> Result<PendingOpenReservation, ClientError> {
        let bytes = pending_open_retained_bytes(open).ok_or(ClientError::QueueLimit)?;
        self.pending_open_budget.reserve(bytes)?;
        Ok(PendingOpenReservation {
            budget: Arc::clone(&self.pending_open_budget),
            bytes,
        })
    }

    fn prepare_pending_open(
        &self,
        open: Open,
        reservation: PendingOpenReservation,
    ) -> Result<PendingOpen, ClientError> {
        self.validate_open_context(&open)?;
        let started = Instant::now();
        let started_wall = SystemTime::now();
        let operation_deadline = DualDeadline::new(
            started,
            started_wall,
            operation_lifetime(&open.operation, self.config.limits.operation_timeout_ms),
        )
        .ok_or_else(|| ClientError::Protocol("operation deadline overflow".to_owned()))?;
        Ok(PendingOpen {
            open,
            operation_deadline,
            authorization: None,
            _reservation: reservation,
        })
    }

    fn send_open_rejected_journaled(
        &mut self,
        open: &Open,
        refusal: OpenRefusal,
    ) -> Result<(), ClientError> {
        let response = ControlMessage::Rejected(Rejected::new(
            message_id(),
            open.message_id.clone(),
            self.session.session_id.clone(),
            self.session.epoch,
            open.stream_id,
            open.operation_id.clone(),
            refusal.code(),
            refusal.reason(),
        ));
        let response = Self::encode_control_message(&response)?;
        let response_bytes = match Self::open_response_bytes(std::slice::from_ref(&response)) {
            Ok(response_bytes) => response_bytes,
            Err(ClientError::QueueLimit) => {
                return Err(self.open_retention_failure(&open.message_id));
            }
            Err(error) => return Err(error),
        };
        match self
            .open_journal
            .ensure_response_capacity(&open.message_id, response_bytes)
        {
            Ok(()) => {}
            Err(OpenJournalError::Capacity | OpenJournalError::TombstoneCapacity) => {
                return Err(self.open_retention_failure(&open.message_id));
            }
            Err(
                OpenJournalError::ConflictingMessage
                | OpenJournalError::MissingMessage
                | OpenJournalError::ConflictingResponse,
            ) => {
                return Err(ClientError::Protocol(
                    "OPEN journal rejected its response transition".to_owned(),
                ));
            }
        }
        self.send_critical_message(response.clone(), None)?;
        self.record_open_refusal_sent(refusal);
        self.complete_open_journal(&open.message_id, vec![response], vec![None])
    }

    /// Count a refusal once it is queued, and publish it (M7-C167).  Only
    /// the fixed code is kept; see `OpenRefusalCounts`.
    fn record_open_refusal_sent(&mut self, refusal: OpenRefusal) {
        self.open_refusals_sent.record(refusal);
        self.publish_status();
    }

    /// Whether this OPEN names a stream ID whose state the session has
    /// already reclaimed and holds nothing for.  The predicate is the
    /// monotonic forgotten-stream watermark, not the retired-stream record:
    /// a stream ID refused before it could be journaled was never forgotten,
    /// and its OPEN stays retryable with its own typed refusal.
    fn open_is_past_retry_horizon(&self, open: &Open) -> bool {
        open.stream_id <= self.forgotten_stream_through
            && !self.streams.contains_key(&open.stream_id)
            && self
                .open_journal
                .retained_operation_matches(open.stream_id, &open.operation_id)
                .is_none()
    }

    fn active_stream_count(&self) -> usize {
        self.streams
            .values()
            .filter(|stream| !stream.terminal())
            .count()
    }

    fn note_open_retention_exhausted(&mut self) {
        if self.open_retention_exhausted_since.is_none() {
            self.open_retention_exhausted_since = Some(Instant::now());
        }
    }

    /// How long OPEN retention may stay exhausted without a single
    /// reclamation before the session is given up (task row M7-C95).  The
    /// owner withholds `STREAM_FORGET` only while a rotation holds the
    /// roster, which the overlap deadline plus one handshake grace bounds,
    /// so a longer stall is retention the owner will never reclaim.
    fn open_retention_exhaustion_grace(&self) -> Duration {
        let config = self.rotation.config();
        Duration::from_millis(
            config
                .overlap_timeout_ms
                .saturating_add(config.handshake_timeout_ms),
        )
        .saturating_add(OPEN_RETENTION_EXHAUSTION_MARGIN)
    }

    /// Pause the M7-C95 give-up clock while the M6-C120 read gate has stopped
    /// control reads, and credit the paused time back when reads resume
    /// (task row M6-C148).  Only the part of a pause that fell inside the
    /// current exhaustion is credited, so the clock counts exactly the
    /// exhausted time during which the session was reading control and could
    /// have received a reclaiming `STREAM_FORGET`.  This bounds the *reading*
    /// time a session may spend exhausted before it gives up, not its total
    /// wall time.  Paused time is bounded elsewhere, per spilled item: each
    /// critical control spilled while reads are stopped carries a
    /// [`M2_CRITICAL_CONTROL_TIMEOUT`] deadline, and one that expires before
    /// the writer takes it ends the session.
    fn observe_control_read_gate_at(&mut self, now: Instant) {
        if !self.control_read_ready() {
            if self.open_retention_paused_at.is_none() {
                self.open_retention_paused_at = Some(now);
                #[cfg(test)]
                self.record_read_gate_event(true, now);
            }
            return;
        }
        #[cfg(test)]
        if self.open_retention_paused_at.is_some() {
            self.record_read_gate_event(false, now);
        }
        if let Some(paused_at) = self.open_retention_paused_at.take()
            && let Some(since) = self.open_retention_exhausted_since
        {
            let paused = now.saturating_duration_since(paused_at.max(since));
            self.open_retention_exhausted_since = Some(since.checked_add(paused).unwrap_or(now));
        }
    }

    #[cfg(test)]
    fn record_read_gate_event(&self, stopped: bool, now: Instant) {
        if let Some(gate) = self.read_gate_probe.as_ref() {
            let _ = gate.read_gate_events.send((stopped, now));
        }
    }

    /// Give the session up once OPEN retention has been exhausted for longer
    /// than [`Self::open_retention_exhaustion_grace`] with no reclamation
    /// (task row M7-C95).  Before this a connector whose retention was full
    /// stayed `active`, refused every OPEN `RESOURCE_EXHAUSTED` "start a
    /// fresh session", and nothing ever started one.  Ending the session
    /// with the typed, retryable `OpenRetentionFull` lets `connect` replace
    /// it with a fresh session whose journal is empty.
    fn check_open_retention_exhaustion(&mut self) -> Result<(), ClientError> {
        self.check_open_retention_exhaustion_at(Instant::now())
    }

    /// [`Self::check_open_retention_exhaustion`] at `now`.  A test passes an
    /// instant *after* the exhaustion began rather than back-dating the start:
    /// `Instant::now() - grace` panics on a platform whose monotonic clock
    /// began recently (Windows counts from boot; hosted run of PR #186).
    fn check_open_retention_exhaustion_at(&mut self, now: Instant) -> Result<(), ClientError> {
        // A session at its live limit is busy, not wedged: its retention is
        // concurrent work, so the give-up clock restarts.  It restarts rather
        // than disarms (task row M6-C196): retention stays exhausted until a
        // STREAM_FORGET reclaims it, and a disarmed clock was re-armed only
        // by a later refused OPEN, so a session whose live streams drained
        // with no further OPEN never gave up.
        if self.active_stream_count() >= self.config.limits.max_streams
            && self.open_retention_exhausted_since.is_some()
        {
            self.open_retention_exhausted_since = Some(now);
        }
        // While control reads are stopped the clock is paused: the session
        // cannot read the STREAM_FORGETs that would reclaim its retention.
        // Each spilled critical control's own deadline bounds that stall.
        self.observe_control_read_gate_at(now);
        if self.open_retention_paused_at.is_some() {
            return Ok(());
        }
        match self.open_retention_exhausted_since {
            Some(since)
                if now.saturating_duration_since(since)
                    >= self.open_retention_exhaustion_grace() =>
            {
                Err(ClientError::OpenRetentionFull)
            }
            _ => Ok(()),
        }
    }

    fn handle_open(&mut self, open: Open) -> Result<(), ClientError> {
        self.validate_open_context(&open)?;
        // Past the OPEN retry horizon this connector holds no entry for the
        // request, so journaling the refusal would retain a fresh entry for a
        // stream the owner has already forgotten and will never forget again:
        // the owner ignores a REJECTED naming a stream it no longer tracks,
        // so nothing would ever release it.  Refuse without journaling, the
        // same shape as the retention-exhausted refusal below.  The journaled
        // STREAM_EXISTS path in `try_admit_open` stays for a stream ID this
        // session still retains, whose own STREAM_FORGET releases it.
        if self.open_is_past_retry_horizon(&open) {
            return self.send_rejected(&open, open_refusal::STREAM_FORGOTTEN);
        }
        let canonical = encode_control(&ControlMessage::Open(open.clone()))
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        let observation = match self.open_journal.observe(
            &open.message_id,
            &canonical,
            open.stream_id,
            &open.operation_id,
        ) {
            Ok(observation) => observation,
            Err(OpenJournalError::ConflictingMessage) => {
                return Err(ClientError::Protocol(
                    "OPEN message ID reused with different contents".to_owned(),
                ));
            }
            Err(OpenJournalError::Capacity | OpenJournalError::TombstoneCapacity) => {
                // This refusal is not journaled, so nothing would answer the
                // owner's later STREAM_FORGET for the stream it allocated.
                // Record the ID as retired: the stream never existed here, so
                // reclaiming it is benign rather than a session-fatal unknown
                // stream.  Admission is untouched, so a retry still receives
                // the same typed refusal while the journal is full.
                self.retired_streams.insert(open.stream_id);
                // Retention is exhausted whether or not the session is at its
                // live limit.  A journal held by the negotiated maximum of
                // live streams is concurrent work, not unreclaimed retention
                // (review of PR #171), so the give-up check restarts the
                // clock for as long as the session stays busy; it is not
                // left unarmed, which let a session exhausted while busy
                // outlive its live streams and never give up (M6-C196).
                self.note_open_retention_exhausted();
                return self.send_rejected(&open, open_refusal::OPEN_IDEMPOTENCY_FULL);
            }
            Err(OpenJournalError::MissingMessage | OpenJournalError::ConflictingResponse) => {
                return Err(ClientError::Protocol(
                    "OPEN journal observation failed".to_owned(),
                ));
            }
        };
        match observation {
            OpenJournalObservation::PendingDuplicate => return Ok(()),
            OpenJournalObservation::CompletedDuplicate {
                responses,
                deadlines,
            } => return self.replay_open_responses(responses, deadlines),
            OpenJournalObservation::Tombstone => {
                return self.send_rejected(&open, open_refusal::OPEN_FORGOTTEN);
            }
            OpenJournalObservation::New => {}
        }

        let reservation = match self.reserve_pending_open(&open) {
            Ok(reservation) => reservation,
            Err(ClientError::QueueLimit) => {
                return self.send_open_rejected_journaled(&open, open_refusal::OPEN_RETENTION_FULL);
            }
            Err(error) => return Err(error),
        };
        let mut pending = self.prepare_pending_open(open, reservation)?;
        let pending_count =
            self.pending_open_queue.len() + if self.pending_open.is_some() { 1 } else { 0 };
        if pending_count > 0 || !self.pending_critical_controls.is_empty() {
            let active_streams = self.active_stream_count();
            let retained_limit = retained_stream_limit(self.config.limits.max_streams);
            if active_streams.saturating_add(pending_count) >= self.config.limits.max_streams
                || self.streams.len().saturating_add(pending_count) >= retained_limit
            {
                return self.send_open_rejected_journaled(
                    &pending.open,
                    open_refusal::OPEN_ADMISSION_FULL,
                );
            }
            self.pending_open_queue.push_back(pending);
            return Ok(());
        }
        match self.try_admit_open(&mut pending) {
            Ok(()) => Ok(()),
            Err(ClientError::QueueLimit) => {
                self.pending_open = Some(pending);
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Retry the deferred OPENs after the writer has made room, in receive
    /// order, until one cannot be answered. The operation and first
    /// authorization deadlines are retained in each pending item, so retries
    /// cannot extend either bounded lifetime.
    ///
    /// Every queued OPEN that can be answered now is answered in this one
    /// call (task row M6-C142). One per call drained a burst at one OPEN per
    /// inbound control message or per 100 ms deadline tick, about ten a
    /// second while the read gate held control reads. The drain stops, with
    /// order kept, at the first OPEN whose response pair the control writer
    /// refuses (it stays the head, `pending_open`), and as soon as the
    /// critical spill holds anything: a queued OPEN is answered only behind
    /// every spilled response, and a refusal this drain spills is such a
    /// response. Each admission runs the whole of `try_admit_open`, so the
    /// stream limits and the writer's bound hold for every OPEN, and the
    /// queue itself never holds more than the live stream limit.
    fn flush_pending_open(&mut self) -> Result<(), ClientError> {
        loop {
            if self.pending_open.is_none() && self.pending_critical_controls.is_empty() {
                self.pending_open = self.pending_open_queue.pop_front();
            }
            let Some(mut pending) = self.pending_open.take() else {
                return Ok(());
            };
            match self.try_admit_open(&mut pending) {
                Ok(()) => {}
                Err(ClientError::QueueLimit) => {
                    self.pending_open = Some(pending);
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Validate and prepare an OPEN before publishing any state. Both
    /// control responses are reserved atomically; a queue-full result leaves
    /// the actor with neither a visible stream nor a half-written response.
    fn try_admit_open(&mut self, pending: &mut PendingOpen) -> Result<(), ClientError> {
        let open = &pending.open;
        if !self.admission.accepting() {
            return self.send_open_rejected_journaled(open, open_refusal::CONNECTOR_DRAINING);
        }
        if self.active_stream_count() >= self.config.limits.max_streams
            || self.streams.len() >= retained_stream_limit(self.config.limits.max_streams)
        {
            // A table full of *terminal* streams is retention the owner has
            // not reclaimed, not concurrent work (task row M7-C95).  At the
            // live limit the give-up check keeps restarting the clock until
            // the live streams drain (M6-C196).
            if self.streams.len() >= retained_stream_limit(self.config.limits.max_streams) {
                self.note_open_retention_exhausted();
            }
            return self.send_open_rejected_journaled(open, open_refusal::STREAM_LIMIT);
        }
        let Some(export) = self.config.exports.get(&open.service_id).cloned() else {
            return self.send_open_rejected_journaled(open, open_refusal::EXPORT_NOT_ALLOWLISTED);
        };
        // An HTTP export needs both the local allowlist entry and a
        // registered in-process handler; the OPEN cannot select anything else.
        let http_export = (export.kind == super::ExportKind::HttpForward
            && open.operation == HTTP_FORWARD_OPERATION)
            .then(|| self.http_handlers.export(&open.service_id).cloned())
            .flatten();
        // A filesystem export needs the local allowlist entry, the operator's
        // own `[exports.<service>.fs]` root, and an OPEN naming the filesystem
        // adapter.  The capabilities the OPEN carries are intersected with the
        // configured ones when the exchange starts, so the relay can narrow
        // this export but never widen it.
        let fs_export = (export.kind == super::ExportKind::Fs
            && open.operation == FS_STREAM_OPERATION)
            .then(|| export.fs.clone())
            .flatten()
            .map(|settings| {
                (
                    crate::fs_export::FsExport {
                        root: settings.root,
                        allowed: tunnel_fs_core::CapabilitySet::from_slice(
                            &settings
                                .capabilities
                                .iter()
                                .filter_map(|name| tunnel_fs_core::Capability::parse(name))
                                .collect::<Vec<_>>(),
                        ),
                        features: crate::fs_export::parse_features(&settings.features),
                        limits: tunnel_fs_provider::default_limits(),
                    },
                    // Narrowed here, not later: the stream's authority holds
                    // this set and the provider rechecks every queued request
                    // against it, so it has to be the **effective** grant and
                    // not the wider one the relay named.
                    crate::fs_export::intersect(
                        crate::fs_export::parse_capabilities(
                            open.metadata
                                .get("fs_capabilities")
                                .map_or("", String::as_str),
                        ),
                        tunnel_fs_core::CapabilitySet::from_slice(
                            &settings
                                .capabilities
                                .iter()
                                .filter_map(|name| tunnel_fs_core::Capability::parse(name))
                                .collect::<Vec<_>>(),
                        ),
                    ),
                )
            });
        let echo = export.kind == super::ExportKind::Echo
            && matches!(open.operation.as_str(), "echo" | "echo_stream");
        if !echo && http_export.is_none() && fs_export.is_none() {
            return self.send_open_rejected_journaled(open, open_refusal::OPERATION_NOT_ENABLED);
        }
        // The first received OPEN reserves a stream ID for the session even
        // when it is rejected or later compacted. Compare its receive ordinal,
        // not the journal's lexicographic message-ID order, so a later queued
        // request cannot displace the original pending head.
        if self.streams.contains_key(&open.stream_id)
            || open.stream_id <= self.forgotten_stream_through
            || self
                .open_journal
                .stream_message_is_reserved_by_other(open.stream_id, &open.message_id)
        {
            return self
                .send_open_rejected_journaled(open, open_refusal::STREAM_ACTIVE_OR_FORGOTTEN);
        }
        if pending.operation_deadline.expired() {
            return self
                .send_open_rejected_journaled(open, open_refusal::AUTHORIZATION_WINDOW_EXPIRED);
        }
        if pending.authorization.is_none() {
            let started = Instant::now();
            let started_wall = SystemTime::now();
            let permission_digest = open
                .metadata
                .get("permission_digest")
                .cloned()
                .unwrap_or_else(|| "m2-echo".to_owned());
            let grant_revision = open
                .metadata
                .get("grant_revision")
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
            let auth_deadline = DualDeadline::new(
                started,
                started_wall,
                Duration::from_millis(self.config.limits.grant_timeout_ms),
            )
            .ok_or_else(|| ClientError::Protocol("authorization deadline overflow".to_owned()))?;
            pending.authorization = Some(PendingAuthorization {
                opened_message_id: message_id(),
                challenge_message_id: message_id(),
                challenge_id: message_id(),
                nonce: message_id(),
                permission_digest,
                grant_revision,
                auth_deadline,
            });
        }
        let authorization = pending
            .authorization
            .as_ref()
            .expect("OPEN authorization was prepared above");
        if authorization.auth_deadline.expired() || pending.operation_deadline.expired() {
            return self
                .send_open_rejected_journaled(open, open_refusal::AUTHORIZATION_WINDOW_EXPIRED);
        }
        let auth_deadline = authorization.auth_deadline;
        let mut operation_deadline = pending.operation_deadline;
        // M4-71: an HTTP exchange keeps the single-request timeout only until
        // its response head exists; see `http_exchange_bounds`.
        let http_export = match http_export {
            Some(mut http_export) => {
                let Some((config, backstop)) = m2_http::http_exchange_bounds(
                    http_export.config,
                    operation_deadline,
                    Instant::now(),
                    SystemTime::now(),
                ) else {
                    // The same refusal, for the same condition, as the
                    // `operation_deadline.expired()` check just above: the
                    // single-request deadline passed in the microseconds
                    // between that check and this one.  The only other
                    // `None` is a backstop overflow, which cannot happen
                    // (the bridge deadline is at most 24 h).  OPEN refusals
                    // are a closed protocol table (`open_refusal::ALL`,
                    // M7-C160) whose codes are metric labels, so a new code
                    // for this race is not worth a protocol change.
                    return self.send_open_rejected_journaled(
                        open,
                        open_refusal::AUTHORIZATION_WINDOW_EXPIRED,
                    );
                };
                http_export.config = config;
                operation_deadline = backstop;
                Some(http_export)
            }
            None => None,
        };
        let opened = ControlMessage::Opened(Opened::new(
            authorization.opened_message_id.clone(),
            open.message_id.clone(),
            self.session.session_id.clone(),
            self.session.epoch,
            open.stream_id,
            open.operation_id.clone(),
            open.initial_receive_window,
            open.initial_send_window,
        ));
        let challenge = ControlMessage::AuthorizationChallenge(AuthorizationChallenge::new(
            authorization.challenge_message_id.clone(),
            self.session.session_id.clone(),
            self.session.epoch,
            open.stream_id,
            authorization.challenge_id.clone(),
            authorization.nonce.clone(),
            open.service_id.clone(),
            authorization.permission_digest.clone(),
            authorization.grant_revision,
        ));
        let opened_message = Self::encode_control_message(&opened)?;
        let challenge_message = Self::encode_control_message(&challenge)?;
        // The initial challenge is an independent grant-freshness event. Keep
        // only OPENED in the completed OPEN journal so a retry after the
        // stream is confirmed cannot accidentally trigger authorization
        // refresh; the original atomic pair still owns first delivery.
        let response_bytes = match Self::open_response_bytes(std::slice::from_ref(&opened_message))
        {
            Ok(response_bytes) => response_bytes,
            Err(ClientError::QueueLimit) => {
                return Err(self.open_retention_failure(&open.message_id));
            }
            Err(error) => return Err(error),
        };
        match self
            .open_journal
            .ensure_response_capacity(&open.message_id, response_bytes)
        {
            Ok(()) => {}
            Err(OpenJournalError::Capacity | OpenJournalError::TombstoneCapacity) => {
                return Err(self.open_retention_failure(&open.message_id));
            }
            Err(
                OpenJournalError::ConflictingMessage
                | OpenJournalError::MissingMessage
                | OpenJournalError::ConflictingResponse,
            ) => {
                return Err(ClientError::Protocol(
                    "OPEN journal admission changed before response reservation".to_owned(),
                ));
            }
        }
        let initial_credit = open.initial_send_window.min(8 * 1024 * 1024);
        let receive_credit = open.initial_receive_window.min(8 * 1024 * 1024);
        // Partition the one session replay/reorder budget across the maximum
        // number of admitted streams. This keeps the aggregate retained
        // history bounded when several streams are active concurrently; a
        // per-stream default must never multiply the configured memory cap.
        let stream_slots = self.config.limits.max_streams.max(1);
        let replay_bytes = (self.config.limits.max_queue_bytes / stream_slots).max(1);
        let replay_frames = (self.config.limits.max_queue_frames / stream_slots).max(1);
        // An HTTP response is written independently of the request, so its
        // replay and reorder capacity must cover the whole window (the owner
        // acknowledges on receipt); credit alone then parks a write.
        let (replay_bytes, replay_frames) = if http_export.is_some() || fs_export.is_some() {
            let window = usize::try_from(initial_credit.max(receive_credit)).unwrap_or(usize::MAX);
            (
                replay_bytes.max(window),
                replay_frames.max(window.div_ceil(MAX_PAYLOAD_LEN).saturating_add(2)),
            )
        } else {
            (replay_bytes, replay_frames)
        };
        let limits = SequenceLimits::new(
            tunnel_protocol::sequence::DEFAULT_MAX_REPLAY_FRAMES.min(replay_frames),
            tunnel_protocol::sequence::DEFAULT_MAX_REPLAY_BYTES.min(replay_bytes),
            tunnel_protocol::sequence::DEFAULT_MAX_REORDER_FRAMES.min(replay_frames),
            tunnel_protocol::sequence::DEFAULT_MAX_REORDER_BYTES.min(replay_bytes),
        );
        let sequence = StreamState::with_credits_and_limits(
            open.stream_id,
            initial_credit,
            receive_credit,
            limits,
        )
        .map_err(|error| ClientError::Protocol(error.to_string()))?;
        let stream = M2Stream {
            export,
            operation_id: open.operation_id.clone(),
            service_id: open.service_id.clone(),
            operation: open.operation.clone(),
            auth: AuthContext {
                challenge_id: authorization.challenge_id.clone(),
                nonce: authorization.nonce.clone(),
                permission_digest: authorization.permission_digest.clone(),
                grant_revision: authorization.grant_revision,
                deadline: auth_deadline,
                operation_deadline,
                state: crate::AuthLifecycle::unconfirmed(),
            },
            sequence,
            pending: VecDeque::new(),
            pending_bytes: 0,
            record_buffer: Vec::new(),
            record_expected: None,
            input: InputState::Open,
            output: OutputState::Open,
            http: None,
            fs_authority: None,
            peer_close_awaited: false,
            peer_reset_discarded_record: false,
        };
        let mut stream = stream;
        if let Some(http_export) = http_export {
            stream.http = Some(self.start_http_exchange(
                open.stream_id,
                &open.service_id,
                http_export,
                receive_credit,
            ));
        } else if let Some((settings, granted)) = fs_export {
            // The authority the provider reads before every host call.  It is
            // created confirmed, because the OPEN only reaches here after the
            // stream's authorization context was admitted; every later
            // confirmation and every invalidation moves it.
            let authority = std::sync::Arc::new(crate::fs_export::StreamAuthority::new(
                authorization.grant_revision,
                granted,
            ));
            stream.fs_authority = Some(std::sync::Arc::clone(&authority));
            stream.http = Some(self.start_fs_exchange(
                open.stream_id,
                settings,
                granted,
                authority,
                receive_credit,
            ));
        }
        self.control_queue.try_send_pair(
            opened_message.clone(),
            None,
            challenge_message,
            Some(auth_deadline),
        )?;
        self.complete_open_journal(&open.message_id, vec![opened_message], vec![None])?;
        self.streams.insert(open.stream_id, stream);
        self.publish_status();
        Ok(())
    }

    fn send_rejected(&mut self, open: &Open, refusal: OpenRefusal) -> Result<(), ClientError> {
        self.send_critical_control(
            ControlMessage::Rejected(Rejected::new(
                message_id(),
                open.message_id.clone(),
                self.session.session_id.clone(),
                self.session.epoch,
                open.stream_id,
                open.operation_id.clone(),
                refusal.code(),
                refusal.reason(),
            )),
            None,
        )?;
        self.record_open_refusal_sent(refusal);
        Ok(())
    }

    fn handle_rotate_drained(&mut self, drained: RotateDrained) -> Result<(), ClientError> {
        let Some(current) = self.rotation.status().attempt else {
            return Err(ClientError::Protocol(
                "ROTATE_DRAINED without an attempt".to_owned(),
            ));
        };
        if current != drained.attempt {
            return Err(ClientError::Protocol(
                "ROTATE_DRAINED attempt mismatch".to_owned(),
            ));
        }
        if self.phase_ids.local_frozen.as_deref() != Some(drained.reply_to.as_str()) {
            return Err(ClientError::Protocol(
                "ROTATE_DRAINED reply correlation mismatch".to_owned(),
            ));
        }
        if let Some(existing) = self.phase_ids.peer_drained.as_ref()
            && existing != &drained.message_id
        {
            return Err(ClientError::Protocol(
                "ROTATE_DRAINED semantic duplicate changed message ID".to_owned(),
            ));
        }
        if self.rotation.phase() == RotationPhase::Committing {
            return Ok(());
        }
        self.rotation
            .drained(&drained.attempt, drained.proof, self.now_ms())
            .map_err(|error| ClientError::Protocol(format!("remote drain rejected: {error}")))?;
        self.phase_ids.peer_drained = Some(drained.message_id);
        // The relay owns the session and is the sole commit coordinator.  A
        // connector records the second proof and waits for the owner's
        // ROTATE_COMMIT; emitting a commit here would be an unsolicited
        // control request (the relay has no connector-initiated commit arm)
        // and could race the owner's decision.
        Ok(())
    }

    async fn handle_rotate_commit(&mut self, commit: RotateCommit) -> Result<(), ClientError> {
        let Some(current) = self.rotation.status().attempt else {
            return Err(ClientError::Protocol(
                "ROTATE_COMMIT without an attempt".to_owned(),
            ));
        };
        if current != commit.attempt {
            return Err(ClientError::Protocol(
                "ROTATE_COMMIT attempt mismatch".to_owned(),
            ));
        }
        if self.phase_ids.local_drained.as_deref() != Some(commit.reply_to.as_str()) {
            return Err(ClientError::Protocol(
                "ROTATE_COMMIT reply correlation mismatch".to_owned(),
            ));
        }
        if let Some(existing) = self.phase_ids.peer_committed.as_ref()
            && existing != &commit.message_id
        {
            return Err(ClientError::Protocol(
                "ROTATE_COMMIT semantic duplicate changed message ID".to_owned(),
            ));
        }
        if commit.snapshot_id
            != self
                .local_fence
                .as_ref()
                .map(|fence| fence.snapshot_id.as_str())
                .unwrap_or_default()
        {
            return Err(ClientError::Protocol(
                "ROTATE_COMMIT snapshot mismatch".to_owned(),
            ));
        }
        let candidate_matches = self.candidate.as_ref().is_some_and(|candidate| {
            candidate.key.matches(
                commit.attempt.new_generation,
                &commit.attempt.new_connection_id,
            )
        });
        if !candidate_matches {
            return Err(ClientError::Protocol(
                "ROTATE_COMMIT without matching candidate carrier".to_owned(),
            ));
        }
        // Flush any cumulative ACK/window debt while the old carrier is
        // still active.  If its bounded writer queue is temporarily full,
        // the debt remains attached to the carrier and the timer can finish
        // it after the carrier becomes retiring; it must never migrate to
        // the new generation.  A writer that has already closed is the
        // explicit handoff case: the candidate is still authoritative after
        // commit, and `reissue_active_receive_controls` below sends the
        // cumulative state there.  Other transport failures remain fatal.
        let active_key = self.active.key.clone();
        if let Err(error) = self.flush_pending_carrier_controls_for_key(&active_key)
            && !is_closed_data_writer(&error)
        {
            return Err(error);
        }
        self.rotation
            .commit(&commit.attempt, self.now_ms())
            .map_err(|error| ClientError::Protocol(format!("commit decision rejected: {error}")))?;
        self.rotation
            .committed(&commit.attempt, self.now_ms())
            .map_err(|error| {
                ClientError::Protocol(format!("candidate activation rejected: {error}"))
            })?;
        let candidate = self.candidate.take().ok_or_else(|| {
            ClientError::Protocol("ROTATE_COMMIT without candidate carrier".to_owned())
        })?;
        let old = std::mem::replace(&mut self.active, candidate);
        self.retiring = Some(old);
        // Reissue absolute receive state on the activated carrier.  The old
        // writer may have accepted a control frame into its bounded queue and
        // then failed before the peer observed it; retiring that carrier
        // without this replay would silently lose credit/ACK progress.
        self.reissue_active_receive_controls()?;
        self.clear_quiesce_step();
        self.pending_retire = None;
        // OPEN admission resumes at COMMIT, on the activated carrier, which is
        // when the owner resumes it too: the owner's admission freeze ends at
        // COMMITTED (`rotation_frozen` on the relay excludes `Retiring`, task
        // row M7-C37), and `RotationState::old_socket_closed` records that
        // "payload admission already resumed on the new generation at
        // COMMIT".  `committed()` has just moved the phase to `Retiring`, so
        // gating admission on `Active` (as `can_resume` does) kept it closed
        // until ROTATE_COMPLETE, and an OPEN the owner admitted inside that
        // window was refused `GOAWAY` "connector is draining" -- a
        // `503 DEVICE_REJECTED` for a consumer of a healthy session (task row
        // M7-C97).
        let resumed = matches!(
            self.rotation.phase(),
            RotationPhase::Active | RotationPhase::Retiring
        );
        self.rotation
            .retire(&commit.attempt, self.now_ms())
            .map_err(|error| {
                ClientError::Protocol(format!("retire transition rejected: {error}"))
            })?;
        self.phase_ids.peer_committed = Some(commit.message_id.clone());
        let response = ControlMessage::RotateCommitted(RotateCommitted {
            message_id: message_id(),
            reply_to: commit.message_id.clone(),
            attempt: commit.attempt,
            snapshot_id: commit.snapshot_id,
        });
        self.phase_ids.local_committed = Some(response.message_id().to_owned());
        self.send_rotation_reply(&commit.message_id, response)?;
        // docs/protocol.md "Scheduled handover" step 5: the connector sends
        // ROTATE_COMMITTED, *then* resumes its writer on the activated
        // carrier (task row M7-C98).  The owner enabled reception on that
        // carrier before it sent COMMIT, so a sequenced frame that overtakes
        // COMMITTED on the independent data socket is still received in
        // order.  The old carrier is retiring and is never written again.
        // Holding the writer until ROTATE_COMPLETE instead held every reply
        // of an OPEN admitted in `Retiring` for as long as the retirement
        // took -- up to the overlap deadline plus a handshake grace when the
        // connector's RETIRED is lost.
        // Admission and the writer resume together, here: nothing between the
        // phase check above and this point reads either.
        self.admission.apply(if resumed {
            AdmissionEvent::Resume
        } else {
            AdmissionEvent::Freeze
        });
        if resumed {
            self.flush_pending_outputs().await?;
        }
        self.publish_status();
        Ok(())
    }

    fn handle_rotate_committed(&mut self, _committed: RotateCommitted) -> Result<(), ClientError> {
        Err(ClientError::Protocol(
            "connector received unexpected ROTATE_COMMITTED".to_owned(),
        ))
    }

    async fn handle_authorization_confirmed(
        &mut self,
        confirmed: AuthorizationConfirmed,
    ) -> Result<(), ClientError> {
        if confirmed.session_id != self.session.session_id || confirmed.epoch != self.session.epoch
        {
            return Err(ClientError::Protocol(
                "authorization confirmation context mismatch".to_owned(),
            ));
        }
        let stream_id = confirmed.stream_id;
        let (pending, pending_bytes) = {
            let Some(stream) = self.streams.get_mut(&stream_id) else {
                return Ok(());
            };
            if stream.auth.confirmed() && !stream.auth.refresh_in_flight() {
                return Ok(());
            }
            let now = Instant::now();
            let wall_now = SystemTime::now();
            let valid = stream.auth.challenge_id == confirmed.challenge_id
                && stream.auth.nonce == confirmed.nonce
                && stream.auth.permission_digest == confirmed.permission_digest
                && stream.auth.grant_revision == confirmed.grant_revision
                && stream.auth.refresh_in_flight()
                && !stream.auth.invalidated()
                && (1..=5_000).contains(&confirmed.remaining_ms)
                && !stream.auth.deadline.expired_at(now, wall_now)
                && !stream.auth.operation_deadline.expired_at(now, wall_now);
            if !valid {
                (VecDeque::new(), 0)
            } else {
                // The challenge deadline was created before its fresh nonce
                // was sent. Confirmation may shorten that immutable window to
                // the relay's grant, but can never move it forward. The
                // separate operation deadline remains unchanged below.
                match stream.auth.deadline.shorten(Duration::from_millis(
                    confirmed
                        .remaining_ms
                        .min(self.config.limits.grant_timeout_ms),
                )) {
                    // `valid` established an outstanding challenge on a
                    // stream that is not invalidated, the only states that
                    // accept a confirmation.
                    Some(deadline) if stream.auth.transition(AuthEvent::Confirm).is_ok() => {
                        stream.auth.deadline = deadline;
                        stream.auth.nonce.clear();
                        // The provider reads this before every host call, so a
                        // renewed confirmation reaches it at the same instant
                        // the actor takes it.
                        if let Some(authority) = stream.fs_authority.as_ref() {
                            authority
                                .confirm(stream.auth.grant_revision, authority.current_grant());
                        }
                        if let Some(http) = stream.http.as_mut() {
                            http.note_confirmation();
                        }
                        (std::mem::take(&mut stream.pending), stream.pending_bytes)
                    }
                    Some(_) | None => (VecDeque::new(), 0),
                }
            }
        };
        if pending.is_empty() && pending_bytes == 0 {
            let valid = self
                .streams
                .get(&stream_id)
                .is_some_and(|stream| stream.auth.confirmed());
            if !valid {
                return self.expire_stream(stream_id).await;
            }
        }
        // `pending_bytes` is buffered input, counted per stream; it was
        // never part of `pending_output_bytes` (deferred output only).
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            stream.pending_bytes = 0;
        }
        for item in pending {
            match item {
                BufferedInput::Data(payload) => self.dispatch_payload(stream_id, payload).await?,
                BufferedInput::Fin => self.dispatch_fin(stream_id).await?,
            }
        }
        Ok(())
    }

    /// Keep long-lived echo streams authorized without extending either the
    /// operation deadline or a prior authorization confirmation. Each refresh
    /// gets a fresh challenge and nonce, and dispatch remains buffered while
    /// the bounded confirmation window is in flight.
    async fn refresh_authorizations(&mut self) -> Result<(), ClientError> {
        let now = Instant::now();
        let wall_now = SystemTime::now();
        self.flush_pending_authorization_refreshes(now, wall_now)
            .await?;
        // A stream `expire_stream` already invalidated is not selected again
        // (task row M6-C88): before this, every tick re-ran the expiry for
        // it until the stream was forgotten.
        let expired_ids: Vec<u64> = self
            .streams
            .iter()
            .filter_map(|(&stream_id, stream)| {
                (!stream.auth.invalidated()
                    && (stream.auth.deadline.expired_at(now, wall_now)
                        || stream.auth.operation_deadline.expired_at(now, wall_now)))
                .then_some(stream_id)
            })
            .collect();
        for stream_id in expired_ids {
            self.expire_stream(stream_id).await?;
        }
        // A stream waiting for the relay's terminal frame after a refused
        // refresh waits no longer than that challenge's deadline.
        let overdue_closes: Vec<u64> = self
            .streams
            .iter()
            .filter_map(|(&stream_id, stream)| {
                (stream.peer_close_awaited
                    && (stream.auth.deadline.expired_at(now, wall_now)
                        || stream.auth.operation_deadline.expired_at(now, wall_now)))
                .then_some(stream_id)
            })
            .collect();
        for stream_id in overdue_closes {
            self.reset_stream_awaiting_peer_close(stream_id).await?;
        }
        let refresh_ids: Vec<(u64, String, String, u64)> = self
            .streams
            .iter()
            .filter_map(|(&stream_id, stream)| {
                if !matches!(
                    stream.operation.as_str(),
                    "echo_stream" | HTTP_FORWARD_OPERATION | FS_STREAM_OPERATION
                ) || !stream.auth.is_current()
                    || self.http_stream_settled(stream_id)
                    || self
                        .pending_authorization_refreshes
                        .contains_key(&stream_id)
                    || stream.auth.operation_deadline.expired_at(now, wall_now)
                    || stream.auth.deadline.remaining(now) > M2_AUTH_REFRESH_MARGIN
                {
                    return None;
                }
                Some((
                    stream_id,
                    stream.service_id.clone(),
                    stream.auth.permission_digest.clone(),
                    stream.auth.grant_revision,
                ))
            })
            .collect();

        for (stream_id, service_id, permission_digest, grant_revision) in refresh_ids {
            let Some(auth_deadline) = DualDeadline::new(
                now,
                wall_now,
                Duration::from_millis(self.config.limits.grant_timeout_ms),
            ) else {
                return Err(ClientError::Protocol(
                    "authorization refresh deadline overflow".to_owned(),
                ));
            };
            let challenge_id = message_id();
            let nonce = message_id();
            let challenge = AuthorizationChallenge::new(
                message_id(),
                self.session.session_id.clone(),
                self.session.epoch,
                stream_id,
                challenge_id.clone(),
                nonce.clone(),
                service_id,
                permission_digest,
                grant_revision,
            );
            let Some(stream) = self.streams.get(&stream_id) else {
                continue;
            };
            // This must name exactly the operations the selection above
            // names.  A stream selected for refresh and then dropped here has
            // its challenge built and discarded on every tick, so its grant
            // is never renewed and it expires mid-use (docs/tasks.md M4-22).
            if !matches!(
                stream.operation.as_str(),
                "echo_stream" | HTTP_FORWARD_OPERATION | FS_STREAM_OPERATION
            ) || !stream.auth.is_current()
            {
                continue;
            }
            match self.send_control(
                ControlMessage::AuthorizationChallenge(challenge.clone()),
                Some(auth_deadline),
            ) {
                Ok(()) => {
                    let Some(stream) = self.streams.get_mut(&stream_id) else {
                        continue;
                    };
                    // The stream was checked current just above, the one
                    // state a refresh starts from.
                    if stream.auth.transition(AuthEvent::Refresh).is_ok() {
                        stream.auth.challenge_id = challenge_id;
                        stream.auth.nonce = nonce;
                        stream.auth.deadline = auth_deadline;
                    }
                }
                Err(ClientError::QueueLimit) => {
                    self.pending_authorization_refreshes.insert(
                        stream_id,
                        PendingAuthorizationRefresh {
                            challenge,
                            auth_deadline,
                        },
                    );
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Retry prepared refreshes in stream order after the writer has drained.
    /// A refresh remains confirmed until its challenge is actually queued, so
    /// queue pressure cannot create a phantom in-flight authorization.
    async fn flush_pending_authorization_refreshes(
        &mut self,
        now: Instant,
        wall_now: SystemTime,
    ) -> Result<(), ClientError> {
        let stream_ids = self
            .pending_authorization_refreshes
            .keys()
            .copied()
            .collect::<Vec<_>>();
        for stream_id in stream_ids {
            let Some(pending) = self.pending_authorization_refreshes.remove(&stream_id) else {
                continue;
            };
            let Some(stream) = self.streams.get(&stream_id) else {
                continue;
            };
            // Same closed operation list as the selection and re-validation
            // in `refresh_authorizations`: a deferred filesystem refresh that
            // is dropped here never reaches the relay (docs/tasks.md M4-22).
            if !matches!(
                stream.operation.as_str(),
                "echo_stream" | HTTP_FORWARD_OPERATION | FS_STREAM_OPERATION
            ) || !stream.auth.is_current()
            {
                continue;
            }
            if stream.auth.deadline.expired_at(now, wall_now)
                || stream.auth.operation_deadline.expired_at(now, wall_now)
                || pending.auth_deadline.expired_at(now, wall_now)
            {
                self.expire_stream(stream_id).await?;
                continue;
            }
            match self.send_control(
                ControlMessage::AuthorizationChallenge(pending.challenge.clone()),
                Some(pending.auth_deadline),
            ) {
                Ok(()) => {
                    let Some(stream) = self.streams.get_mut(&stream_id) else {
                        continue;
                    };
                    // The stream was checked current just above, the one
                    // state a refresh starts from.
                    if stream.auth.transition(AuthEvent::Refresh).is_ok() {
                        stream.auth.challenge_id = pending.challenge.challenge_id;
                        stream.auth.nonce = pending.challenge.nonce;
                        stream.auth.deadline = pending.auth_deadline;
                    }
                }
                Err(ClientError::QueueLimit) => {
                    self.pending_authorization_refreshes
                        .insert(stream_id, pending);
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    async fn handle_authorization_invalidated(
        &mut self,
        invalidated: AuthorizationInvalidated,
    ) -> Result<(), ClientError> {
        if invalidated.session_id != self.session.session_id
            || invalidated.epoch != self.session.epoch
        {
            return Err(ClientError::Protocol(
                "authorization invalidation context mismatch".to_owned(),
            ));
        }
        if self
            .streams
            .get(&invalidated.stream_id)
            .is_some_and(|stream| stream.auth.challenge_id == invalidated.challenge_id)
        {
            // Only `stream closed` says the relay's stream had ended and
            // nothing else: every other reason is the relay's verdict on the
            // authorization itself, and is a lapse whatever is already in
            // hand (see `stream_closed_refusal_lost_nothing`).
            let stream_closed = invalidated.reason
                == tunnel_protocol::control::AUTHORIZATION_INVALIDATED_STREAM_CLOSED;
            if stream_closed && self.peer_fin_waits_only_on_refresh(invalidated.stream_id) {
                return self
                    .finish_stream_closed_during_refresh(invalidated.stream_id)
                    .await;
            }
            if self
                .streams
                .get(&invalidated.stream_id)
                .is_some_and(|stream| stream.peer_close_awaited)
            {
                // A repeat of the answer already taken.
                return Ok(());
            }
            // The same close with the two sockets read in the other order:
            // the relay says it ended the stream, and its terminal frame is
            // still on the data carrier.  Wait for it rather than reset.
            if stream_closed
                && let Some(stream) = self.streams.get_mut(&invalidated.stream_id)
                && !stream.is_http()
                && stream.auth.refreshing()
                && !stream.input.fin()
                && !stream.input.reset()
                && !stream.terminal()
                && stream.pending.is_empty()
            {
                // Refreshing accepts an invalidation; see `AuthLifecycle`.
                // The refused challenge's own deadline stays in
                // `auth.deadline` and bounds the wait.
                let _ = stream.auth.transition(AuthEvent::Invalidate);
                stream.peer_close_awaited = true;
                return Ok(());
            }
            if stream_closed && self.stream_closed_refusal_lost_nothing(invalidated.stream_id) {
                return self
                    .end_stream_the_relay_closed(invalidated.stream_id)
                    .await;
            }
            self.invalidate_stream(invalidated.stream_id, M2_RESET_AUTH_EXPIRED)
                .await?;
        }
        Ok(())
    }

    /// Whether a refresh the relay refused as `stream closed` cost this
    /// stream nothing, judged from what is already in hand.
    ///
    /// **When a refused refresh is an authorization lapse** (task row E1-28).
    /// The rule is about what the relay sent and what this connector had
    /// sent, never about which of the two sockets was read first:
    ///
    /// * A refusal for any reason other than `stream closed` is a lapse:
    ///   RESET `AUTHORIZATION_EXPIRED` and one counted lapse, whether or not
    ///   the relay's FIN is already buffered behind the challenge.  Since
    ///   task row E1-27 the relay answers a refresh for a stream it closed
    ///   cleanly on its merits, so such a refusal ("authorization changed",
    ///   "grant unavailable", "authorization expired", ...) can arrive for a
    ///   stream whose FIN is in hand.  The authorization really did end
    ///   while the stream existed; a clean FIN there would report it only
    ///   when the data socket happened to be read first.
    /// * `stream closed` means the relay's stream was already terminal when
    ///   the challenge reached it.  That is **not** a lapse when the refusal
    ///   cost the exchange nothing:
    ///   * a record stream ends by the relay's own terminal frame -- its FIN
    ///     or its RESET -- with no record withheld behind the challenge;
    ///   * an HTTP stream's response was already complete.
    /// * `stream closed` **is** a lapse otherwise: a record was withheld and
    ///   never dispatched, the relay's terminal frame did not arrive by the
    ///   refused challenge's deadline, or an HTTP response was cut short.
    ///
    /// For `stream closed` the relay's FIN is handled before this is asked
    /// (`finish_stream_closed_during_refresh`, in either order).  This holds
    /// the two cases that used to count in one order only: the relay's RESET
    /// read before the refusal, where the other order waits for it uncounted
    /// (`peer_close_awaited`); and a complete HTTP response whose request FIN
    /// is still on the data socket, where the other order finds the exchange
    /// settled and counts nothing.
    fn stream_closed_refusal_lost_nothing(&self, stream_id: u64) -> bool {
        let response_fin_retained = self
            .pending_outputs
            .iter()
            .any(|output| output.stream_id == stream_id && output.kind == FrameKind::Fin);
        self.streams.get(&stream_id).is_some_and(|stream| {
            if stream.is_http() {
                // The response half of `http_exchange_settled`: the request
                // half is the relay's own direction, which it says is closed.
                (stream.output.fin() || response_fin_retained) && !stream.output.reset()
            } else {
                stream.auth.refreshing()
                    && stream.input.reset()
                    && !stream.peer_reset_discarded_record
            }
        })
    }

    /// End a stream whose refresh the relay refused as `stream closed` at no
    /// cost to the exchange (`stream_closed_refusal_lost_nothing`): the
    /// authorization is invalidated without counting a lapse, and input still
    /// withheld behind the challenge is dropped, because nothing can ever
    /// dispatch it and the owner's STREAM_FORGET refuses a stream that holds
    /// any.
    ///
    /// A record stream then takes the ordinary invalidation, which finds the
    /// transition already made and so counts nothing; its RESET was queued
    /// when the relay's was taken.  A complete HTTP exchange gets no RESET
    /// and no abort: one after its FIN is a RESET the owner, holding both
    /// terminals, never acknowledges (see `http_exchange_settled`).
    async fn end_stream_the_relay_closed(&mut self, stream_id: u64) -> Result<(), ClientError> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(());
        };
        // Refreshing accepts an invalidation; see `AuthLifecycle`.
        let _ = stream.auth.transition(AuthEvent::Invalidate);
        // A filesystem provider reads this before every host call: it must
        // see the authorization end where the runtime ends it.
        if let Some(authority) = stream.fs_authority.as_ref() {
            authority.invalidate();
        }
        if stream.is_http() {
            stream.pending.clear();
            stream.pending_bytes = 0;
            return Ok(());
        }
        self.invalidate_stream(stream_id, M2_RESET_AUTH_EXPIRED)
            .await
    }

    /// The relay's FIN, and nothing else, is buffered behind a refresh
    /// challenge on a record stream whose own direction is still open.
    ///
    /// A long-lived stream re-challenges its authorization every refresh
    /// interval, and input that arrives while a challenge is outstanding is
    /// buffered for the confirmation.  When the consumer closes in that
    /// window the relay's FIN is buffered here.  A relay that still finds
    /// the authorization valid confirms the challenge (task row E1-27) and
    /// the FIN is dispatched as usual.  This predicate serves one other
    /// answer only, the invalidation `stream closed`, which the relay gives
    /// when it does not evaluate the refresh at all because its stream is
    /// terminal (`answer_terminal_stream_challenge` in the relay actor).  An
    /// invalidation for any other reason is the relay's verdict on the
    /// authorization and resets the stream as a lapse, FIN in hand or not;
    /// the caller checks the reason.
    fn peer_fin_waits_only_on_refresh(&self, stream_id: u64) -> bool {
        self.streams.get(&stream_id).is_some_and(|stream| {
            !stream.is_http()
                && stream.auth.refreshing()
                && !stream.input.fin()
                && !stream.input.reset()
                && !stream.terminal()
                && stream.pending_bytes == 0
                && matches!(stream.pending.front(), Some(BufferedInput::Fin))
                && stream.pending.len() == 1
        })
    }

    /// End a stream the relay closed cleanly while a refresh challenge was
    /// outstanding, with the FIN a confirmed stream would have answered.
    ///
    /// Before this the refused refresh reset the stream
    /// `AUTHORIZATION_EXPIRED` and counted an authorization lapse: a clean
    /// close was reported as an expiry whenever it landed inside the refresh
    /// round trip, which is every 500 ms of a stream's life under the relay's
    /// default two-second grant (seen as an intermittent missing device FIN
    /// in the E1-13 key-proof test).  No authorization is needed to finish:
    /// every record received was dispatched under a grant confirmed at the
    /// time, no input is withheld, and a FIN carries nothing to dispatch.
    /// The authorization is still invalidated, so nothing further is
    /// dispatched or refreshed and the expiry pass leaves the stream alone;
    /// it is not counted as a lapse because none occurred.
    async fn finish_stream_closed_during_refresh(
        &mut self,
        stream_id: u64,
    ) -> Result<(), ClientError> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(());
        };
        // Refreshing accepts an invalidation; a stream that was waiting for
        // this FIN is invalidated already.  See `AuthLifecycle`.
        let _ = stream.auth.transition(AuthEvent::Invalidate);
        stream.peer_close_awaited = false;
        stream.pending.clear();
        let incomplete_record = stream.is_streaming()
            && (stream.record_expected.is_some() || !stream.record_buffer.is_empty());
        stream.input.transition(InputEvent::Fin);
        // As `dispatch_fin`: a FIN inside a record is a truncated request.
        let (kind, reset_reason) = if incomplete_record {
            (FrameKind::Reset, Some(M2_RESET_RECORD_LIMIT))
        } else {
            (FrameKind::Fin, None)
        };
        self.emit_or_defer(PendingOutput {
            stream_id,
            kind,
            payload: Vec::new(),
            reset_reason,
        })
        .await
    }

    /// Stop waiting for the terminal frame of a stream the relay said it had
    /// closed, and reset it as a refused refresh otherwise does: a record
    /// arrived that can never be dispatched, or the refused challenge's
    /// deadline passed with no terminal frame.
    async fn reset_stream_awaiting_peer_close(
        &mut self,
        stream_id: u64,
    ) -> Result<(), ClientError> {
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return Ok(());
        };
        if !std::mem::take(&mut stream.peer_close_awaited) {
            return Ok(());
        }
        // `invalidate_stream` counts a lapse only at the invalidating
        // transition, which this stream already made uncounted.
        self.auth_expired_streams = self.auth_expired_streams.saturating_add(1);
        self.invalidate_stream(stream_id, M2_RESET_AUTH_EXPIRED)
            .await
    }

    /// Remove deferred OPENs for the operation being forgotten before its
    /// journal entries are released at the OPEN retry horizon.  A pending
    /// OPEN has no stream to validate after the carrier barrier, so leaving
    /// it queued would admit a request for a stream the owner has already
    /// forgotten.  Keep all other operations in their original FIFO order
    /// and deadlines.
    fn remove_pending_open_for_forget(&mut self, stream_id: u64, operation_id: &str) {
        let matches = |pending: &PendingOpen| {
            pending.open.stream_id == stream_id && pending.open.operation_id == operation_id
        };
        if self.pending_open.as_ref().is_some_and(matches) {
            self.pending_open = None;
        }
        self.pending_open_queue.retain(|pending| !matches(pending));
    }

    fn remove_pending_open_for_cancel(&mut self, cancel: &Cancel) -> Result<(), ClientError> {
        let matches = |pending: &PendingOpen| {
            pending.open.stream_id == cancel.stream_id
                && pending.open.operation_id == cancel.operation_id
        };
        let mut removed_message_ids = Vec::new();
        if self.pending_open.as_ref().is_some_and(matches)
            && let Some(pending) = self.pending_open.take()
        {
            removed_message_ids.push(pending.open.message_id);
        }
        self.pending_open_queue.retain(|pending| {
            if matches(pending) {
                removed_message_ids.push(pending.open.message_id.clone());
                false
            } else {
                true
            }
        });
        for message_id in removed_message_ids {
            self.open_journal
                .compact(&message_id)
                .map_err(|error| match error {
                    OpenJournalError::TombstoneCapacity | OpenJournalError::Capacity => {
                        ClientError::QueueLimit
                    }
                    OpenJournalError::ConflictingMessage
                    | OpenJournalError::MissingMessage
                    | OpenJournalError::ConflictingResponse => {
                        ClientError::Protocol("OPEN cancellation journal cleanup failed".to_owned())
                    }
                })?;
        }
        Ok(())
    }

    async fn handle_cancel(&mut self, cancel: Cancel) -> Result<(), ClientError> {
        if cancel.session_id != self.session.session_id || cancel.epoch != self.session.epoch {
            return Err(ClientError::Protocol("CANCEL context mismatch".to_owned()));
        }
        // A deferred OPEN has not created a stream or emitted OPENED yet, so
        // cancellation removes only the matching admission state.  Keep the
        // active-stream path below intact for a reused stream ID, and require
        // the operation ID to match before dropping any pending request.
        self.remove_pending_open_for_cancel(&cancel)?;
        let matches_operation = self.streams.get(&cancel.stream_id).is_some_and(|stream| {
            stream.operation_id == cancel.operation_id
                && self.config.exports.contains_key(&stream.service_id)
        });
        let http_stream = self
            .streams
            .get(&cancel.stream_id)
            .is_some_and(M2Stream::is_http);
        if matches_operation && http_stream {
            // An owner CANCEL for an HTTP stream stops the handler out of
            // band at once.  The bridge then emits the stream's ordered
            // RESET(CANCELLED) with its RESULT_STATUS; only an exchange that
            // already ended needs the RESET here, and a settled exchange
            // (both FINs, the response FIN possibly still deferred) needs
            // none: a RESET after its FIN would trail a stream the owner is
            // already reclaiming, and the owner never acknowledges it.
            if self.http_cancel(cancel.stream_id) && !self.http_stream_settled(cancel.stream_id) {
                // This RESET ends the stream like any other the connector
                // sends for its own reason; a live exchange task reaches the
                // same handling through `http_reset`.
                self.end_authorization_at_own_reset(cancel.stream_id);
                self.emit_or_defer(PendingOutput {
                    stream_id: cancel.stream_id,
                    kind: FrameKind::Reset,
                    payload: Vec::new(),
                    reset_reason: Some(tunnel_protocol::reset_reason::CANCELLED),
                })
                .await?;
            }
            return Ok(());
        }
        if matches_operation {
            self.http_abort(cancel.stream_id, tunnel_protocol::reset_reason::CANCELLED);
            {
                let stream = self
                    .streams
                    .get_mut(&cancel.stream_id)
                    .expect("operation match checked above");
                stream.input.transition(InputEvent::Reset);
                // An already invalidated authorization stays invalidated.
                let _ = stream.auth.transition(AuthEvent::Invalidate);
                if let Some(authority) = stream.fs_authority.as_ref() {
                    authority.invalidate();
                }
                stream.record_buffer.clear();
                stream.record_expected = None;
                stream.pending.clear();
                stream.pending_bytes = 0;
            }
            self.emit_or_defer(PendingOutput {
                stream_id: cancel.stream_id,
                kind: FrameKind::Reset,
                payload: Vec::new(),
                reset_reason: Some(M2_RESET_PROTOCOL),
            })
            .await?;
        }
        Ok(())
    }

    fn handle_stream_forget(
        &mut self,
        forget: tunnel_protocol::rotation_control::StreamForget,
    ) -> Result<(), ClientError> {
        // Authenticate before deciding anything, including benignity: a
        // message from another session or a stale epoch is a protocol error
        // whatever stream ID it names.
        if forget.session_id != self.session.session_id || forget.epoch != self.session.epoch {
            return Err(ClientError::Protocol(
                "STREAM_FORGET context mismatch".to_owned(),
            ));
        }
        // A STREAM_FORGET for a stream this session has already reclaimed, for
        // one refused without journaling because its retention was exhausted,
        // or for any ID at or below the forgotten-stream watermark, is benign
        // and idempotent.  The watermark is kept as its own condition because
        // the owner allocates stream IDs monotonically and can consume one
        // without ever naming it in an OPEN, so an ID below the watermark was
        // allocated by this owner in this session even when the connector
        // never saw it.  An ID above the watermark that this session never
        // retained stays the protocol error it is.
        if (self.retired_streams.contains(forget.stream_id)
            || forget.stream_id <= self.forgotten_stream_through)
            && !self.streams.contains_key(&forget.stream_id)
            && self
                .open_journal
                .retained_operation_matches(forget.stream_id, &forget.operation_id)
                .is_none()
        {
            return Ok(());
        }
        if let Some(pending) = self.pending_forgets.get(&forget.stream_id) {
            if pending.forget == forget {
                return Ok(());
            }
            return Err(ClientError::Protocol(
                "STREAM_FORGET changed while carrier barriers were pending".to_owned(),
            ));
        }
        self.release_input_withheld_from_a_forgotten_stream(&forget);
        // The control and data sockets are independent. An owner can publish
        // a fully authenticated FORGET after it has observed the peer's
        // terminal/ACK while this connector has not yet observed the final ACK
        // carried by the peer's terminal frame.
        // Keep the final validator strict, but retain this exact message for
        // one bounded revalidation window instead of turning that legal
        // cross-channel ordering into PROTOCOL_ERROR.
        let proof = match self.validate_stream_forget(&forget) {
            Ok(()) => ForgetProof::Validated,
            Err(_error) if self.stream_forget_proof_may_still_complete(&forget) => {
                ForgetProof::Awaiting {
                    deadline: Instant::now() + M2_STREAM_FORGET_REVALIDATION_TIMEOUT,
                }
            }
            Err(error) => return Err(error),
        };
        let defer_reclamation = !matches!(
            self.rotation.phase(),
            RotationPhase::Active | RotationPhase::Preparing
        );
        let mut carriers = vec![self.active.key.clone()];
        if let Some(candidate) = self.candidate.as_ref() {
            carriers.push(candidate.key.clone());
        }
        if let Some(retiring) = self.retiring.as_ref() {
            carriers.push(retiring.key.clone());
        }
        carriers.sort();
        carriers.dedup();
        let stream_id = forget.stream_id;
        self.pending_forgets.insert(
            stream_id,
            PendingStreamForget {
                forget,
                carriers,
                barriers: ForgetBarriers::default(),
                proof,
                defer_reclamation,
            },
        );
        // Queue this FORGET's barriers only.  Re-queuing every retained
        // FORGET here re-armed each proof-pending one whose barrier had
        // drained before the owner's final ACK, so under echo load every
        // FORGET cycled through about 25 barrier/reset rounds (measured
        // locally at 32 workers: 222,584 barriers queued and 213,865 reset
        // for 8,719 FORGETs completed in 15 s) and the connector's actor spent
        // itself on barriers.  A reset barrier is re-queued when its proof
        // completes (`refresh_pending_forget_proofs`) or by the deadline tick
        // (task row M6-C159).
        self.refresh_pending_forget_proofs()?;
        self.queue_pending_forget_barriers(vec![stream_id])?;
        self.publish_status();
        Ok(())
    }

    /// Drop relay input still buffered behind an authorization challenge on
    /// a stream whose `STREAM_FORGET` already proves both terminals (task
    /// row E1-31).
    ///
    /// Input that arrives while a challenge is outstanding is buffered for
    /// the confirmation.  The owner publishes `STREAM_FORGET` as soon as the
    /// stream's own close makes it provable -- both terminals and the final
    /// ACKs -- and an outstanding challenge is no part of that proof
    /// (docs/protocol.md, "OPEN retry horizon").  So the FORGET can arrive
    /// before the challenge's answer, or with none at all: a challenge that
    /// reaches the owner after it reclaimed the stream is dropped.  Kept,
    /// that input failed the FORGET as "adapter input debt" and one stream's
    /// race ended the whole device session with a protocol error.  The
    /// shape is an HTTP exchange whose response completed while its request
    /// FIN, or unread request bytes and the FIN, waited behind a refresh.
    ///
    /// The buffer is not debt once the proof holds.  The check below is the
    /// FORGET's own sequence validation, with only the owner's final ACK
    /// allowed to be pending: the owner's terminal is received and marked
    /// delivered in order, nothing sits in a reorder or ready set, and this
    /// connector's own terminal is already sequenced.  The stream's outcome
    /// is therefore already on the wire -- the complete response's FIN --
    /// and no dispatch of the withheld input could
    /// change it or reach the owner, which has declared the stream finished.
    /// Nothing is dispatched: unconfirmed input is dropped, never delivered.
    /// A FORGET that does not prove both terminals releases nothing and
    /// stays the protocol error it is.
    ///
    /// The authorization is invalidated as it is when the relay answers
    /// `stream closed` for the same close (`end_stream_the_relay_closed`),
    /// so the two arrival orders leave the stream in the same state: no
    /// lapse is counted, a late confirmation dispatches nothing, the
    /// refresh and expiry passes leave the stream alone, and a handler
    /// still reading the request is refused rather than handed a short
    /// body as complete.  Sequence state is untouched: the frames were
    /// marked delivered and acknowledged when they were buffered.
    ///
    /// Only an exchange that ended with its own FIN reaches this with input
    /// buffered: a stream this connector reset has its authorization ended
    /// and its buffer dropped at that RESET
    /// (`end_authorization_at_own_reset`), as a relay RESET and an
    /// invalidation already did.  A partly reassembled record is not
    /// released here either: every RESET frees it when it is queued
    /// (`emit_or_defer`), and a stream that ended with its own FIN while
    /// holding part of a record would have reported a truncated request as
    /// complete, so that state is left to fail closed.
    fn release_input_withheld_from_a_forgotten_stream(
        &mut self,
        forget: &tunnel_protocol::rotation_control::StreamForget,
    ) {
        let Some(stream) = self.streams.get_mut(&forget.stream_id) else {
            return;
        };
        if stream.pending.is_empty()
            || stream.auth.confirmed()
            || stream.operation_id != forget.operation_id
            || Self::validate_owner_stream_forget_state_with(
                &stream.sequence,
                forget.direction,
                &forget.final_state,
                true,
            )
            .is_err()
        {
            return;
        }
        // Unconfirmed and refreshing accept an invalidation; an invalidated
        // stream buffers nothing.  See `AuthLifecycle`.
        let _ = stream.auth.transition(AuthEvent::Invalidate);
        // A filesystem provider reads this before every host call: it must
        // see the authorization end where the runtime ends it.
        if let Some(authority) = stream.fs_authority.as_ref() {
            authority.invalidate();
        }
        stream.peer_close_awaited = false;
        stream.pending.clear();
        stream.pending_bytes = 0;
    }

    /// Return whether a failed STREAM_FORGET proof can still become valid from
    /// already authenticated data/control progress. This is intentionally
    /// narrower than accepting arbitrary proof changes: immutable identity and
    /// both terminal directions must already be valid, while only the final
    /// ACK/replay release or bounded carrier-control debt may be pending.
    fn stream_forget_proof_may_converge(
        &self,
        forget: &tunnel_protocol::rotation_control::StreamForget,
    ) -> bool {
        self.stream_forget_proof_may_converge_with(forget, false)
    }

    /// Whether a failed `STREAM_FORGET` proof may be retained for the
    /// bounded revalidation window: it may converge from the owner's final
    /// ACK, or only this connector's deferred output for the stream is
    /// behind (task row M6-C121).
    fn stream_forget_proof_may_still_complete(
        &self,
        forget: &tunnel_protocol::rotation_control::StreamForget,
    ) -> bool {
        self.stream_forget_proof_may_converge(forget)
            || self.stream_forget_connector_sender_lagging(forget)
    }

    /// Whether the proof fails only because this connector still holds
    /// deferred output for the stream (`pending_outputs`) behind an emitted,
    /// not yet acknowledged C2R terminal, while the full validation holds
    /// with that output and the owner's ACK treated as pending (task row
    /// M6-C121).  That is the shape measured under a consumer flood: the
    /// connector's data writer lags.  Once the revalidation window expires
    /// it ends the session as the retryable expiry, never as a terminal
    /// `PROTOCOL_ERROR` that stops `connect`.  A terminal never emitted, or
    /// sequenced frames never written, stays a contradiction.
    fn stream_forget_connector_sender_lagging(
        &self,
        forget: &tunnel_protocol::rotation_control::StreamForget,
    ) -> bool {
        self.stream_forget_proof_may_converge_with(forget, true)
            && !self.stream_forget_proof_may_converge_with(forget, false)
            && self.validate_stream_forget_mode(forget, true, true).is_ok()
    }

    fn stream_forget_proof_may_converge_with(
        &self,
        forget: &tunnel_protocol::rotation_control::StreamForget,
        allow_sender_lag: bool,
    ) -> bool {
        let Some(stream) = self.streams.get(&forget.stream_id) else {
            return false;
        };
        if forget.session_id != self.session.session_id
            || forget.epoch != self.session.epoch
            || stream.operation_id != forget.operation_id
            || forget.final_state.stream_id != forget.stream_id
            || forget.direction != Direction::RelayToConnector
            || (forget.final_state.send_terminal.is_none()
                || forget.final_state.peer_acked != forget.final_state.last_emitted
                || forget.final_state.replay_floor.is_some()
                || forget.final_state.recv_contiguous != 0
                || forget.final_state.delivered_contiguous != 0
                || forget.final_state.received_bytes != 0
                || forget.final_state.receive_terminal.is_some())
            || !self.config.exports.contains_key(&stream.service_id)
        {
            return false;
        }
        // Adapter input debt is a local reclamation invariant, rather than
        // cross-channel progress. Preserve the immediate fail-closed result
        // for this case; only sequence/control evidence may converge here.
        if !stream.pending.is_empty()
            || stream.pending_bytes != 0
            || !stream.record_buffer.is_empty()
            || stream.record_expected.is_some()
        {
            return false;
        }
        // Deferred output is the connector's own sender debt: it drains as
        // the data writer makes room (M6-C121), so it counts as lag.
        let mut sender_lag = false;
        if has_pending_output_for_stream(&self.pending_outputs, forget.stream_id) {
            if !allow_sender_lag {
                return false;
            }
            sender_lag = true;
        }

        let local = stream.sequence.snapshot();
        let owner_sender = direction_snapshot_from_resume(&forget.final_state);
        let local_receiver = local.direction(Direction::RelayToConnector);
        // The owner can only publish this proof after the connector has
        // acknowledged the owner's R2C terminal.  Its receive cursor, byte
        // count, terminal, delivery cursor, and reorder state must therefore
        // already match; deferring missing R2C receipt would accept a proof
        // whose immutable sender evidence is not yet locally represented.
        if owner_sender.last_emitted != local_receiver.recv_contiguous
            || owner_sender.sent_bytes != local_receiver.received_bytes
            || owner_sender.send_terminal != local_receiver.receive_terminal
            || owner_sender.send_terminal_sequence != local_receiver.receive_terminal_sequence
            || owner_sender.receive_credit < local_receiver.send_credit
            || owner_sender.send_credit > local_receiver.receive_credit
            || local_receiver.delivered_contiguous != local_receiver.recv_contiguous
            || local_receiver.reorder_frames != 0
            || local_receiver.reorder_bytes != 0
            || !stream
                .sequence
                .ready_frames(Direction::RelayToConnector)
                .is_empty()
        {
            return false;
        }

        let local_sender = local.direction(Direction::ConnectorToRelay);
        // The connector must already have emitted its own terminal.  Only the
        // relay's final ACK/replay release and bounded carrier debt may still
        // converge on this side of the independent data/control channels.
        // The owner publishes STREAM_FORGET only after it has received this
        // connector's C2R terminal, so a terminal not yet emitted, or
        // sequenced frames not yet written, contradicts the proof in every
        // mode (review of PR #182).
        if local_sender.send_terminal.is_none()
            || local_sender.send_terminal_sequence != Some(local_sender.last_emitted)
            || local_sender.reorder_frames != 0
            || local_sender.reorder_bytes != 0
            || !stream
                .sequence
                .ready_frames(Direction::ConnectorToRelay)
                .is_empty()
        {
            return false;
        }
        let sender_ack_pending = local_sender.peer_acked < local_sender.last_emitted
            || local_sender.replay_floor.is_some()
            || local_sender.replay_bytes != 0;
        let carrier_work_pending =
            self.active.pending_controls.contains_key(&forget.stream_id)
                || self.candidate.as_ref().is_some_and(|carrier| {
                    carrier.pending_controls.contains_key(&forget.stream_id)
                })
                || self.retiring.as_ref().is_some_and(|carrier| {
                    carrier.pending_controls.contains_key(&forget.stream_id)
                });

        sender_ack_pending || carrier_work_pending || sender_lag
    }

    fn validate_stream_forget(
        &self,
        forget: &tunnel_protocol::rotation_control::StreamForget,
    ) -> Result<(), ClientError> {
        self.validate_stream_forget_with(forget, false)
    }

    /// The full `STREAM_FORGET` validation. With `awaiting_owner_ack`, the
    /// one difference is that the connector's own sender may still be
    /// waiting for the owner's final ACK (its ACK cursor and replay floor)
    /// and that ACK's carrier control may still be queued: every other check,
    /// including the pure sequence reconciliation and the owner snapshot's
    /// own invariants, runs exactly as in the final validation. It exists
    /// only to classify an expired proof (task row M6-C105) and never
    /// authorizes reclamation.
    fn validate_stream_forget_with(
        &self,
        forget: &tunnel_protocol::rotation_control::StreamForget,
        awaiting_owner_ack: bool,
    ) -> Result<(), ClientError> {
        self.validate_stream_forget_mode(forget, awaiting_owner_ack, false)
    }

    /// `validate_stream_forget_with`, and with `connector_sender_pending`
    /// also treating this connector's deferred output for the stream
    /// (`pending_outputs`) as pending, besides the owner's final ACK (task
    /// row M6-C121).  The connector's C2R terminal must still have been
    /// emitted with nothing sequenced left unwritten, and every other check
    /// -- the owner's evidence, the receive side, the sender's reorder
    /// state, adapter input debt, the pure sequence reconciliation and the
    /// owner snapshot's own invariants -- runs as in the final validation.
    /// It only classifies a proof for retention and expiry and never
    /// authorizes reclamation.
    fn validate_stream_forget_mode(
        &self,
        forget: &tunnel_protocol::rotation_control::StreamForget,
        awaiting_owner_ack: bool,
        connector_sender_pending: bool,
    ) -> Result<(), ClientError> {
        let awaiting_owner_ack = awaiting_owner_ack || connector_sender_pending;
        if forget.session_id != self.session.session_id || forget.epoch != self.session.epoch {
            return Err(ClientError::Protocol(
                "STREAM_FORGET context mismatch".to_owned(),
            ));
        }
        let Some(stream) = self.streams.get(&forget.stream_id) else {
            match self
                .open_journal
                .retained_operation_matches(forget.stream_id, &forget.operation_id)
            {
                Some(true) => {}
                Some(false) => {
                    return Err(ClientError::Protocol(
                        "STREAM_FORGET operation identity mismatch".to_owned(),
                    ));
                }
                None => {
                    return Err(ClientError::Protocol(
                        "STREAM_FORGET unknown stream or OPEN journal entry".to_owned(),
                    ));
                }
            }
            if forget.direction != Direction::RelayToConnector
                || forget.final_state != no_stream_forget_state(forget.stream_id)
            {
                return Err(ClientError::Protocol(
                    "STREAM_FORGET no-stream evidence mismatch".to_owned(),
                ));
            }
            return Ok(());
        };
        if stream.operation_id != forget.operation_id
            || forget.final_state.stream_id != forget.stream_id
            || (forget.final_state.send_terminal.is_none()
                && forget.final_state.receive_terminal.is_none())
            || !self.config.exports.contains_key(&stream.service_id)
        {
            return Err(ClientError::Protocol(
                "STREAM_FORGET operation or terminal evidence mismatch".to_owned(),
            ));
        }
        Self::validate_owner_stream_forget_state_with(
            &stream.sequence,
            forget.direction,
            &forget.final_state,
            awaiting_owner_ack,
        )?;
        if !stream.pending.is_empty()
            || stream.pending_bytes != 0
            || !stream.record_buffer.is_empty()
            || stream.record_expected.is_some()
        {
            return Err(ClientError::Protocol(
                "STREAM_FORGET before local adapter input debt drained".to_owned(),
            ));
        }
        let carrier_control_debt =
            self.active.pending_controls.contains_key(&forget.stream_id)
                || self.candidate.as_ref().is_some_and(|carrier| {
                    carrier.pending_controls.contains_key(&forget.stream_id)
                })
                || self.retiring.as_ref().is_some_and(|carrier| {
                    carrier.pending_controls.contains_key(&forget.stream_id)
                });
        if (has_pending_output_for_stream(&self.pending_outputs, forget.stream_id)
            && !connector_sender_pending)
            || (carrier_control_debt && !awaiting_owner_ack)
        {
            return Err(ClientError::Protocol(
                "STREAM_FORGET before deferred output and control debt drained".to_owned(),
            ));
        }
        Ok(())
    }

    /// The final form of `validate_owner_stream_forget_state_with`, for tests.
    #[cfg(test)]
    fn validate_owner_stream_forget_state(
        sequence: &StreamState,
        direction: Direction,
        final_state: &ResumeDirectionState,
    ) -> Result<(), ClientError> {
        Self::validate_owner_stream_forget_state_with(sequence, direction, final_state, false)
    }

    /// Validate the owner's sender-direction proof against the connector's local
    /// receiver-direction state.  `ResumeDirectionState` is a snapshot from the
    /// relay's perspective: for `RelayToConnector`, its `last_emitted`, sent
    /// bytes, and send terminal must match the connector's receive cursor,
    /// received bytes, and receive terminal.  Comparing the wire value with the
    /// same local direction would compare sender fields with receiver fields and
    /// reject every real terminal exchange.
    ///
    /// See `validate_stream_forget_with` for `awaiting_owner_ack`.
    fn validate_owner_stream_forget_state_with(
        sequence: &StreamState,
        direction: Direction,
        final_state: &ResumeDirectionState,
        awaiting_owner_ack: bool,
    ) -> Result<(), ClientError> {
        if direction != Direction::RelayToConnector {
            return Err(ClientError::Protocol(
                "STREAM_FORGET owner direction mismatch".to_owned(),
            ));
        }
        if final_state.stream_id != sequence.stream_id()
            || final_state.send_terminal.is_none()
            || final_state.peer_acked != final_state.last_emitted
            || final_state.replay_floor.is_some()
            || final_state.recv_contiguous != 0
            || final_state.delivered_contiguous != 0
            || final_state.received_bytes != 0
            || final_state.receive_terminal.is_some()
        {
            return Err(ClientError::Protocol(
                "STREAM_FORGET owner sender evidence is incomplete".to_owned(),
            ));
        }

        let local = sequence.snapshot();
        let owner_sender = direction_snapshot_from_resume(final_state);
        let local_receiver = local.direction(Direction::RelayToConnector);
        if owner_sender.last_emitted != local_receiver.recv_contiguous
            || owner_sender.sent_bytes != local_receiver.received_bytes
            || owner_sender.send_terminal != local_receiver.receive_terminal
            || owner_sender.send_terminal_sequence != local_receiver.receive_terminal_sequence
            || local_receiver.delivered_contiguous != local_receiver.recv_contiguous
            || local_receiver.reorder_frames != 0
            || local_receiver.reorder_bytes != 0
            || !sequence
                .ready_frames(Direction::RelayToConnector)
                .is_empty()
        {
            return Err(ClientError::Protocol(
                "STREAM_FORGET owner and connector receive evidence mismatch".to_owned(),
            ));
        }

        let local_sender = local.direction(Direction::ConnectorToRelay);
        let sender_acknowledged = local_sender.peer_acked == local_sender.last_emitted
            && local_sender.replay_floor.is_none();
        if local_sender.send_terminal.is_none()
            || (!sender_acknowledged && !awaiting_owner_ack)
            || local_sender.reorder_frames != 0
            || local_sender.reorder_bytes != 0
            || !sequence
                .ready_frames(Direction::ConnectorToRelay)
                .is_empty()
        {
            return Err(ClientError::Protocol(
                "STREAM_FORGET connector sender evidence is incomplete".to_owned(),
            ));
        }

        // Reconcile the owner proof through the pure sequence validator as well.
        // The wire message carries only the owner's R2C sender direction. The
        // omitted C2R peer snapshot is synthesized from the connector's own
        // fully acknowledged sender state only to exercise local consistency;
        // it is not remote-direction proof. The relay must independently prove
        // its C2R receive terminal and delivery before emitting STREAM_FORGET.
        let opposite = local_sender;
        let peer_opposite = DirectionSnapshot {
            last_emitted: 0,
            peer_acked: 0,
            recv_contiguous: opposite.last_emitted,
            delivered_contiguous: opposite.last_emitted,
            send_credit: opposite.receive_credit,
            sent_bytes: 0,
            receive_credit: opposite.send_credit,
            received_bytes: opposite.sent_bytes,
            send_terminal: None,
            send_terminal_sequence: None,
            receive_terminal: opposite.send_terminal,
            receive_terminal_sequence: opposite.send_terminal_sequence,
            replay_floor: None,
            replay_bytes: 0,
            reorder_frames: 0,
            reorder_bytes: 0,
        };
        let mut peer = local.clone();
        peer.directions[direction_index(Direction::RelayToConnector)] = owner_sender;
        peer.directions[direction_index(Direction::ConnectorToRelay)] = peer_opposite;
        sequence.reconcile(&peer).map_err(|error| {
            ClientError::Protocol(format!("STREAM_FORGET sequence mismatch: {error}"))
        })?;
        Ok(())
    }

    /// Revalidate deferred proofs independently of rotation reclamation. A
    /// stream may become fully proven while QUIESCING or DRAINING still owns
    /// the immutable roster; in that case clear only the proof lease and keep
    /// the physical barriers/tombstone until the phase permits removal.
    ///
    /// Every proof completed here has its barriers queued here, whichever
    /// caller's evidence completed it (task row M6-C159).  A barrier
    /// that drained before the owner's final ACK was reset; before this only
    /// the frame handler that delivered that ACK re-queued it, so a proof
    /// completed by any other refresh -- another stream's barrier completion,
    /// a control message -- waited for the 100 ms deadline tick with its OPEN
    /// journal entry held, and one device's echo rate stopped near 565/s with
    /// 110 -- 126 of 128 journal entries held by FORGETs with no barrier
    /// queued (measured locally and on hosted Linux).
    fn refresh_pending_forget_proofs(&mut self) -> Result<(), ClientError> {
        let mut converged = Vec::new();
        let stream_ids = self
            .pending_forgets
            .iter()
            .filter_map(|(&stream_id, pending)| pending.proof.pending().then_some(stream_id))
            .collect::<Vec<_>>();
        let now = Instant::now();
        for stream_id in stream_ids {
            let Some((forget, deadline)) = self
                .pending_forgets
                .get(&stream_id)
                .map(|pending| (pending.forget.clone(), pending.proof.deadline()))
            else {
                continue;
            };
            // Validate before looking at the clock: a proof that is complete
            // when it is examined is complete, whenever its last piece of
            // evidence arrived. The deadline bounds retention; it is not a
            // safety property of the proof.
            match self.validate_stream_forget(&forget) {
                Ok(()) => {
                    // Only awaited proofs were selected above.
                    if let Some(pending) = self.pending_forgets.get_mut(&stream_id)
                        && pending.proof.converged().is_ok()
                    {
                        converged.push(stream_id);
                    }
                }
                Err(error) if deadline.is_none_or(|deadline| now >= deadline) => {
                    return Err(self.expired_stream_forget_proof_error(&forget, error));
                }
                Err(_) if self.stream_forget_proof_may_still_complete(&forget) => {}
                Err(error) => return Err(error),
            }
        }
        if !converged.is_empty() {
            self.queue_pending_forget_barriers(converged)?;
        }
        Ok(())
    }

    /// The error for a proof-pending `STREAM_FORGET` that is still not valid
    /// when its absolute deadline has passed (task row M6-C105); `error` is
    /// the final validator's own error. Expiry is terminal for the proof, but
    /// its class depends on what the connector holds now:
    ///
    /// * the proof is retryable only when everything but the owner's final
    ///   ACK already holds: the convergence precondition, and the full
    ///   validation -- the owner's sender evidence, the receive-side match,
    ///   the pure sequence reconciliation and the owner snapshot's own
    ///   invariants -- with only the connector sender's pending-ACK fields
    ///   and that ACK's queued carrier control treated as satisfied. Then only
    ///   evidence is missing. That is what a stall or a loss produces -- a
    ///   process stopped (`Instant` keeps running through SIGSTOP), the
    ///   actor's deadline tick running before the buffered ACK after such a
    ///   pause, or a data path gone, including a host asleep long enough for
    ///   the relay's idle eviction, after which the ACK never comes -- and the
    ///   connector cannot tell it from a relay that never sent the ACK. It is
    ///   a retryable transport failure, so `connect` reconnects on a fresh
    ///   session;
    /// * anything else -- evidence that contradicts the proof, or an owner
    ///   snapshot that is invalid in itself -- is the peer's protocol
    ///   violation and stays the validator's non-retryable error.
    ///
    /// Either way the session ends and nothing it held is carried over: the
    /// relay fails its still-pending exchanges with an explicit unknown
    /// outcome, and the successor session's journal starts empty, so no
    /// request is replayed or reported as succeeded.
    fn expired_stream_forget_proof_error(
        &self,
        forget: &tunnel_protocol::rotation_control::StreamForget,
        error: ClientError,
    ) -> ClientError {
        if (self.stream_forget_proof_may_converge(forget)
            && self.validate_stream_forget_with(forget, true).is_ok())
            || self.stream_forget_connector_sender_lagging(forget)
        {
            stream_forget_proof_expired()
        } else {
            error
        }
    }

    fn retry_pending_forget_barriers(&mut self) -> Result<(), ClientError> {
        self.refresh_pending_forget_proofs()?;
        let stream_ids = self.pending_forgets.keys().copied().collect::<Vec<_>>();
        self.queue_pending_forget_barriers(stream_ids)
    }

    /// Queue the physical drain barriers `stream_ids`' pending FORGETs still
    /// need, on every carrier that has room.  A carrier without room is
    /// skipped and retried from the deadline tick.
    fn queue_pending_forget_barriers(&mut self, stream_ids: Vec<u64>) -> Result<(), ClientError> {
        if self.retarget_pending_forgets_to_live_carriers() {
            // A close may have satisfied the last barrier a FORGET waited
            // for; no BarrierComplete will say so.
            self.complete_ready_stream_forgets()?;
        }
        for stream_id in stream_ids {
            let carriers = self
                .pending_forgets
                .get(&stream_id)
                .map(|pending| pending.carriers.clone())
                .unwrap_or_default();
            for key in carriers {
                if self
                    .pending_forgets
                    .get(&stream_id)
                    .is_some_and(|pending| pending.barriers.queued(&key))
                {
                    continue;
                }
                // A rotation barrier already queued on the active carrier
                // must complete first.  This keeps BarrierComplete events
                // unambiguous and lets QUIESCE be retried after FORGET has
                // drained every carrier, including a ready candidate.
                if key == self.active.key && self.quiesce.barrier_queued() {
                    continue;
                }
                let Some(tx) = self.carrier_for_key(&key).map(|carrier| carrier.tx.clone()) else {
                    return Err(ClientError::Transport {
                        scope: "stream forget barrier",
                        detail: "carrier disappeared before barrier completion".to_owned(),
                    });
                };
                let permit = match tx.try_reserve_owned() {
                    Ok(permit) => permit,
                    Err(mpsc::error::TrySendError::Full(_)) => continue,
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        return Err(ClientError::Transport {
                            scope: "stream forget barrier",
                            detail: "data writer stopped before barrier completion".to_owned(),
                        });
                    }
                };
                permit.send(CarrierCommand::Barrier);
                if let Some(pending) = self.pending_forgets.get_mut(&stream_id) {
                    // Not queued yet: checked at the top of this iteration.
                    let _ = pending.barriers.transition(BarrierEvent::Queue(&key));
                }
            }
        }
        Ok(())
    }

    /// Drop from every pending FORGET the carriers this actor no longer
    /// owns (task row M6-C274), and say whether any FORGET changed.
    ///
    /// A forget barrier exists to prove that a carrier's writer queue holds
    /// nothing more for the stream.  A carrier whose close was joined has no
    /// queue, so the barrier owed on it is satisfied by the close, and no
    /// BarrierComplete will ever arrive for it.  Kept, a barrier already
    /// queued there held the FORGET (and, as a pre-QUIESCE forget, every
    /// later rotation's QUIESCE) for the rest of the session, and one not
    /// yet queued ended the session from the next deadline tick with
    /// "carrier disappeared before barrier completion".
    ///
    /// Carriers are closed in many places: a lost active carrier, recovery,
    /// ROTATE_RETIRE, the forced retirement at the overlap deadline, a lost
    /// candidate, ROTATE_ABORT.  None of them calls this.  It runs instead
    /// where the carrier list is read, in `queue_pending_forget_barriers`
    /// (every deadline tick) and `complete_pending_stream_forgets_matching`
    /// (every barrier completion, and ROTATE_COMPLETE, ROTATE_ABORTED and
    /// recovery activation), so a new close site cannot miss it.
    ///
    /// Reclamation still follows a barrier (protocol.md: "nothing before the
    /// barriers that already authorize compaction"): a FORGET left with no
    /// carrier is owed one on the active carrier.  While that is the
    /// recovery stand-in the FORGET names none and is not reclaimable; once
    /// recovery activates, the successor becomes its carrier.
    fn retarget_pending_forgets_to_live_carriers(&mut self) -> bool {
        let active = (!is_recovery_placeholder(&self.active.key)).then(|| self.active.key.clone());
        let live = active
            .iter()
            .chain(self.candidate.as_ref().map(|carrier| &carrier.key))
            .chain(self.retiring.as_ref().map(|carrier| &carrier.key))
            .cloned()
            .collect::<Vec<_>>();
        let mut changed = false;
        for pending in self.pending_forgets.values_mut() {
            let before = pending.carriers.len();
            pending.carriers.retain(|key| live.contains(key));
            if pending.carriers.is_empty()
                && let Some(active) = active.as_ref()
            {
                pending.carriers.push(active.clone());
                changed = true;
            }
            changed |= pending.carriers.len() != before;
        }
        changed
    }

    fn complete_pending_stream_forgets(&mut self, key: &CarrierKey) -> Result<(), ClientError> {
        self.complete_pending_stream_forgets_matching(Some(key))
    }

    fn complete_ready_stream_forgets(&mut self) -> Result<(), ClientError> {
        self.complete_pending_stream_forgets_matching(None)
    }

    fn complete_pending_stream_forgets_matching(
        &mut self,
        key: Option<&CarrierKey>,
    ) -> Result<(), ClientError> {
        self.retarget_pending_forgets_to_live_carriers();
        self.refresh_pending_forget_proofs()?;
        let phase = self.rotation.phase();
        let ready = self
            .pending_forgets
            .iter()
            .filter_map(|(&stream_id, pending)| {
                // No carrier at all: the active one is the recovery stand-in.
                (!pending.carriers.is_empty()
                    && key.is_none_or(|key| pending.carriers.contains(key))
                    && key.is_none_or(|key| pending.barriers.queued(key))
                    && key.is_none_or(|key| pending.barriers.completed(key))
                    && pending
                        .carriers
                        .iter()
                        .all(|carrier| pending.barriers.completed(carrier))
                    && matches!(phase, RotationPhase::Active | RotationPhase::Preparing)
                    && (!pending.defer_reclamation || phase == RotationPhase::Active))
                    .then_some(stream_id)
            })
            .collect::<Vec<_>>();
        let had_ready = !ready.is_empty();
        for stream_id in ready {
            let Some((forget, proof_pending, proof_deadline)) =
                self.pending_forgets.get(&stream_id).map(|pending| {
                    (
                        pending.forget.clone(),
                        pending.proof.pending(),
                        pending.proof.deadline(),
                    )
                })
            else {
                continue;
            };
            if let Err(error) = self.validate_stream_forget(&forget) {
                if !proof_pending || !self.stream_forget_proof_may_still_complete(&forget) {
                    return Err(error);
                }
                // Past the window, the failure is classified as a retryable
                // expiry or the validator's protocol error (task row M6-C105).
                if proof_deadline.is_none_or(|deadline| Instant::now() >= deadline) {
                    return Err(self.expired_stream_forget_proof_error(&forget, error));
                }
                // The barrier proved the current carrier ordering, but the
                // independent data event/ACK has not converged yet. Reset the
                // bounded barrier set; the existing deadline tick retries it
                // without an immediate barrier/requeue loop.
                if let Some(pending) = self.pending_forgets.get_mut(&stream_id) {
                    let _ = pending.barriers.transition(BarrierEvent::Retry);
                }
                continue;
            }
            let operation_id = forget.operation_id.clone();
            self.remove_pending_open_for_forget(stream_id, &operation_id);
            // The OPEN retry horizon: the owner has asserted this entry is
            // reclaimed and can never retry its message ID, so release the
            // canonical request and its retained reply instead of keeping a
            // tombstone for the session's lifetime.  The retired record below
            // is what refuses a late retry and absorbs a repeated
            // STREAM_FORGET, so the journal stays bounded by the streams the
            // session still holds rather than by the streams it has served.
            self.open_journal.release_matching(stream_id, &operation_id);
            self.collect_completed_fs_report(stream_id);
            self.streams.remove(&stream_id);
            self.pending_forgets.remove(&stream_id);
            // Reclamation is progress: exhaustion is a latency again.
            self.open_retention_exhausted_since = None;
            self.forgotten_stream_through = self.forgotten_stream_through.max(stream_id);
            self.retired_streams.insert(stream_id);
        }
        if had_ready {
            self.publish_status();
        }
        Ok(())
    }

    fn mark_pending_forget_barrier_complete(&mut self, key: &CarrierKey) -> bool {
        let mut matched = false;
        for pending in self.pending_forgets.values_mut() {
            if pending
                .barriers
                .transition(BarrierEvent::Complete(key))
                .is_ok()
            {
                matched = true;
            }
        }
        matched
    }

    fn has_pre_quiesce_forgets(&self) -> bool {
        self.pending_forgets
            .values()
            .any(|pending| !pending.defer_reclamation)
    }

    fn carrier_has_pending_forget_barrier(&self, key: &CarrierKey) -> bool {
        self.pending_forgets
            .values()
            .any(|pending| pending.carriers.contains(key) && !pending.barriers.completed(key))
    }

    fn handle_ping(&mut self, ping: Ping) -> Result<(), ClientError> {
        if ping.session_id != self.session.session_id || ping.epoch != self.session.epoch {
            return Err(ClientError::Protocol("PING context mismatch".to_owned()));
        }
        self.send_critical_control(
            ControlMessage::Pong(Pong::new(
                message_id(),
                ping.message_id,
                self.session.session_id.clone(),
                self.session.epoch,
                ping.nonce,
            )),
            None,
        )
    }

    async fn handle_carrier_event(&mut self, event: CarrierEvent) -> Result<(), ClientError> {
        match event {
            CarrierEvent::Message { key, message } => {
                self.handle_carrier_message(key, *message).await
            }
            CarrierEvent::ReaderClosed {
                key,
                peer_closed,
                silent,
            } => {
                if silent {
                    self.socket_receive_timeouts = self.socket_receive_timeouts.saturating_add(1);
                    self.publish_status();
                }
                self.remember_recovery_trigger(RecoveryTriggerClass::ReaderClosed, &key);
                self.mark_carrier_closed(&key, false, peer_closed).await
            }
            CarrierEvent::WriterClosed { key } => {
                self.remember_recovery_trigger(RecoveryTriggerClass::WriterClosed, &key);
                self.mark_carrier_closed(&key, true, false).await
            }
            CarrierEvent::WriterFailed { key, detail } => {
                self.remember_recovery_trigger(RecoveryTriggerClass::WriterFailed, &key);
                // Reader/writer tasks can race their terminal event with
                // replacement retirement.  Fence every physical identity
                // already owned by this actor; a late failure from a
                // retired carrier must never tear down the healthy session.
                let known_carrier = physical_key_is_tracked(
                    &key,
                    Some(&self.active.key),
                    self.candidate.as_ref().map(|candidate| &candidate.key),
                    self.retiring.as_ref().map(|retiring| &retiring.key),
                ) || self.pending_candidate.as_ref().is_some_and(|pending| {
                    pending.attempt.new_generation == key.generation
                        && pending.attempt.new_connection_id == key.connection_id
                }) || self.pending_candidate_close.as_ref().is_some_and(
                    |(attempt, _)| {
                        attempt.new_generation == key.generation
                            && attempt.new_connection_id == key.connection_id
                    },
                ) || self
                    .rotation
                    .status()
                    .attempt
                    .as_ref()
                    .is_some_and(|attempt| attempt_key_is_tracked(&key, attempt))
                    || self.completed_rotation.as_ref().is_some_and(|completed| {
                        self.now_ms() < completed.deadline_ms
                            && attempt_key_is_tracked(&key, &completed.attempt)
                    })
                    || self.closed_for_recovery.contains_key(&key.connection_id);
                self.mark_carrier_closed(&key, false, false).await?;
                if known_carrier {
                    return Ok(());
                }
                Err(ClientError::Transport {
                    scope: "data writer",
                    detail: detail.to_owned(),
                })
            }
            CarrierEvent::BarrierComplete { key } => self.handle_barrier_complete(&key),
            CarrierEvent::CandidateOpened {
                attempt,
                socket,
                local_addr,
            } => {
                if self
                    .pending_candidate
                    .as_ref()
                    .is_some_and(|pending| pending.attempt == attempt)
                {
                    let expired = self
                        .pending_candidate
                        .as_ref()
                        .is_some_and(|pending| self.now_ms() >= pending.deadline_ms);
                    let mut surplus = None;
                    if let Some(pending) = self.pending_candidate.as_mut() {
                        match pending
                            .state
                            .transition(CandidateEvent::SocketOpened(socket))
                        {
                            Ok(_) => pending.local_addr = local_addr,
                            // One dial delivers one socket.  A second one for
                            // the same attempt is never held beside the
                            // first: it is closed here.
                            Err(refused) => surplus = refused.socket,
                        }
                    }
                    if let Some(socket) = surplus {
                        let _ = close_unattached_socket(*socket, attempt.new_connection_id).await;
                    }
                    if expired {
                        return self.expire_pending_candidate().await;
                    }
                    self.maybe_install_candidate()?;
                    self.publish_status();
                    Ok(())
                } else {
                    // A timed-out attempt can finish its TLS handshake after
                    // the actor moved on. Drop the socket without allocating
                    // a new carrier or exposing its identity.
                    let _ = close_unattached_socket(*socket, attempt.new_connection_id).await;
                    Ok(())
                }
            }
            CarrierEvent::CandidateFailed {
                attempt,
                refused_before_upgrade,
            } => {
                if self
                    .pending_candidate
                    .as_ref()
                    .is_some_and(|pending| pending.attempt == attempt)
                {
                    let pending = self
                        .pending_candidate
                        .take()
                        .expect("candidate checked above");
                    let recovery_candidate = pending.recovery;
                    let (attempt, dial, socket) = pending.into_resources();
                    let connection_id = attempt.new_connection_id.clone();
                    let _ = tokio::time::timeout(M2_CLOSE_TIMEOUT, dial).await;
                    let had_socket = socket.is_some();
                    let evidence = if let Some(socket) = socket {
                        close_unattached_socket(*socket, connection_id.clone()).await
                    } else {
                        ClosureEvidence {
                            connection_id,
                            local_closed: true,
                            peer_closed: false,
                        }
                    };
                    if recovery_candidate {
                        return self.finish_recovery_candidate_loss(attempt, evidence).await;
                    }
                    // A socket in hand means a dial completed the upgrade,
                    // whatever the dial task reported afterwards.
                    let loss = if refused_before_upgrade && !had_socket {
                        CandidateLoss::RefusedBeforeUpgrade
                    } else {
                        CandidateLoss::DialFailed
                    };
                    self.defer_candidate_abort(attempt, evidence, loss)?;
                    return Ok(());
                }
                Ok(())
            }
        }
    }

    async fn handle_carrier_message(
        &mut self,
        key: CarrierKey,
        message: Message,
    ) -> Result<(), ClientError> {
        let is_active = self.active.key == key;
        let is_candidate = self
            .candidate
            .as_ref()
            .is_some_and(|carrier| carrier.key == key);
        if !is_active && !is_candidate {
            // The event belongs to a physically closed/stale carrier. Do not
            // let an old generation mutate stream state.
            return Ok(());
        }
        match message {
            Message::Binary(bytes) => {
                let recovery_candidate = is_candidate
                    && self.rotation.phase() == RotationPhase::Recovering
                    && self.recovery.is_some();
                if is_candidate
                    && self.rotation.phase() != RotationPhase::Active
                    && !recovery_candidate
                {
                    return Err(ClientError::Protocol(
                        "candidate emitted payload before ROTATE_COMMIT".to_owned(),
                    ));
                }
                let frame = Frame::decode(&bytes)
                    .map_err(|error| ClientError::Protocol(error.to_string()))?;
                if frame.epoch != self.session.epoch || frame.generation != key.generation {
                    return Err(ClientError::Protocol(
                        "data frame context does not match physical carrier".to_owned(),
                    ));
                }
                self.handle_frame(key, frame).await
            }
            // The WebSocket layer has already queued the Pong ("Who answers
            // the relay's WebSocket Ping", above).  Nothing is sent from here.
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => Ok(()),
            Message::Text(_) => Err(ClientError::Protocol(
                "text message on data socket".to_owned(),
            )),
            Message::Close(_) => {
                self.remember_recovery_trigger(RecoveryTriggerClass::ReaderClosed, &key);
                self.mark_carrier_closed(&key, false, true).await
            }
        }
    }

    async fn handle_frame(&mut self, key: CarrierKey, frame: Frame) -> Result<(), ClientError> {
        let stream_id = frame.stream_id;
        // Once terminal cursor evidence has started STREAM_FORGET cleanup,
        // late duplicate frames must not create fresh ACK/WINDOW debt or
        // application output behind the physical drain barriers.
        if self
            .pending_forgets
            .get(&stream_id)
            .is_some_and(|pending| !pending.proof.pending())
            || (stream_id <= self.forgotten_stream_through
                && !self.streams.contains_key(&stream_id))
        {
            return Ok(());
        }
        let acknowledge_frame = should_ack_incoming_frame(frame.kind);
        let payload_bytes = frame.payload.len();
        if payload_bytes > 0 {
            self.ensure_bulk_retained_capacity(payload_bytes)?;
        }
        let Some(stream) = self.streams.get_mut(&stream_id) else {
            return self.send_raw_reset(&key, stream_id, M2_RESET_PROTOCOL, 0);
        };
        let disposition = stream
            .sequence
            .receive_frame(Direction::RelayToConnector, &frame)
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        let received_cursor = stream
            .sequence
            .direction(Direction::RelayToConnector)
            .recv_contiguous();
        let ready = if disposition != tunnel_protocol::ReceiveDisposition::Duplicate {
            stream.sequence.ready_frames(Direction::RelayToConnector)
        } else {
            Vec::new()
        };
        let confirmed = stream.auth.confirmed();
        // An invalidated authorization can never be confirmed, so nothing
        // will ever drain this stream's buffered input: `dispatch_payload`
        // and `dispatch_fin` refuse an invalidated stream, and a later
        // confirmation is rejected for the same reason.  Buffering here would
        // therefore retain permanent adapter input debt on a stream the
        // connector has already reset, which the owner's STREAM_FORGET proof
        // then rejects as undrained.  The frames are still marked delivered
        // and acknowledged below, so the sequence evidence both sides compare
        // is unchanged.
        let invalidated = stream.auth.invalidated();
        // HTTP request bytes release receive credit only when the handler
        // side reads them (see `m2_http`), never on hand-off.
        let http_stream = stream.is_http();
        let mut peer_reset_reason = None;
        let mut reset_ready = false;
        let mut reset_delivered = false;
        // Sequence byte credit is cumulative.  Once a DATA frame has been
        // handed to the bounded adapter/pending queue, its payload no longer
        // occupies the sequence ready set and that exact number of bytes can
        // be returned to the peer's send window.  Count payload bytes here
        // rather than logical records: the sequence layer charges encoded
        // DATA payloads, including a length prefix or a fragmented record.
        let mut released_receive_bytes = 0usize;
        // What the relay's frames mean for a stream waiting on its terminal
        // frame after a refused refresh (`peer_close_awaited`).
        let mut awaited_close_fin = false;
        let mut awaited_close_record = false;
        if !confirmed {
            for ready_frame in &ready {
                let sequence = ready_frame.sequence;
                let payload = ready_frame.payload.clone();
                stream
                    .sequence
                    .mark_delivered(Direction::RelayToConnector, sequence)
                    .map_err(|error| ClientError::Protocol(error.to_string()))?;
                if ready_frame.kind == FrameKind::Reset {
                    peer_reset_reason = ready_frame.reset_reason().ok().flatten();
                }
                if ready_frame.kind == FrameKind::Data && !http_stream {
                    released_receive_bytes = released_receive_bytes
                        .checked_add(ready_frame.payload.len())
                        .ok_or_else(|| {
                            ClientError::Protocol("receive byte counter exhausted".to_owned())
                        })?;
                }
                match ready_frame.kind {
                    FrameKind::Data if invalidated => {
                        awaited_close_record |= stream.peer_close_awaited;
                    }
                    FrameKind::Data => {
                        if stream.pending_bytes.saturating_add(payload.len())
                            > self.config.limits.max_queue_bytes
                        {
                            // Retain the existing queue-limit terminal classification.
                            return self
                                .invalidate_stream(stream_id, M2_RESET_AUTH_EXPIRED)
                                .await;
                        }
                        stream.pending_bytes += payload.len();
                        stream.pending.push_back(BufferedInput::Data(payload));
                    }
                    FrameKind::Fin if invalidated => {
                        awaited_close_fin |= stream.peer_close_awaited;
                    }
                    FrameKind::Fin => stream.pending.push_back(BufferedInput::Fin),
                    FrameKind::Reset => {
                        stream.input.transition(InputEvent::Reset);
                        reset_ready = true;
                    }
                    FrameKind::Ack | FrameKind::WindowUpdate => {}
                }
            }
        } else {
            // Copy the bounded ready set before releasing the stream borrow;
            // dispatch can enqueue frames and therefore mutably borrow the
            // actor again.
            let ready = ready
                .into_iter()
                .map(|ready_frame| (ready_frame.sequence, ready_frame.kind, ready_frame.payload))
                .collect::<Vec<_>>();
            let _ = stream;
            for (sequence, kind, payload) in ready {
                if let Some(stream) = self.streams.get_mut(&stream_id) {
                    stream
                        .sequence
                        .mark_delivered(Direction::RelayToConnector, sequence)
                        .map_err(|error| ClientError::Protocol(error.to_string()))?;
                }
                if kind == FrameKind::Data && !http_stream {
                    released_receive_bytes = released_receive_bytes
                        .checked_add(payload.len())
                        .ok_or_else(|| {
                            ClientError::Protocol("receive byte counter exhausted".to_owned())
                        })?;
                }
                match kind {
                    FrameKind::Data => self.dispatch_payload(stream_id, payload).await?,
                    FrameKind::Fin => self.dispatch_fin(stream_id).await?,
                    FrameKind::Reset => {
                        if http_stream && payload.len() == 2 {
                            self.http_abort(
                                stream_id,
                                u16::from_be_bytes([payload[0], payload[1]]),
                            );
                        }
                        self.handle_peer_reset(stream_id).await?;
                        reset_delivered = true;
                    }
                    FrameKind::Ack | FrameKind::WindowUpdate => {}
                }
            }
        }
        if awaited_close_record {
            // A record the refused refresh withholds for good: a FIN would
            // report it as part of a completed exchange.
            self.reset_stream_awaiting_peer_close(stream_id).await?;
        } else if awaited_close_fin {
            self.finish_stream_closed_during_refresh(stream_id).await?;
        }
        if reset_ready
            && !reset_delivered
            && let Some(stream) = self.streams.get_mut(&stream_id)
        {
            stream.peer_close_awaited = false;
            // The relay reset the request direction before this stream's
            // authorization was confirmed.  Input buffered for that
            // confirmation is discarded with the reset: the relay may already
            // have reached the terminal state that lets it send STREAM_FORGET
            // as soon as this RESET is acknowledged, and its answer to the
            // outstanding challenge travels on the control socket, so it can
            // arrive after that FORGET or not at all.  Kept, the input would
            // be adapter input debt nothing drains, and the FORGET proof
            // would end the whole session with a protocol error (task rows
            // M6-C256, M6-C296).  The frames were marked delivered above, so
            // the sequence evidence both sides compare is unchanged.
            //
            // Whether a record went with it is remembered: the refusal of
            // that challenge may still be on the control socket, and what it
            // counts must not depend on which socket was read first.
            stream.peer_reset_discarded_record |= stream
                .pending
                .iter()
                .any(|input| matches!(input, BufferedInput::Data(_)));
            stream.pending.clear();
            stream.pending_bytes = 0;
        }
        if reset_ready && !reset_delivered {
            if http_stream {
                self.http_abort(stream_id, peer_reset_reason.unwrap_or(M2_RESET_PROTOCOL));
            }
            self.handle_peer_reset(stream_id).await?;
        }
        if http_stream && matches!(frame.kind, FrameKind::Ack | FrameKind::WindowUpdate) {
            self.retry_http_parked(stream_id).await?;
        }
        if acknowledge_frame {
            self.defer_ack(&key, stream_id, received_cursor)?;
            // The ACK of the relay's terminal is the last one this stream
            // needs, and the owner's STREAM_FORGET proof and this connector's
            // own FORGET validation both wait for it: send it now instead of
            // coalescing it until the 100 ms deadline tick.  Deferring it held
            // every finished echo's OPEN journal entry for up to a tick, which
            // capped one device near 128 entries per tick: about 565 echoes
            // per second, refused `RESOURCE_EXHAUSTED` beyond that (task row
            // M6-C159, M6-C149).  Feedback never overtakes this stream's own
            // retained output on the carrier, so while that FIFO holds frames
            // the ACK still waits for it.
            if matches!(frame.kind, FrameKind::Fin | FrameKind::Reset)
                && !has_pending_output_for_stream(&self.pending_outputs, stream_id)
            {
                self.flush_pending_carrier_controls_matching(&key, Some(stream_id))?;
            }
        }
        if released_receive_bytes > 0 {
            self.defer_window_update(&key, stream_id, released_receive_bytes)?;
        }
        self.maybe_send_drain_proof()?;
        // Recovery READY may arrive before the peer's retained replay.  A
        // contiguous replayed prefix is the event that makes the previously
        // pending sequence plan activatable; keep the episode bounded and
        // retry the pure reconciliation after each delivered DATA frame.
        if self.recovery.is_some() {
            self.maybe_finish_recovery().await?;
        }
        // A FORGET that arrived on control before this data frame's final
        // ACK had its barrier reset when that barrier completed first.  The
        // ACK is the missing evidence: queue the barrier now rather than on
        // the next 100 ms deadline tick, which otherwise holds every such
        // FORGET's journal entry that long and caps one device near 128
        // entries per tick (task row M6-C159, measured on hosted Linux).
        self.refresh_pending_forget_proofs()?;
        self.publish_status();
        Ok(())
    }

    async fn handle_peer_reset(&mut self, stream_id: u64) -> Result<(), ClientError> {
        let should_emit = self.streams.get_mut(&stream_id).is_some_and(|stream| {
            stream.input.transition(InputEvent::Reset);
            !stream.output.reset() && !stream.output.fin()
        });
        if should_emit {
            self.emit_or_defer(PendingOutput {
                stream_id,
                kind: FrameKind::Reset,
                payload: Vec::new(),
                reset_reason: Some(M2_RESET_PROTOCOL),
            })
            .await?;
        }
        Ok(())
    }

    fn carrier_for_key(&self, key: &CarrierKey) -> Option<&Carrier> {
        if self.active.key == *key {
            Some(&self.active)
        } else if self
            .candidate
            .as_ref()
            .is_some_and(|carrier| carrier.key == *key)
        {
            self.candidate.as_ref()
        } else {
            self.retiring.as_ref().filter(|carrier| carrier.key == *key)
        }
    }

    fn carrier_for_key_mut(&mut self, key: &CarrierKey) -> Option<&mut Carrier> {
        if self.active.key == *key {
            Some(&mut self.active)
        } else if self
            .candidate
            .as_ref()
            .is_some_and(|carrier| carrier.key == *key)
        {
            self.candidate.as_mut()
        } else {
            self.retiring.as_mut().filter(|carrier| carrier.key == *key)
        }
    }

    fn defer_ack(
        &mut self,
        key: &CarrierKey,
        stream_id: u64,
        acknowledged: u64,
    ) -> Result<(), ClientError> {
        let carrier = self
            .carrier_for_key_mut(key)
            .ok_or_else(|| ClientError::Protocol("stale data carrier".to_owned()))?;
        carrier
            .pending_controls
            .entry(stream_id)
            .or_default()
            .record_ack(acknowledged);
        Ok(())
    }

    fn defer_window_update(
        &mut self,
        key: &CarrierKey,
        stream_id: u64,
        released_bytes: usize,
    ) -> Result<(), ClientError> {
        if !self.streams.contains_key(&stream_id) {
            return Err(ClientError::Protocol(
                "window update for unknown stream".to_owned(),
            ));
        }
        let carrier = self
            .carrier_for_key_mut(key)
            .ok_or_else(|| ClientError::Protocol("stale data carrier".to_owned()))?;
        carrier
            .pending_controls
            .entry(stream_id)
            .or_default()
            .record_window(released_bytes)
    }

    /// Capture the absolute receive state that must survive a carrier
    /// replacement.  A window update may already have advanced the logical
    /// sequence state when it was accepted by the old writer queue, yet the
    /// writer can still fail before putting that frame on the socket.  The
    /// new carrier therefore receives the current cumulative ACK and credit
    /// again; both are monotonic and idempotent on the wire.
    fn snapshot_receive_controls(
        &self,
    ) -> Result<BTreeMap<u64, PendingCarrierControl>, ClientError> {
        let mut snapshot = BTreeMap::new();
        for (&stream_id, stream) in &self.streams {
            if self
                .pending_forgets
                .get(&stream_id)
                .is_some_and(|pending| !pending.proof.pending())
            {
                continue;
            }
            let direction = stream.sequence.direction(Direction::RelayToConnector);
            let mut control = PendingCarrierControl::default();
            if direction.recv_contiguous() > 0 {
                control.record_ack(direction.recv_contiguous());
            }
            if direction.receive_credit() > 0 {
                control.record_window_limit(direction.receive_credit());
            }
            for carrier in [
                Some(&self.active),
                self.candidate.as_ref(),
                self.retiring.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                let Some(pending) = carrier.pending_controls.get(&stream_id) else {
                    continue;
                };
                if let Some(acknowledged) = pending.acknowledged {
                    control.record_ack(acknowledged);
                }
                let released = u64::try_from(pending.released_window_bytes).map_err(|_| {
                    ClientError::Protocol("receive byte counter exhausted".to_owned())
                })?;
                let current = direction.receive_credit();
                let released_limit = current
                    .checked_add(released)
                    .ok_or_else(|| ClientError::Protocol("receive credit exhausted".to_owned()))?;
                if pending.window_limit.is_some() || released > 0 {
                    control.record_window_limit(
                        pending
                            .window_limit
                            .unwrap_or(released_limit)
                            .max(released_limit),
                    );
                }
            }
            if !control.is_empty() {
                snapshot.insert(stream_id, control);
            }
        }
        Ok(snapshot)
    }

    /// Make a recovery candidate the active carrier and return the carrier
    /// it replaces.  Receive credit and acknowledgements released while no
    /// data socket was live were recorded on the stand-in; they move to the
    /// successor here so the `reissue_active_receive_controls` that follows
    /// activation sends them, or the relay never learns of that credit (task
    /// row M4-50, the connector's half of M4-29).
    fn install_recovery_successor(&mut self, successor: Carrier) -> Result<Carrier, ClientError> {
        let mut old = std::mem::replace(&mut self.active, successor);
        for (stream_id, control) in std::mem::take(&mut old.pending_controls) {
            self.active
                .pending_controls
                .entry(stream_id)
                .or_default()
                .absorb(control)?;
        }
        Ok(old)
    }

    fn reissue_active_receive_controls(&mut self) -> Result<(), ClientError> {
        let snapshot = self.snapshot_receive_controls()?;
        let stream_ids = snapshot.keys().copied().collect::<Vec<_>>();
        for (stream_id, pending) in snapshot {
            let control = self.active.pending_controls.entry(stream_id).or_default();
            if let Some(acknowledged) = pending.acknowledged {
                control.record_ack(acknowledged);
            }
            if let Some(limit) = pending.window_limit {
                control.record_window_limit(limit);
            }
        }
        let active_key = self.active.key.clone();
        self.flush_pending_carrier_controls_for_key(&active_key)?;
        // Retiring debt is cleared per stream and per control kind.  A
        // bounded active queue may accept stream A's cumulative ACK while
        // retaining stream B's controls; waiting for the entire active map to
        // empty would replay A's relative window delta on every timer tick.
        for stream_id in stream_ids {
            let active_pending = self
                .active
                .pending_controls
                .get(&stream_id)
                .copied()
                .unwrap_or_default();
            if let Some(retiring) = self.retiring.as_mut()
                && let Some(control) = retiring.pending_controls.get_mut(&stream_id)
            {
                if active_pending.acknowledged.is_none() {
                    control.acknowledged = None;
                }
                if active_pending.released_window_bytes == 0
                    && active_pending.window_limit.is_none()
                {
                    control.released_window_bytes = 0;
                    control.window_limit = None;
                }
                let control_empty = control.is_empty();
                if control_empty {
                    retiring.pending_controls.remove(&stream_id);
                }
            }
        }
        Ok(())
    }

    fn flush_pending_carrier_controls(&mut self) -> Result<(), ClientError> {
        let mut keys = Vec::new();
        if let Some(retiring) = self.retiring.as_ref() {
            keys.push(retiring.key.clone());
        }
        keys.push(self.active.key.clone());
        if let Some(candidate) = self.candidate.as_ref() {
            keys.push(candidate.key.clone());
        }
        for key in keys {
            self.flush_pending_carrier_controls_for_key(&key)?;
        }
        Ok(())
    }

    fn flush_pending_carrier_controls_for_key(
        &mut self,
        key: &CarrierKey,
    ) -> Result<(), ClientError> {
        self.flush_pending_carrier_controls_matching(key, None)
    }

    /// Flush `key`'s deferred ACK/WINDOW_UPDATE debt, for one stream when
    /// `only` names it.
    fn flush_pending_carrier_controls_matching(
        &mut self,
        key: &CarrierKey,
        only: Option<u64>,
    ) -> Result<(), ClientError> {
        // The recovery stand-in has no socket: its sender is closed by
        // construction, so flushing to it is not a transport failure but a
        // category error, and treating the refusal as fatal ended a healthy
        // session whenever a consumer read released credit mid-recovery (task
        // row M4-50, measured on hosted x86_64 Linux). Its debts wait on it and
        // move to the successor when recovery activates.
        if is_recovery_placeholder(key) {
            return Ok(());
        }
        let stream_ids = self
            .carrier_for_key(key)
            .map(|carrier| {
                carrier
                    .pending_controls
                    .keys()
                    .copied()
                    .filter(|stream_id| only.is_none_or(|only| only == *stream_id))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        for stream_id in stream_ids {
            let Some(pending) = self
                .carrier_for_key(key)
                .and_then(|carrier| carrier.pending_controls.get(&stream_id).copied())
            else {
                continue;
            };
            if !self.streams.contains_key(&stream_id) {
                if let Some(carrier) = self.carrier_for_key_mut(key) {
                    carrier.pending_controls.remove(&stream_id);
                }
                continue;
            }

            if let Some(acknowledged) = pending.acknowledged {
                let frame = Frame::ack(self.session.epoch, key.generation, stream_id, acknowledged);
                let encoded = frame
                    .encode()
                    .map_err(|error| ClientError::Protocol(error.to_string()))?;
                match self.queue_reserved_carrier_bytes(key, encoded) {
                    Ok(()) => {
                        if let Some(carrier) = self.carrier_for_key_mut(key)
                            && let Some(control) = carrier.pending_controls.get_mut(&stream_id)
                            && control.acknowledged == Some(acknowledged)
                        {
                            control.acknowledged = None;
                        }
                    }
                    Err(ClientError::QueueLimit) => continue,
                    Err(error) => return Err(error),
                }
            }

            if pending.released_window_bytes > 0 || pending.window_limit.is_some() {
                let released_bytes =
                    u64::try_from(pending.released_window_bytes).map_err(|_| {
                        ClientError::Protocol("receive byte counter exhausted".to_owned())
                    })?;
                let current_credit = self
                    .streams
                    .get(&stream_id)
                    .ok_or_else(|| {
                        ClientError::Protocol("window update for unknown stream".to_owned())
                    })?
                    .sequence
                    .direction(Direction::RelayToConnector)
                    .receive_credit();
                let released_limit = current_credit
                    .checked_add(released_bytes)
                    .ok_or_else(|| ClientError::Protocol("receive credit exhausted".to_owned()))?;
                let limit = pending
                    .window_limit
                    .unwrap_or(current_credit)
                    .max(released_limit);
                let frame =
                    Frame::window_update(self.session.epoch, key.generation, stream_id, limit);
                let encoded = frame
                    .encode()
                    .map_err(|error| ClientError::Protocol(error.to_string()))?;
                let encoded_len = encoded.len();
                let (permit, budget) = match self.reserve_carrier_frame(key, encoded_len, false) {
                    Ok(reservation) => reservation,
                    Err(ClientError::QueueLimit) => continue,
                    Err(error) => return Err(error),
                };
                {
                    let Some(stream) = self.streams.get_mut(&stream_id) else {
                        budget.release(encoded_len);
                        drop(permit);
                        return Err(ClientError::Protocol(
                            "window update for unknown stream".to_owned(),
                        ));
                    };
                    if let Err(error) = stream
                        .sequence
                        .send_frame(Direction::ConnectorToRelay, &frame)
                    {
                        budget.release(encoded_len);
                        drop(permit);
                        return Err(ClientError::Protocol(error.to_string()));
                    }
                }
                permit.send(CarrierCommand::Frame(QueuedCarrierFrame {
                    bytes: encoded,
                    bytes_len: encoded_len,
                    budget,
                }));
                if let Some(carrier) = self.carrier_for_key_mut(key)
                    && let Some(control) = carrier.pending_controls.get_mut(&stream_id)
                    && control.released_window_bytes == pending.released_window_bytes
                {
                    control.released_window_bytes = 0;
                    if control.window_limit == pending.window_limit {
                        control.window_limit = None;
                    }
                }
            }

            if let Some(carrier) = self.carrier_for_key_mut(key)
                && carrier
                    .pending_controls
                    .get(&stream_id)
                    .is_some_and(|control| control.is_empty())
            {
                carrier.pending_controls.remove(&stream_id);
            }
        }
        Ok(())
    }

    fn send_raw_reset(
        &self,
        key: &CarrierKey,
        stream_id: u64,
        reason: u16,
        ack: u64,
    ) -> Result<(), ClientError> {
        let frame = Frame::reset(
            self.session.epoch,
            key.generation,
            stream_id.max(1),
            1,
            ack,
            reason,
        );
        let encoded = frame
            .encode()
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        self.queue_reserved_carrier_bytes(key, encoded)
    }

    fn queue_carrier_bytes(&self, key: &CarrierKey, bytes: Vec<u8>) -> Result<(), ClientError> {
        self.send_reserved_carrier_bytes(key, bytes, true)
    }

    fn queue_reserved_carrier_bytes(
        &self,
        key: &CarrierKey,
        bytes: Vec<u8>,
    ) -> Result<(), ClientError> {
        self.send_reserved_carrier_bytes(key, bytes, false)
    }

    fn reserve_carrier_frame(
        &self,
        key: &CarrierKey,
        bytes_len: usize,
        preserve_reserved_slots: bool,
    ) -> Result<(mpsc::OwnedPermit<CarrierCommand>, Arc<QueueBudget>), ClientError> {
        let carrier = self
            .carrier_for_key(key)
            .ok_or_else(|| ClientError::Protocol("stale data carrier".to_owned()))?;
        if preserve_reserved_slots && carrier.tx.capacity() <= M2_CARRIER_RESERVED_FRAMES {
            return Err(ClientError::QueueLimit);
        }
        let permit = carrier
            .tx
            .clone()
            .try_reserve_owned()
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => ClientError::QueueLimit,
                mpsc::error::TrySendError::Closed(_) => ClientError::Transport {
                    scope: "data writer",
                    detail: "data writer stopped".to_owned(),
                },
            })?;
        if let Err(error) = self.reserve_carrier_budget(bytes_len, preserve_reserved_slots) {
            drop(permit);
            return Err(error);
        }
        Ok((permit, self.data_budget.clone()))
    }

    fn reserve_carrier_budget(
        &self,
        bytes_len: usize,
        preserve_critical_bytes: bool,
    ) -> Result<(), ClientError> {
        let reserved = if preserve_critical_bytes {
            critical_reserved_bytes(self.data_budget.maximum)
        } else {
            0
        };
        let maximum = self.data_budget.maximum.saturating_sub(reserved);
        if bytes_len > maximum {
            return Err(ClientError::QueueLimit);
        }
        let mut current = self.data_budget.bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(bytes_len) else {
                return Err(ClientError::QueueLimit);
            };
            if next > maximum {
                return Err(ClientError::QueueLimit);
            }
            match self.data_budget.bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(observed) => current = observed,
            }
        }
    }

    fn send_reserved_carrier_bytes(
        &self,
        key: &CarrierKey,
        bytes: Vec<u8>,
        preserve_reserved_slots: bool,
    ) -> Result<(), ClientError> {
        let bytes_len = bytes.len();
        let (permit, budget) =
            self.reserve_carrier_frame(key, bytes_len, preserve_reserved_slots)?;
        let item = QueuedCarrierFrame {
            bytes,
            bytes_len,
            budget,
        };
        permit.send(CarrierCommand::Frame(item));
        Ok(())
    }

    async fn dispatch_payload(
        &mut self,
        stream_id: u64,
        payload: Vec<u8>,
    ) -> Result<(), ClientError> {
        let Some(stream) = self.streams.get(&stream_id) else {
            return Ok(());
        };
        if !stream.auth.confirmed()
            || stream.auth.invalidated()
            || stream.input.fin()
            || stream.input.reset()
        {
            return Ok(());
        }
        let deadline = stream.auth.deadline.min(stream.auth.operation_deadline);
        let streaming = stream.is_streaming();
        let http = stream.is_http();
        if deadline.expired() {
            return self.expire_stream(stream_id).await;
        }
        #[cfg(test)]
        tests::c240_actor_loop::dispatch(stream_id);
        if http {
            self.http_dispatch_payload(stream_id, payload);
            Ok(())
        } else if streaming {
            self.dispatch_stream_records(stream_id, payload).await
        } else {
            let canary = self
                .streams
                .get(&stream_id)
                .and_then(|stream| stream.export.device_canary.clone())
                .unwrap_or_default();
            let mut output = Vec::with_capacity(canary.len().saturating_add(payload.len()));
            output.extend_from_slice(canary.as_bytes());
            output.extend_from_slice(&payload);
            self.emit_payload(stream_id, output).await
        }
    }

    async fn dispatch_stream_records(
        &mut self,
        stream_id: u64,
        payload: Vec<u8>,
    ) -> Result<(), ClientError> {
        if !payload.is_empty() {
            self.ensure_bulk_retained_capacity(payload.len())?;
        }
        let responses = {
            let Some(stream) = self.streams.get_mut(&stream_id) else {
                return Ok(());
            };
            let canary = stream.export.device_canary.clone().unwrap_or_default();
            parse_echo_records(
                &mut stream.record_buffer,
                &mut stream.record_expected,
                &canary,
                &payload,
            )
        };
        let Ok(responses) = responses else {
            if let Some(stream) = self.streams.get_mut(&stream_id) {
                stream.record_buffer.clear();
                stream.record_expected = None;
            }
            self.end_authorization_at_own_reset(stream_id);
            return self
                .emit_or_defer(PendingOutput {
                    stream_id,
                    kind: FrameKind::Reset,
                    payload: Vec::new(),
                    reset_reason: Some(M2_RESET_RECORD_LIMIT),
                })
                .await;
        };
        for response in responses {
            self.emit_payload(stream_id, response).await?;
        }
        Ok(())
    }

    /// End a stream's authorization because this connector is about to
    /// reset the stream for a reason of its own -- a record over the limit,
    /// a request truncated inside a record, a failed HTTP handler, an owner
    /// CANCEL for an HTTP or filesystem exchange that is not settled.
    ///
    /// Such a stream has nothing left to authorize: its outcome is the RESET
    /// and nothing more is dispatched.  Left current, it was re-challenged
    /// by the next refresh pass and the relay's remaining frames were
    /// buffered behind that challenge; what the stream then counted depended
    /// on which arrived first, the relay's `stream closed` answer (an
    /// authorization lapse) or the owner's STREAM_FORGET (none) (task row
    /// E1-31, review).  Invalidated here, uncounted, it is never
    /// re-challenged, the relay's later frames are acknowledged and dropped
    /// as for any invalidated stream, an answer to a challenge already in
    /// flight changes nothing, and input already buffered behind such a
    /// challenge is dropped with it.
    ///
    /// A RESET that answers the relay's own RESET does not come through
    /// here: whether that one is a lapse is decided by the rule in
    /// `stream_closed_refusal_lost_nothing`.
    fn end_authorization_at_own_reset(&mut self, stream_id: u64) {
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            // An already invalidated authorization stays invalidated.
            let _ = stream.auth.transition(AuthEvent::Invalidate);
            // A filesystem provider reads this before every host call: it
            // must see the authorization end where the runtime ends it.
            if let Some(authority) = stream.fs_authority.as_ref() {
                authority.invalidate();
            }
            stream.peer_close_awaited = false;
            stream.pending.clear();
            stream.pending_bytes = 0;
        }
    }

    async fn dispatch_fin(&mut self, stream_id: u64) -> Result<(), ClientError> {
        let Some(stream) = self.streams.get(&stream_id) else {
            return Ok(());
        };
        let (blocked, incomplete_record) = (
            stream.auth.invalidated()
                || !stream.auth.confirmed()
                || stream.input.fin()
                || stream.output.fin()
                || stream.output.reset(),
            stream.is_streaming()
                && (stream.record_expected.is_some() || !stream.record_buffer.is_empty()),
        );
        // An HTTP response may finish before the upload does, so only the
        // request direction's own terminal state blocks its FIN.
        let http_blocked = stream.auth.invalidated()
            || !stream.auth.confirmed()
            || stream.input.fin()
            || stream.output.reset();
        if stream.is_http() {
            if http_blocked {
                return Ok(());
            }
            // The request FIN half-closes only the request direction.
            self.http_dispatch_fin(stream_id);
            return Ok(());
        }
        if blocked {
            return Ok(());
        }
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            stream.input.transition(InputEvent::Fin);
        }
        if incomplete_record {
            self.end_authorization_at_own_reset(stream_id);
            return self
                .emit_or_defer(PendingOutput {
                    stream_id,
                    kind: FrameKind::Reset,
                    payload: Vec::new(),
                    reset_reason: Some(M2_RESET_RECORD_LIMIT),
                })
                .await;
        }
        self.emit_or_defer(PendingOutput {
            stream_id,
            kind: FrameKind::Fin,
            payload: Vec::new(),
            reset_reason: None,
        })
        .await
    }

    async fn emit_payload(&mut self, stream_id: u64, output: Vec<u8>) -> Result<(), ClientError> {
        if output.is_empty() {
            return Ok(());
        }
        if output.len() > M2_MAX_STREAM_RESPONSE_BYTES
            && self
                .streams
                .get(&stream_id)
                .is_some_and(M2Stream::is_streaming)
        {
            return Err(ClientError::Protocol(
                "echo record output exceeded bound".to_owned(),
            ));
        }
        for chunk in output.chunks(MAX_PAYLOAD_LEN) {
            self.emit_or_defer(PendingOutput {
                stream_id,
                kind: FrameKind::Data,
                payload: chunk.to_vec(),
                reset_reason: None,
            })
            .await?;
        }
        Ok(())
    }

    async fn emit_or_defer(&mut self, output: PendingOutput) -> Result<(), ClientError> {
        if self
            .pending_forgets
            .get(&output.stream_id)
            .is_some_and(|pending| !pending.proof.pending())
        {
            return Ok(());
        }
        let is_reset = output.kind == FrameKind::Reset;
        let stream_terminal = self
            .streams
            .get(&output.stream_id)
            .is_none_or(|stream| output_blocked(stream, output.kind));
        if stream_terminal {
            return Ok(());
        }
        if is_reset {
            let Some(stream) = self.streams.get_mut(&output.stream_id) else {
                return Ok(());
            };
            if !queue_reset_once(stream) {
                return Ok(());
            }
            // A RESET ends record reassembly.  Every RESET of a known stream
            // is queued here, and each caller has already closed dispatch --
            // the input is reset or the authorization invalidated -- so
            // nothing refills the buffer.  Freed here, a partial record (up
            // to one maximum-size record) is not held until the owner's
            // STREAM_FORGET, which refuses a stream that still holds one
            // (task row E1-31).
            stream.record_buffer.clear();
            stream.record_expected = None;
        }
        // A same-stream output already retained for the carrier must be sent
        // first.  Keeping the new output deferred preserves sequence order;
        // otherwise a newly available carrier slot could let FIN/RESET or a
        // later DATA overtake the retained prefix.
        if has_pending_output_for_stream(&self.pending_outputs, output.stream_id) {
            return self.defer_pending_output(output);
        }
        if self.admission.writes_frozen() {
            return self.defer_pending_output(output);
        }
        match self.emit_output_now(&output) {
            Ok(()) => Ok(()),
            Err(ClientError::QueueLimit) => self.defer_pending_output(output),
            Err(error) => {
                if is_reset && let Some(stream) = self.streams.get_mut(&output.stream_id) {
                    let _ = stream.output.transition(OutputEvent::ResetUnqueued);
                }
                Err(error)
            }
        }
    }

    fn defer_pending_output(&mut self, output: PendingOutput) -> Result<(), ClientError> {
        if self.pending_outputs.len() >= self.config.limits.max_queue_frames.max(1) {
            if output.kind == FrameKind::Reset
                && let Some(stream) = self.streams.get_mut(&output.stream_id)
            {
                let _ = stream.output.transition(OutputEvent::ResetUnqueued);
            }
            return Err(ClientError::QueueLimit);
        }
        let bytes = output.payload.len();
        let critical = matches!(
            output.kind,
            FrameKind::Ack | FrameKind::WindowUpdate | FrameKind::Fin | FrameKind::Reset
        );
        if let Err(error) = self.ensure_retained_capacity_with_reserve(bytes, !critical) {
            if output.kind == FrameKind::Reset
                && let Some(stream) = self.streams.get_mut(&output.stream_id)
            {
                let _ = stream.output.transition(OutputEvent::ResetUnqueued);
            }
            return Err(error);
        }
        self.pending_output_bytes = self.pending_output_bytes.saturating_add(bytes);
        self.pending_outputs.push_back(output);
        self.publish_status();
        Ok(())
    }

    fn emit_output_now(&mut self, output: &PendingOutput) -> Result<(), ClientError> {
        let critical = matches!(
            output.kind,
            FrameKind::Ack | FrameKind::WindowUpdate | FrameKind::Fin | FrameKind::Reset
        );
        self.ensure_retained_capacity_with_reserve(output.payload.len(), !critical)?;
        let (generation, key) = {
            let key = self.active.key.clone();
            (key.generation, key)
        };
        let frame = {
            let Some(stream) = self.streams.get(&output.stream_id) else {
                return Ok(());
            };
            if output_blocked(stream, output.kind) {
                return Ok(());
            }
            if output.kind == FrameKind::Reset && !stream.output.reset_queued() {
                // Every RESET reaches this function through emit_or_defer,
                // which marks it before either immediate send or deferral.
                // A missing marker means a stale/internal duplicate and is
                // therefore suppressed rather than allocating a sequence.
                return Ok(());
            }
            let direction = Direction::ConnectorToRelay;
            let sequence = match output.kind {
                FrameKind::Ack | FrameKind::WindowUpdate => 0,
                FrameKind::Data | FrameKind::Fin | FrameKind::Reset => stream
                    .sequence
                    .direction(direction)
                    .last_emitted()
                    .checked_add(1)
                    .ok_or_else(|| {
                        ClientError::Protocol("outbound sequence exhausted".to_owned())
                    })?,
            };
            let ack = stream
                .sequence
                .direction(Direction::RelayToConnector)
                .recv_contiguous();
            match output.kind {
                FrameKind::Data => Frame::data(
                    self.session.epoch,
                    generation,
                    output.stream_id,
                    sequence,
                    ack,
                    output.payload.clone(),
                ),
                FrameKind::Fin => Frame::fin(
                    self.session.epoch,
                    generation,
                    output.stream_id,
                    sequence,
                    ack,
                ),
                FrameKind::Reset => Frame::reset(
                    self.session.epoch,
                    generation,
                    output.stream_id,
                    sequence,
                    ack,
                    output.reset_reason.unwrap_or(M2_RESET_PROTOCOL),
                ),
                FrameKind::Ack => Frame::ack(self.session.epoch, generation, output.stream_id, ack),
                FrameKind::WindowUpdate => {
                    Frame::window_update(self.session.epoch, generation, output.stream_id, 0)
                }
            }
        };
        let encoded = frame
            .encode()
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        self.ensure_retained_capacity_with_reserve(encoded.len(), !critical)?;
        let (permit, budget) = self.reserve_carrier_frame(&key, encoded.len(), !critical)?;
        {
            let Some(stream) = self.streams.get_mut(&output.stream_id) else {
                budget.release(encoded.len());
                drop(permit);
                return Ok(());
            };
            if let Err(error) = stream
                .sequence
                .send_frame(Direction::ConnectorToRelay, &frame)
            {
                budget.release(encoded.len());
                drop(permit);
                return Err(ClientError::Protocol(error.to_string()));
            }
            // `output_blocked` and the queued-RESET check above admitted
            // this terminal from the same state, so the transition is legal.
            let sequenced = match output.kind {
                FrameKind::Fin => stream.output.transition(OutputEvent::FinSequenced),
                FrameKind::Reset => stream.output.transition(OutputEvent::ResetSequenced),
                FrameKind::Data | FrameKind::Ack | FrameKind::WindowUpdate => Ok(()),
            };
            debug_assert!(sequenced.is_ok(), "{sequenced:?}");
        }
        let encoded_len = encoded.len();
        permit.send(CarrierCommand::Frame(QueuedCarrierFrame {
            bytes: encoded,
            bytes_len: encoded_len,
            budget,
        }));
        self.publish_status();
        Ok(())
    }

    async fn handle_rotate_prepare(&mut self, prepare: RotatePrepare) -> Result<(), ClientError> {
        if prepare.attempt.session_id != self.session.session_id
            || prepare.attempt.epoch != self.session.epoch
            || prepare.attempt.owner_id != self.owner_id
            || prepare.attempt.old_generation != self.rotation.active_generation()
            || prepare.attempt.old_connection_id != self.rotation.active_connection_id()
        {
            return Err(ClientError::Protocol(
                "ROTATE_PREPARE identity mismatch".to_owned(),
            ));
        }
        if let Some(pending) = self.pending_candidate.as_ref() {
            if pending.attempt == prepare.attempt {
                return Ok(());
            }
            return Err(ClientError::Protocol(
                "ROTATE_PREPARE changed while a candidate is pending".to_owned(),
            ));
        }
        let now = self.now_ms();
        let (recovery, candidate_deadline_ms) = match &prepare.attachment_purpose {
            DataAttachmentPurpose::RotationCandidate => {
                if self.recovery.is_some() || self.rotation.phase() != RotationPhase::Active {
                    return Err(ClientError::Protocol(
                        "ordinary ROTATE_PREPARE during retained recovery".to_owned(),
                    ));
                }
                let deadline_cap = self
                    .rotation_deadline_cap(now, prepare.remaining_ms)
                    .ok_or_else(|| {
                        ClientError::Protocol("rotation prepare deadline overflow".to_owned())
                    })?;
                let prepare_result = self
                    .rotation
                    .prepare_with_deadline_cap(prepare.attempt.clone(), now, deadline_cap)
                    .map_err(|error| {
                        ClientError::Protocol(format!("rotation prepare rejected: {error}"))
                    })?;
                if matches!(
                    prepare_result,
                    tunnel_protocol::rotation::PrepareResult::Coalesced
                ) {
                    return Ok(());
                }
                (false, deadline_cap)
            }
            DataAttachmentPurpose::Recovery {
                episode_id,
                attempt_no,
                closure_digest,
            } => {
                let Some(recovery) = self.recovery.as_ref() else {
                    return Err(ClientError::Protocol(
                        "recovery attachment without RECOVERY_BEGIN".to_owned(),
                    ));
                };
                let candidate_deadline =
                    bounded_candidate_deadline(now, prepare.remaining_ms, recovery.deadline_ms)?;
                if recovery.begin.attempt != prepare.attempt
                    || recovery.begin.episode_id != *episode_id
                    || recovery.begin.attempt_no != *attempt_no
                    || recovery.progress.combined_digest() != Some(closure_digest.as_str())
                    || prepare.reply_to != recovery.local_closed.message_id
                    || now >= candidate_deadline
                {
                    return Err(ClientError::Protocol(
                        "recovery attachment binding mismatch".to_owned(),
                    ));
                }
                self.rotation
                    .reserve_recovery_socket(now)
                    .map_err(|error| {
                        ClientError::Protocol(format!(
                            "recovery candidate reservation rejected: {error}"
                        ))
                    })?;
                if let Some(recovery) = self.recovery.as_mut() {
                    recovery
                        .progress
                        .transition(RecoveryEvent::Prepared {
                            prepare_message_id: prepare.message_id.clone(),
                        })
                        .map_err(|illegal| ClientError::Protocol(illegal.detail()))?;
                    recovery.attempt_deadline_ms = Some(candidate_deadline);
                }
                (true, candidate_deadline)
            }
        };
        let pending_attempt = prepare.attempt.clone();
        let pending_prepare_message_id = prepare.message_id.clone();
        self.rotation_prepare_message_id = Some(prepare.message_id.clone());
        self.phase_ids.clear();
        self.peer_fence = None;
        self.peer_fence_message_id = None;
        self.local_fence = None;
        self.sent_drain_proof = false;
        let config = self.config.clone();
        let attempt = prepare.attempt;
        let ticket = prepare.attachment_ticket;
        let event_tx = self.events.clone();
        let cancellation = self.cancellation.clone();
        // A rotation candidate is dialled and redialled no later than this
        // connector's own candidate handshake deadline.  The PREPARE's
        // `remaining_ms` is the overlap budget, which is longer: past the
        // handshake deadline both endpoints have moved the attempt to
        // `Aborting`, so a dial still running then could only open a socket
        // nothing will use (task row E1-34; measured in
        // `verify-m7-trust-expiry`, where a redial was still pending 150 ms
        // after the connector's handshake deadline had frozen admission).
        // A recovery candidate has no handshake phase and keeps its own
        // deadline.
        let dial_deadline_ms = if recovery {
            candidate_deadline_ms
        } else {
            self.rotation
                .handshake_deadline_ms()
                .map_or(candidate_deadline_ms, |handshake| {
                    handshake.min(candidate_deadline_ms)
                })
        };
        let dial_timeout = Duration::from_millis(dial_deadline_ms.saturating_sub(now).max(1));
        #[cfg(test)]
        tests::c240_actor_loop::dial_budget(dial_timeout);
        let dial = tokio::spawn(async move {
            // M6-06: `candidate-dial` withholds the candidate in a
            // `test-hooks` build, pinning `preparing` until the owner aborts.
            if crate::rotation_hooks::holds("candidate-dial") {
                cancellation.cancelled().await;
                return;
            }
            let tls = match crate::device_transport::DeviceTransport::from_config(&config) {
                Ok(tls) => tls,
                Err(_) => {
                    let _ = send_carrier_event(
                        &event_tx,
                        ActorEvent::Data(CarrierEvent::CandidateFailed {
                            attempt,
                            refused_before_upgrade: false,
                        }),
                        &cancellation,
                    )
                    .await;
                    return;
                }
            };
            let control_url = match Url::parse(&config.relay_url) {
                Ok(url) => url,
                Err(_) => {
                    let _ = send_carrier_event(
                        &event_tx,
                        ActorEvent::Data(CarrierEvent::CandidateFailed {
                            attempt,
                            refused_before_upgrade: false,
                        }),
                        &cancellation,
                    )
                    .await;
                    return;
                }
            };
            let data_url = data_url_for(&control_url);
            // E1-34: a `429` or `503` answer to the upgrade itself is not
            // the loss of a candidate.  It is redialled with the same ticket
            // inside the sooner of this attempt's deadline and the ticket's
            // lifetime; see `candidate_redial`.  Every path that supersedes
            // the attempt aborts and joins this task first.
            let socket = candidate_redial::dial_outcome(
                || async {
                    let mut refusal = None;
                    super::open_socket_noting_refusal(
                        &data_url,
                        tls.clone(),
                        Some(&ticket),
                        super::DATA_SUBPROTOCOL,
                        MAX_FRAME_LEN,
                        &cancellation,
                        &mut refusal,
                    )
                    .await
                    .map_err(|_| refusal)
                },
                dial_timeout,
                &cancellation,
                crate::supervisor::jitter_random,
            )
            .await;
            let event = match socket {
                Ok(socket) => {
                    let local_addr = super::socket_local_addr(&socket);
                    CarrierEvent::CandidateOpened {
                        attempt,
                        socket: Box::new(socket),
                        local_addr,
                    }
                }
                Err(failure) => CarrierEvent::CandidateFailed {
                    attempt,
                    refused_before_upgrade: failure
                        == candidate_redial::DialFailure::RefusedBeforeUpgrade,
                },
            };
            let _ = send_carrier_event(&event_tx, ActorEvent::Data(event), &cancellation).await;
        });
        // Nothing above awaits, so the dial task cannot have delivered its
        // event before the candidate that owns it exists.
        self.pending_candidate = Some(PendingCandidate {
            attempt: pending_attempt,
            prepare_message_id: pending_prepare_message_id,
            recovery,
            deadline_ms: candidate_deadline_ms,
            local_addr: None,
            dial,
            state: CandidateState::dialing(),
        });
        self.publish_status();
        Ok(())
    }

    async fn handle_candidate_ready(&mut self, ready: DataReady) -> Result<(), ClientError> {
        if self
            .pending_candidate
            .as_ref()
            .is_some_and(|pending| self.now_ms() >= pending.deadline_ms)
        {
            self.expire_pending_candidate().await?;
            return Ok(());
        }
        let Some(pending) = self.pending_candidate.as_mut() else {
            // A recovery candidate can attach at the relay and then be lost
            // before its handshake response reaches this connector.  The
            // relay's DATA_READY for that exact released candidate is then
            // late, not foreign: it names a carrier this episode already
            // closed, so it is ignored and the retry proceeds.  Any other
            // readiness without a pending candidate remains a protocol
            // violation; the initial DATA_READY is consumed before the actor
            // starts and a stale readiness must not attach an untracked
            // socket.
            if self.is_released_recovery_candidate_ready(&ready) {
                return Ok(());
            }
            if self.is_closed_rotation_candidate_ready(&ready) {
                // Counted, so that a relay which attached a candidate this
                // connector had already given up is visible in the status
                // without a payload or a log line (task row E1-63, item 5).
                self.late_candidate_readiness_ignored =
                    self.late_candidate_readiness_ignored.saturating_add(1);
                self.publish_status();
                return Ok(());
            }
            return Err(ClientError::Protocol("unexpected DATA_READY".to_owned()));
        };
        ready
            .validate_context(
                &self.session.session_id,
                self.session.epoch,
                pending.attempt.new_generation,
                &pending.attempt.new_connection_id,
            )
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        if ready.reply_to != pending.prepare_message_id {
            return Err(ClientError::Protocol(
                "candidate DATA_READY reply_to mismatch".to_owned(),
            ));
        }
        // A repeated DATA_READY for the same candidate changes nothing.
        let _ = pending.state.transition(CandidateEvent::ReadyAcked);
        self.maybe_install_candidate()
    }

    fn maybe_install_candidate(&mut self) -> Result<(), ClientError> {
        let Some(pending) = self.pending_candidate.as_mut() else {
            return Ok(());
        };
        // Install precondition: the socket opened, the relay acknowledged it
        // with DATA_READY, and no candidate carrier is installed already.
        if !pending.state.is_installable() || self.candidate.is_some() {
            return Ok(());
        }
        let attempt = pending.attempt.clone();
        let recovery = pending.recovery;
        let socket = pending
            .state
            .transition(CandidateEvent::Install)
            .ok()
            .flatten()
            .ok_or_else(|| ClientError::Protocol("candidate socket disappeared".to_owned()))?;
        let local_addr = super::socket_local_addr(&socket);
        if !recovery {
            self.rotation
                .candidate_ready(&attempt, self.now_ms())
                .map_err(|error| {
                    ClientError::Protocol(format!("candidate readiness rejected: {error}"))
                })?;
        } else if self.rotation.phase() != RotationPhase::Recovering {
            return Err(ClientError::Protocol(
                "recovery candidate installed outside recovery phase".to_owned(),
            ));
        }
        let (sink, stream) = (*socket).split();
        let carrier = spawn_carrier(
            CarrierKey::new(attempt.new_generation, attempt.new_connection_id.clone()),
            sink,
            stream,
            self.data_budget.clone(),
            self.events.clone(),
            self.cancellation.clone(),
            local_addr,
        );
        self.candidate = Some(carrier);
        if recovery {
            // The candidate carrier is now installed.  Re-drive any recovery
            // snapshot work that deferred while control RESUME was ahead of
            // this data socket, then flush the snapshot replies it was
            // waiting to back with a real carrier.
            self.maybe_prepare_recovery_plans(true)?;
            self.send_recovery_snapshot_replies()?;
        } else {
            self.apply_pending_quiesce()?;
        }
        self.publish_status();
        Ok(())
    }

    fn handle_rotate_quiesce(&mut self, quiesce: RotateQuiesce) -> Result<(), ClientError> {
        if self.rotation_prepare_message_id.as_deref() != Some(quiesce.reply_to.as_str()) {
            return Err(ClientError::Protocol(
                "ROTATE_QUIESCE reply correlation mismatch".to_owned(),
            ));
        }
        if let Some(existing) = self.quiesce.pending() {
            if existing.message_id != quiesce.message_id {
                return Err(ClientError::Protocol(
                    "ROTATE_QUIESCE semantic duplicate changed message ID".to_owned(),
                ));
            }
            if existing.attempt != quiesce.attempt {
                return Err(ClientError::Protocol(
                    "ROTATE_QUIESCE attempt changed while a barrier is pending".to_owned(),
                ));
            }
            return Ok(());
        }
        if self.rotation.phase() != RotationPhase::Preparing {
            return Err(ClientError::Protocol(
                "ROTATE_QUIESCE in the wrong phase".to_owned(),
            ));
        }
        let pending_attempt_matches = self
            .pending_candidate
            .as_ref()
            .is_some_and(|pending| pending.attempt == quiesce.attempt);
        let candidate_attempt_matches = self.candidate.as_ref().is_some_and(|candidate| {
            candidate.key.matches(
                quiesce.attempt.new_generation,
                &quiesce.attempt.new_connection_id,
            )
        });
        if !pending_attempt_matches
            && !candidate_attempt_matches
            && self
                .pending_candidate_close
                .as_ref()
                .is_some_and(|(closed, _)| closed == &quiesce.attempt)
        {
            // Task row M2-07: the candidate of this very attempt closed while
            // the owner's QUIESCE was already on the wire.  The owner has not
            // observed the close yet; it will, and its ROTATE_ABORT decides
            // the attempt.  Admission and old writes are already frozen by
            // `defer_candidate_abort`, and there is no candidate to barrier,
            // so the crossed QUIESCE is not applied and no actor state keeps
            // it.  The rotation journal already holds it as a pending entry
            // (observed before this handler runs), so a retransmission is a
            // pending duplicate; the owner's ABORT, or else the overlap
            // deadline, settles the attempt.
            // Failing the session here would turn a candidate loss the
            // protocol recovers from into a terminal protocol error.
            // A candidate that never completed an upgrade left admission
            // open (`defer_candidate_abort`); no QUIESCE can name it, since
            // the owner never saw its DATA_READY.  Should one arrive anyway,
            // restore the frozen state this branch relies on.
            self.admission.apply(AdmissionEvent::Freeze);
            return Ok(());
        }
        if !pending_attempt_matches && !candidate_attempt_matches {
            return Err(ClientError::Protocol(
                "ROTATE_QUIESCE candidate identity mismatch".to_owned(),
            ));
        }
        self.admission.apply(AdmissionEvent::Freeze);
        self.quiesce_step(QuiesceEvent::Received(quiesce.clone()))?;
        self.apply_pending_quiesce()?;
        self.publish_status();
        Ok(())
    }

    /// Drive the QUIESCE sub-step; a transition it does not have is a
    /// protocol error rather than a silently torn step.
    fn quiesce_step(
        &mut self,
        event: QuiesceEvent<RotateQuiesce>,
    ) -> Result<Option<RotateQuiesce>, ClientError> {
        self.quiesce.transition(event).map_err(|illegal| {
            ClientError::Protocol(format!(
                "rotation quiesce step rejected {} while {}",
                illegal.event, illegal.from
            ))
        })
    }

    /// COMMIT, COMPLETE, ABORT and RECOVERY_BEGIN end the QUIESCE sub-step
    /// from any state.
    fn clear_quiesce_step(&mut self) {
        // `Clear` is legal from every state.
        let _ = self.quiesce.transition(QuiesceEvent::Clear);
    }

    /// Apply a queued QUIESCE only after the candidate has completed its
    /// authenticated DATA_READY exchange.  Control delivery can beat the
    /// socket reader event, so the immutable barrier is deliberately deferred
    /// until both pieces of readiness are owned by this actor.
    fn apply_pending_quiesce(&mut self) -> Result<(), ClientError> {
        if !matches!(
            self.rotation.phase(),
            RotationPhase::Preparing | RotationPhase::Quiescing
        ) || self.candidate.is_none()
            || self.quiesce.pending().is_none()
            || self.has_pre_quiesce_forgets()
        {
            return Ok(());
        }
        let quiesce = self
            .quiesce
            .pending()
            .expect("pending quiesce checked")
            .clone();
        if self.rotation.phase() == RotationPhase::Preparing {
            self.rotation
                .quiesce(&quiesce.attempt, quiesce.roster, self.now_ms())
                .map_err(|error| {
                    ClientError::Protocol(format!("rotation quiesce rejected: {error}"))
                })?;
        }
        if self.quiesce.barrier_queued() {
            return Ok(());
        }
        let permit = match self.active.tx.clone().try_reserve_owned() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(_)) => return Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                return Err(ClientError::Transport {
                    scope: "active data writer",
                    detail: "unable to schedule immutable fence barrier: writer stopped".to_owned(),
                });
            }
        };
        // Barrier carries no payload and intentionally bypasses the byte
        // budget; its bounded queue permit still preserves frame ordering.
        permit.send(CarrierCommand::Barrier);
        self.quiesce_step(QuiesceEvent::BarrierQueued)?;
        Ok(())
    }

    fn handle_barrier_complete(&mut self, key: &CarrierKey) -> Result<(), ClientError> {
        let forget_barrier = self.mark_pending_forget_barrier_complete(key);
        if self.active.key != *key {
            self.complete_pending_stream_forgets(key)?;
            if !self.has_pre_quiesce_forgets() {
                self.apply_pending_quiesce()?;
            }
            return Ok(());
        }

        // An active barrier is a rotation fence only while `barrier_queued` is
        // set.  Forget barriers are queued after that fence has drained, and
        // must never consume a pending QUIESCE as if they were the immutable
        // rotation fence.
        if !self.quiesce.barrier_queued() {
            if forget_barrier {
                self.complete_pending_stream_forgets(key)?;
                if !self.has_pre_quiesce_forgets() {
                    self.apply_pending_quiesce()?;
                }
            }
            return Ok(());
        }

        self.quiesce_step(QuiesceEvent::BarrierDrained)?;
        if self.has_pre_quiesce_forgets() {
            // STREAM_FORGET may arrive after the rotation barrier was queued.
            // The physical barrier has drained, but the stream must be removed
            // before taking the immutable roster snapshot.  Keep QUIESCE
            // pending and retry the forget barriers first.
            self.retry_pending_forget_barriers()?;
            return Ok(());
        }

        let Some(quiesce) = self.quiesce_step(QuiesceEvent::Applied)? else {
            return Ok(());
        };
        let now = self.now_ms();
        let entries = quiesce
            .roster
            .stream_ids
            .iter()
            .map(|stream_id| {
                let last = self
                    .streams
                    .get(stream_id)
                    .map(|stream| {
                        stream
                            .sequence
                            .direction(Direction::ConnectorToRelay)
                            .last_emitted()
                    })
                    .unwrap_or(0);
                StreamFence::new(*stream_id, Direction::ConnectorToRelay, last)
            })
            .collect::<Vec<_>>();
        let snapshot = FenceSnapshot::new(quiesce.roster.snapshot_id.clone(), entries);
        self.rotation
            .frozen(
                &quiesce.attempt,
                snapshot.clone(),
                Direction::ConnectorToRelay,
                now,
            )
            .map_err(|error| ClientError::Protocol(format!("local freeze rejected: {error}")))?;
        self.local_fence = Some(snapshot.clone());
        let response = ControlMessage::RotateFrozen(RotateFrozen {
            message_id: message_id(),
            reply_to: quiesce.message_id.clone(),
            attempt: quiesce.attempt,
            snapshot,
        });
        self.phase_ids.local_frozen = Some(response.message_id().to_owned());
        self.send_rotation_reply(&quiesce.message_id, response)?;
        self.maybe_send_drain_proof()?;
        self.publish_status();
        Ok(())
    }

    fn handle_rotate_frozen(&mut self, frozen: RotateFrozen) -> Result<(), ClientError> {
        if self.phase_ids.local_frozen.as_deref() != Some(frozen.reply_to.as_str()) {
            return Err(ClientError::Protocol(
                "ROTATE_FROZEN reply correlation mismatch".to_owned(),
            ));
        }
        if let Some(existing) = self.peer_fence_message_id.as_ref()
            && existing != &frozen.message_id
        {
            return Err(ClientError::Protocol(
                "ROTATE_FROZEN semantic duplicate changed message ID".to_owned(),
            ));
        }
        let now = self.now_ms();
        let peer_fence_message_id = frozen.message_id.clone();
        self.rotation
            .frozen(
                &frozen.attempt,
                frozen.snapshot.clone(),
                Direction::RelayToConnector,
                now,
            )
            .map_err(|error| ClientError::Protocol(format!("peer freeze rejected: {error}")))?;
        self.peer_fence = Some(frozen.snapshot);
        self.peer_fence_message_id = Some(peer_fence_message_id);
        self.maybe_send_drain_proof()?;
        self.publish_status();
        Ok(())
    }

    fn maybe_send_drain_proof(&mut self) -> Result<(), ClientError> {
        if self.sent_drain_proof || self.rotation.phase() != RotationPhase::Draining {
            return Ok(());
        }
        let Some(fence) = self.peer_fence.clone() else {
            return Ok(());
        };
        let mut acks = Vec::with_capacity(fence.entries.len());
        for entry in &fence.entries {
            let ack = match self.streams.get(&entry.stream_id) {
                Some(stream) => stream
                    .sequence
                    .direction(Direction::RelayToConnector)
                    .recv_contiguous(),
                // Task row M6-C195: the owner fenced a stream this connector
                // holds no state for, at zero.  Two cases reach here: an OPEN
                // in the QUIESCE roster that this connector refused (its
                // REJECTED, `GOAWAY` once admission stopped, crossed the
                // owner's FROZEN), and an OPEN still waiting in the bounded
                // deferred-admission queue (`pending_open_queue`), which is
                // refused or admitted only after the freeze.  Either way the
                // owner emitted nothing on it below the fence, so there is
                // nothing to drain and the proof is `0` through `0`.  Waiting for a stream that will never
                // exist here withheld this proof until the overlap deadline:
                // the rotation froze admission for the whole budget and every
                // unary echo in the roster ended `unknown`.
                None if entry.last_emitted == 0 => 0,
                // A stream fenced above zero was dispatched, so this
                // connector admitted it; not holding it any more is not a
                // state this proof may paper over.  Keep waiting, bounded by
                // the overlap deadline.
                None => return Ok(()),
            };
            if ack < entry.last_emitted {
                return Ok(());
            }
            acks.push(StreamAck::new(entry.stream_id, ack));
        }
        let digest = fence
            .digest()
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        let proof = tunnel_protocol::rotation_control::DrainProof::new(
            fence.snapshot_id.clone(),
            digest,
            Direction::RelayToConnector,
            acks,
        );
        let attempt = self
            .rotation
            .status()
            .attempt
            .ok_or_else(|| ClientError::Protocol("missing rotation attempt".to_owned()))?;
        let reply_to = self
            .peer_fence_message_id
            .clone()
            .ok_or_else(|| ClientError::Protocol("missing peer freeze message".to_owned()))?;
        self.rotation
            .drained(&attempt, proof.clone(), self.now_ms())
            .map_err(|error| ClientError::Protocol(format!("local drain rejected: {error}")))?;
        self.sent_drain_proof = true;
        let request_id = reply_to.clone();
        let response = ControlMessage::RotateDrained(RotateDrained {
            message_id: message_id(),
            reply_to,
            attempt,
            proof,
        });
        self.phase_ids.local_drained = Some(response.message_id().to_owned());
        self.send_rotation_reply(&request_id, response)
    }

    async fn handle_rotate_retire(&mut self, retire: RotateRetire) -> Result<(), ClientError> {
        let Some(current) = self.rotation.status().attempt else {
            return Err(ClientError::Protocol(
                "ROTATE_RETIRE without an attempt".to_owned(),
            ));
        };
        if current != retire.attempt {
            return Err(ClientError::Protocol(
                "ROTATE_RETIRE attempt mismatch".to_owned(),
            ));
        }
        if self.phase_ids.local_committed.as_deref() != Some(retire.reply_to.as_str()) {
            return Err(ClientError::Protocol(
                "ROTATE_RETIRE reply correlation mismatch".to_owned(),
            ));
        }
        if let Some(existing) = self.phase_ids.peer_retire.as_ref()
            && existing != &retire.message_id
        {
            return Err(ClientError::Protocol(
                "ROTATE_RETIRE semantic duplicate changed message ID".to_owned(),
            ));
        }
        if self.rotation.phase() != RotationPhase::Retiring {
            return Err(ClientError::Protocol(
                "ROTATE_RETIRE in the wrong phase".to_owned(),
            ));
        }
        if retire.snapshot_id
            != self
                .local_fence
                .as_ref()
                .map(|fence| fence.snapshot_id.as_str())
                .unwrap_or_default()
        {
            return Err(ClientError::Protocol(
                "ROTATE_RETIRE snapshot mismatch".to_owned(),
            ));
        }
        self.flush_pending_carrier_controls()?;
        self.retry_pending_forget_barriers()?;
        if self.retiring.as_ref().is_some_and(|carrier| {
            !carrier.pending_controls.is_empty()
                || self.carrier_has_pending_forget_barrier(&carrier.key)
        }) {
            self.pending_retire = Some(retire);
            return Ok(());
        }
        let old = self
            .retiring
            .take()
            .ok_or_else(|| ClientError::Protocol("ROTATE_RETIRE without old carrier".to_owned()))?;
        let old_id = old.key.connection_id.clone();
        let evidence = close_carrier(old).await;
        if !evidence.is_complete() {
            return Err(ClientError::Transport {
                scope: "retired data carrier",
                detail: "old data carrier closure was not confirmed".to_owned(),
            });
        }
        self.rotation
            .retired(
                &retire.attempt,
                RotationSide::Connector,
                evidence,
                self.now_ms(),
            )
            .map_err(|error| {
                ClientError::Protocol(format!("retirement evidence rejected: {error}"))
            })?;
        self.phase_ids.peer_retire = Some(retire.message_id.clone());
        let response = ControlMessage::RotateRetired(RotateRetired {
            message_id: message_id(),
            reply_to: retire.message_id.clone(),
            attempt: retire.attempt,
            snapshot_id: retire.snapshot_id,
            closed_connection_id: old_id,
        });
        self.phase_ids.local_retired = Some(response.message_id().to_owned());
        self.send_rotation_reply(&retire.message_id, response)?;
        self.publish_status();
        Ok(())
    }

    /// Force-close the lingering old carrier and submit this connector's own
    /// retirement evidence for `attempt`.
    ///
    /// This is the connector half of the absolute overlap deadline: unlike
    /// [`Self::handle_rotate_retire`] it never waits for pending carrier
    /// controls or forget barriers, because protocol.md is explicit that "no
    /// slow stream, retransmission, close handshake or duplicate message
    /// extends the budget".  It is a no-op when the carrier is already gone,
    /// so the deadline timer and a forced COMPLETE can both call it.
    async fn force_close_retiring_carrier(
        &mut self,
        attempt: &RotationAttemptIdentity,
    ) -> Result<Option<ForcedRetirement>, ClientError> {
        let Some(old) = self.retiring.take() else {
            return Ok(None);
        };
        // A deferred RETIRE can no longer be answered on the ordinary path;
        // the forced closure replaces it.
        let deferred_retire = self.pending_retire.take();
        let old_connection_id = old.key.connection_id.clone();
        let evidence = close_carrier(old).await;
        if !evidence.is_complete() {
            return Err(ClientError::Transport {
                scope: "forced retired data carrier",
                detail: "forced old data carrier closure was not confirmed".to_owned(),
            });
        }
        self.rotation
            .retired(attempt, RotationSide::Connector, evidence, self.now_ms())
            .map_err(|error| {
                ClientError::Protocol(format!("forced retirement evidence rejected: {error}"))
            })?;
        Ok(Some(ForcedRetirement {
            old_connection_id,
            deferred_retire,
        }))
    }

    /// Whether the control writer half is still attached.  A forced closure at
    /// the deadline must still release the carrier when it is not, so the
    /// attestation is best effort while the closure is not.
    fn control_socket_is_live(&self) -> bool {
        !self.control_queue.sender.is_closed() && !self.cancellation.is_cancelled()
    }

    /// The connector's own arm of the absolute overlap deadline.  The pure
    /// rotation machine latches `deadline_forced_retirement` in `Retiring` and
    /// leaves the phase alone so this runtime can release the old carrier.
    /// The closure and its evidence are unconditional; the `ROTATE_RETIRED`
    /// attestation is sent only when there is a live control socket and an
    /// owner `ROTATE_RETIRE` to correlate to, because the wire requires a
    /// bound reply target on that message.
    async fn force_retire_at_overlap_deadline(&mut self) -> Result<(), ClientError> {
        let Some(attempt) = self.rotation.status().attempt else {
            return Ok(());
        };
        let Some(forced) = self.force_close_retiring_carrier(&attempt).await? else {
            return Ok(());
        };
        if let Some(retire) = forced.deferred_retire
            && self.control_socket_is_live()
        {
            let response = ControlMessage::RotateRetired(RotateRetired {
                message_id: message_id(),
                reply_to: retire.message_id.clone(),
                attempt: retire.attempt,
                snapshot_id: retire.snapshot_id,
                closed_connection_id: forced.old_connection_id,
            });
            self.phase_ids.local_retired = Some(response.message_id().to_owned());
            self.phase_ids.peer_retire = Some(retire.message_id.clone());
            self.send_rotation_reply(&retire.message_id, response)?;
        }
        self.publish_status();
        Ok(())
    }

    async fn retry_pending_retire(&mut self) -> Result<(), ClientError> {
        let Some(retire) = self.pending_retire.take() else {
            return Ok(());
        };
        self.flush_pending_carrier_controls()?;
        self.retry_pending_forget_barriers()?;
        if self.retiring.as_ref().is_some_and(|carrier| {
            !carrier.pending_controls.is_empty()
                || self.carrier_has_pending_forget_barrier(&carrier.key)
        }) {
            self.pending_retire = Some(retire);
            return Ok(());
        }
        self.handle_rotate_retire(retire).await
    }

    fn handle_rotate_retired(&mut self, _retired: RotateRetired) -> Result<(), ClientError> {
        Err(ClientError::Protocol(
            "connector received unexpected ROTATE_RETIRED".to_owned(),
        ))
    }

    async fn handle_rotate_complete(
        &mut self,
        complete: RotateComplete,
    ) -> Result<(), ClientError> {
        let Some(current) = self.rotation.status().attempt else {
            return Err(ClientError::Protocol(
                "ROTATE_COMPLETE without an attempt".to_owned(),
            ));
        };
        if current != complete.attempt
            || complete.snapshot_id
                != self
                    .local_fence
                    .as_ref()
                    .map(|fence| fence.snapshot_id.as_str())
                    .unwrap_or_default()
        {
            return Err(ClientError::Protocol(
                "ROTATE_COMPLETE identity mismatch".to_owned(),
            ));
        }
        // protocol.md, reply-target table: "Owner COMPLETE | Connector
        // RETIRED; empty only for a forced completion whose connector RETIRED
        // never arrived".  The strict equality below is this endpoint's
        // anti-spoofing guard, so it is relaxed only for the forced shape the
        // wire permits, and only to the empty target or to the very message
        // this connector sent if its RETIRED crossed the owner's grace.  A
        // forced COMPLETE naming any other target is still refused.  The
        // attempt identity and snapshot checks above run first either way, so
        // a forced COMPLETE must still name the exact in-flight attempt
        // (session, epoch, owner, rotation, both generations and both
        // connection identifiers) and this connector's own fence snapshot.
        if complete.forced {
            if !complete.reply_to.is_empty()
                && self.phase_ids.local_retired.as_deref() != Some(complete.reply_to.as_str())
            {
                return Err(ClientError::Protocol(
                    "ROTATE_COMPLETE forced reply correlation mismatch".to_owned(),
                ));
            }
        } else if self.phase_ids.local_retired.as_deref() != Some(complete.reply_to.as_str()) {
            return Err(ClientError::Protocol(
                "ROTATE_COMPLETE reply correlation mismatch".to_owned(),
            ));
        }
        // protocol.md, Retire: "after a forced completion the owner's old
        // transport resources are already released, and a connector that still
        // holds its half is required by its own deadline to force-close it
        // before the next attempt".  Release it here so the attempt reaches
        // Active from this connector's own closure evidence rather than from
        // the owner's message alone.
        if complete.forced && self.rotation.phase() == RotationPhase::Retiring {
            self.force_close_retiring_carrier(&complete.attempt).await?;
        }
        if self.rotation.phase() == RotationPhase::Retiring {
            self.rotation
                .retired(
                    &complete.attempt,
                    RotationSide::Owner,
                    ClosureEvidence::closed(complete.attempt.old_connection_id.clone()),
                    self.now_ms(),
                )
                .map_err(|error| {
                    ClientError::Protocol(format!("complete retirement rejected: {error}"))
                })?;
        }
        if self.rotation.phase() != RotationPhase::Active {
            return Err(ClientError::Protocol(
                "ROTATE_COMPLETE did not activate carrier".to_owned(),
            ));
        }
        self.pending_candidate = None;
        self.peer_fence = None;
        self.peer_fence_message_id = None;
        self.local_fence = None;
        self.sent_drain_proof = false;
        self.clear_quiesce_step();
        self.pending_retire = None;
        self.phase_ids.clear();
        self.admission.apply(AdmissionEvent::Resume);
        self.rotations_completed = self.rotations_completed.saturating_add(1);
        self.complete_ready_stream_forgets()?;
        self.flush_pending_outputs().await?;
        self.publish_status();
        Ok(())
    }

    async fn handle_rotate_abort(&mut self, abort: RotateAbort) -> Result<(), ClientError> {
        if !abort.reply_to.is_empty() {
            return Err(ClientError::Protocol(
                "ROTATE_ABORT reply correlation mismatch".to_owned(),
            ));
        }
        let Some(current) = self.rotation.status().attempt else {
            return Err(ClientError::Protocol(
                "ROTATE_ABORT without an attempt".to_owned(),
            ));
        };
        if current != abort.attempt {
            return Err(ClientError::Protocol(
                "ROTATE_ABORT attempt mismatch".to_owned(),
            ));
        }
        if let Some(existing) = self.phase_ids.peer_abort.as_ref()
            && existing != &abort.message_id
        {
            return Err(ClientError::Protocol(
                "ROTATE_ABORT semantic duplicate changed message ID".to_owned(),
            ));
        }
        let reason = if abort.reason.to_ascii_lowercase().contains("deadline") {
            RecoveryReason::Deadline
        } else {
            RecoveryReason::CandidateTransportLost
        };
        if self.rotation.phase() != RotationPhase::Aborting {
            self.rotation
                .abort(&abort.attempt, self.now_ms(), reason)
                .map_err(|error| ClientError::Protocol(format!("abort rejected: {error}")))?;
        }
        self.phase_ids.peer_abort = Some(abort.message_id.clone());
        self.admission.apply(AdmissionEvent::Freeze);
        let closure = if let Some((closed_attempt, evidence)) = self.pending_candidate_close.take()
        {
            if closed_attempt != abort.attempt {
                return Err(ClientError::Protocol(
                    "ROTATE_ABORT candidate closure attempt mismatch".to_owned(),
                ));
            }
            evidence
        } else {
            self.close_candidate_resources()
                .await
                .ok_or_else(|| ClientError::Transport {
                    scope: "candidate data carrier",
                    detail: "candidate closure was not evidenced".to_owned(),
                })?
        };
        if !closure.local_closed {
            return Err(ClientError::Transport {
                scope: "candidate data carrier",
                detail: "candidate local closure was not confirmed".to_owned(),
            });
        }
        self.rotation
            .aborted(
                &abort.attempt,
                RotationSide::Connector,
                closure,
                self.now_ms(),
            )
            .map_err(|error| {
                ClientError::Protocol(format!("candidate closure rejected: {error}"))
            })?;
        self.clear_quiesce_step();
        self.pending_retire = None;
        self.peer_fence_message_id = None;
        self.pending_candidate = None;
        let response = ControlMessage::RotateAborted(RotateAborted {
            message_id: message_id(),
            reply_to: abort.message_id.clone(),
            attempt: abort.attempt,
            reason: abort.reason,
            closed_connection_id: current.new_connection_id,
        });
        let response_message_id = response.message_id().to_owned();
        self.phase_ids.pending_abort_reply = Some(response_message_id);
        self.send_rotation_reply(&abort.message_id, response)?;
        // The owner sends a final ROTATE_ABORTED after it records this
        // connector acknowledgement and its own candidate closure.  Keep
        // admission and old writes frozen until that owner-side evidence is
        // received and RotationState reaches Active.
        self.admission.apply(AdmissionEvent::Freeze);
        self.publish_status();
        Ok(())
    }

    async fn handle_rotate_aborted(&mut self, aborted: RotateAborted) -> Result<(), ClientError> {
        let Some(current) = self.rotation.status().attempt else {
            return Err(ClientError::Protocol(
                "ROTATE_ABORTED without an active abort attempt".to_owned(),
            ));
        };
        if current != aborted.attempt {
            return Err(ClientError::Protocol(
                "ROTATE_ABORTED attempt mismatch".to_owned(),
            ));
        }
        if self.rotation.phase() != RotationPhase::Aborting {
            return Err(ClientError::Protocol(
                "ROTATE_ABORTED outside the abort phase".to_owned(),
            ));
        }
        if self.phase_ids.pending_abort_reply.as_deref() != Some(aborted.reply_to.as_str()) {
            return Err(ClientError::Protocol(
                "ROTATE_ABORTED reply correlation mismatch".to_owned(),
            ));
        }
        self.rotation
            .aborted(
                &aborted.attempt,
                RotationSide::Owner,
                ClosureEvidence::closed(aborted.closed_connection_id),
                self.now_ms(),
            )
            .map_err(|error| ClientError::Protocol(format!("ROTATE_ABORTED rejected: {error}")))?;
        if self.rotation.phase() != RotationPhase::Active {
            return Err(ClientError::Protocol(
                "ROTATE_ABORTED did not complete bilateral closure".to_owned(),
            ));
        }
        self.phase_ids.pending_abort_reply = None;
        self.admission.apply(AdmissionEvent::Resume);
        self.complete_ready_stream_forgets()?;
        self.flush_pending_outputs().await?;
        self.publish_status();
        Ok(())
    }

    async fn handle_resume(&mut self, resume: Resume) -> Result<(), ClientError> {
        let index = direction_index(resume.direction);
        let now = self.now_ms();
        let entries = resume
            .entries
            .iter()
            .map(|entry| (entry.stream_id, entry.clone()))
            .collect::<BTreeMap<_, _>>();
        if self.recovery.is_none() {
            let Some(completed) = self.completed_recovery.as_ref() else {
                return Err(ClientError::Protocol(
                    "RESUME without RECOVERY_BEGIN".to_owned(),
                ));
            };
            if now >= completed.deadline_ms
                || resume.attempt != completed.begin.attempt
                || resume.snapshot_id != completed.begin.roster.snapshot_id
                || resume.remaining_ms == 0
                || resume.remaining_ms > MAX_ROTATION_RECOVERY_TIMEOUT_MS
                || entries.keys().copied().collect::<Vec<_>>() != completed.begin.roster.stream_ids
            {
                return Err(ClientError::Protocol(
                    "RESUME does not bind the completed recovery episode".to_owned(),
                ));
            }
            let known_message_id = match resume.stage {
                ResumeStage::Snapshot => {
                    completed.progress.snapshot_request_id(index)
                        == Some(resume.message_id.as_str())
                }
                ResumeStage::Ready => {
                    completed.progress.ready_request_id(index) == Some(resume.message_id.as_str())
                }
            };
            if !known_message_id {
                return Err(ClientError::Protocol(
                    "RESUME changed a completed recovery request".to_owned(),
                ));
            }
            let deadline_ms = completed.deadline_ms;
            let observed = self
                .observe_recovery_message(&ControlMessage::Resume(resume.clone()), deadline_ms)?;
            if !matches!(observed, JournalObservation::New) {
                self.resend_recovery_reply(&ControlMessage::Resume(resume))?;
                return Ok(());
            }
            return Err(ClientError::Protocol(
                "completed recovery request was not retained in the journal".to_owned(),
            ));
        }
        let (expected_stream_ids, valid_reply) = {
            let Some(recovery) = self.recovery.as_ref() else {
                return Err(ClientError::Protocol(
                    "RESUME without RECOVERY_BEGIN".to_owned(),
                ));
            };
            if let Some(mismatch) = resume_context_mismatch(&resume, recovery, now) {
                return Err(ClientError::Protocol(
                    self.retained_recovery_detail(mismatch.detail()),
                ));
            }
            let valid_reply = if resume.stage == ResumeStage::Snapshot {
                recovery
                    .progress
                    .prepare_message_id()
                    .is_some_and(|message_id| resume.reply_to == message_id)
            } else {
                recovery
                    .progress
                    .snapshot_reply_id(index)
                    .is_some_and(|message_id| message_id == resume.reply_to)
            };
            (recovery.begin.roster.stream_ids.clone(), valid_reply)
        };
        if !valid_reply {
            return Err(ClientError::Protocol(
                "RESUME reply_to does not bind the recovery stage".to_owned(),
            ));
        }
        if entries.keys().copied().collect::<Vec<_>>() != expected_stream_ids {
            return Err(ClientError::Protocol(
                "RESUME entries do not match the immutable roster".to_owned(),
            ));
        }
        // Control input can win the select before the maintenance tick. An
        // expired candidate must not journal a new snapshot or emit replay.
        if self.recovery.as_ref().is_some_and(|recovery| {
            recovery
                .attempt_deadline_ms
                .is_some_and(|deadline| now >= deadline)
        }) {
            if self.pending_candidate.is_some() {
                return self.expire_pending_candidate().await;
            }
            return Err(ClientError::Transport {
                scope: "retained recovery",
                detail: self.retained_recovery_detail("recovery candidate phase deadline expired"),
            });
        }
        let deadline_ms = self
            .recovery
            .as_ref()
            .expect("recovery context was checked above")
            .deadline_ms;
        let observed =
            self.observe_recovery_message(&ControlMessage::Resume(resume.clone()), deadline_ms)?;
        if !matches!(observed, JournalObservation::New) {
            self.resend_recovery_reply(&ControlMessage::Resume(resume))?;
            return Ok(());
        }
        match resume.stage {
            ResumeStage::Snapshot => {
                let duplicate = {
                    let recovery = self
                        .recovery
                        .as_mut()
                        .expect("recovery context checked above");
                    if let Some(existing_id) = recovery.progress.snapshot_request_id(index) {
                        if existing_id == resume.message_id
                            && recovery.remote_snapshots[index] == entries
                        {
                            true
                        } else {
                            return Err(ClientError::Protocol(
                                "duplicate RESUME snapshot changed its message".to_owned(),
                            ));
                        }
                    } else {
                        recovery
                            .progress
                            .transition(RecoveryEvent::SnapshotRequested {
                                index,
                                request_id: resume.message_id.clone(),
                            })
                            .map_err(|illegal| ClientError::Protocol(illegal.detail()))?;
                        recovery.remote_snapshots[index] = entries;
                        false
                    }
                };
                if duplicate {
                    self.resend_recovery_reply(&ControlMessage::Resume(resume))?;
                    return Ok(());
                }
                self.maybe_prepare_recovery_plans(true)?;
                self.send_recovery_snapshot_replies()?;
            }
            ResumeStage::Ready => {
                let duplicate = {
                    let recovery = self
                        .recovery
                        .as_mut()
                        .expect("recovery context checked above");
                    if let Some(existing_id) = recovery.progress.ready_request_id(index) {
                        if existing_id == resume.message_id
                            && recovery.remote_ready_snapshots[index] == entries
                        {
                            true
                        } else {
                            return Err(ClientError::Protocol(
                                "duplicate RESUME ready changed its message".to_owned(),
                            ));
                        }
                    } else {
                        recovery
                            .progress
                            .transition(RecoveryEvent::ReadyRequested {
                                index,
                                request_id: resume.message_id.clone(),
                            })
                            .map_err(|illegal| ClientError::Protocol(illegal.detail()))?;
                        recovery.remote_ready_snapshots[index] = entries;
                        false
                    }
                };
                if duplicate {
                    self.resend_recovery_reply(&ControlMessage::Resume(resume))?;
                    return Ok(());
                }
                self.maybe_finish_recovery().await?;
            }
        }
        Ok(())
    }

    fn handle_resumed(&mut self, _resumed: Resumed) -> Result<(), ClientError> {
        // RESUMED is connector-originated in the M2 recovery handshake.  A
        // peer-originated copy cannot advance any local state; accepting it
        // would make the two endpoints disagree about which side supplied a
        // snapshot or readiness proof.
        if self.recovery.is_some() {
            return Err(ClientError::Protocol(
                "connector received peer-originated RESUMED".to_owned(),
            ));
        }
        Err(ClientError::Protocol(
            "RESUMED without retained recovery".to_owned(),
        ))
    }

    fn maybe_prepare_recovery_plans(&mut self, queue_replay: bool) -> Result<(), ClientError> {
        let (attempt, stream_ids, use_ready_snapshots) = {
            let Some(recovery) = self.recovery.as_ref() else {
                return Ok(());
            };
            if recovery.remote_snapshots.iter().any(BTreeMap::is_empty)
                && !recovery.begin.roster.stream_ids.is_empty()
            {
                return Ok(());
            }
            (
                recovery.begin.attempt.clone(),
                recovery.begin.roster.stream_ids.clone(),
                !queue_replay && recovery.progress.both_ready_received(),
            )
        };
        if queue_replay && self.candidate.is_none() {
            // Control RESUME can win the select against the candidate data
            // socket's own handshake completion, so snapshots can arrive
            // before this actor has installed the candidate carrier that
            // must carry the replay frames.  Defer replay queuing and the
            // snapshot replies rather than failing the session: the install
            // path (`maybe_install_candidate`) re-drives this, and if the
            // candidate never attaches the episode's candidate deadline
            // converts the stall into a clean candidate loss and retry.
            return Ok(());
        }
        let peer_snapshots = self.recovery_peer_snapshots(use_ready_snapshots)?;
        let mut plans = BTreeMap::new();
        for stream_id in stream_ids {
            let peer = peer_snapshots.get(&stream_id).ok_or_else(|| {
                ClientError::Protocol(format!("recovery peer snapshot omitted stream {stream_id}"))
            })?;
            let stream = self.streams.get_mut(&stream_id).ok_or_else(|| {
                ClientError::Protocol(format!(
                    "recovery roster contains unknown stream {stream_id}"
                ))
            })?;
            let plan = stream
                .sequence
                .reconcile_for_carrier(peer, self.session.epoch, attempt.new_generation)
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
            // Advance only the immutable peer ACK cursor.  Logical sequence
            // counters and terminal state remain owned by StreamState.
            stream
                .sequence
                .reconcile_and_apply(peer)
                .map_err(|error| ClientError::Protocol(error.to_string()))?;
            plans.insert(stream_id, plan);
        }
        if queue_replay {
            let candidate_key = self
                .candidate
                .as_ref()
                .map(|candidate| candidate.key.clone())
                .ok_or_else(|| {
                    ClientError::Protocol(
                        "recovery snapshots arrived before candidate carrier".to_owned(),
                    )
                })?;
            for plan in plans.values() {
                for frame in plan.replay(Direction::ConnectorToRelay) {
                    let encoded = frame
                        .encode()
                        .map_err(|error| ClientError::Protocol(error.to_string()))?;
                    self.ensure_bulk_retained_capacity(encoded.len())?;
                    self.queue_carrier_bytes(&candidate_key, encoded)?;
                }
            }
        }
        if let Some(recovery) = self.recovery.as_mut() {
            recovery.peer_snapshots = peer_snapshots;
            recovery.local_plans = plans;
        }
        Ok(())
    }

    fn recovery_peer_snapshots(
        &self,
        ready_snapshots: bool,
    ) -> Result<BTreeMap<u64, StreamSnapshot>, ClientError> {
        let recovery = self
            .recovery
            .as_ref()
            .ok_or_else(|| ClientError::Protocol("missing recovery state".to_owned()))?;
        let peer_entries = if ready_snapshots {
            &recovery.remote_ready_snapshots
        } else {
            &recovery.remote_snapshots
        };
        let mut snapshots = BTreeMap::new();
        for stream_id in &recovery.begin.roster.stream_ids {
            let relay_to_connector = peer_entries[direction_index(Direction::RelayToConnector)]
                .get(stream_id)
                .ok_or_else(|| {
                    ClientError::Protocol(format!(
                        "recovery peer snapshot omitted stream {stream_id}"
                    ))
                })?;
            let connector_to_relay = peer_entries[direction_index(Direction::ConnectorToRelay)]
                .get(stream_id)
                .ok_or_else(|| {
                    ClientError::Protocol(format!(
                        "recovery peer snapshot omitted stream {stream_id}"
                    ))
                })?;
            snapshots.insert(
                *stream_id,
                StreamSnapshot {
                    stream_id: *stream_id,
                    directions: [
                        direction_snapshot_from_resume(relay_to_connector),
                        direction_snapshot_from_resume(connector_to_relay),
                    ],
                },
            );
        }
        Ok(snapshots)
    }

    fn send_recovery_snapshot_replies(&mut self) -> Result<(), ClientError> {
        // A snapshot reply commits to the replay ranges this connector will
        // push over the candidate carrier, so it must not be sent until that
        // carrier is installed.  When control RESUME raced ahead of the data
        // socket, the reply is deferred here and re-driven once the candidate
        // installs; an unattached candidate therefore produces a clean
        // candidate-deadline loss instead of a premature, unbacked reply.
        if self.candidate.is_none() {
            return Ok(());
        }
        let outbound = {
            let Some(recovery) = self.recovery.as_mut() else {
                return Ok(());
            };
            if recovery
                .remote_snapshots
                .iter()
                .any(|entries| entries.len() != recovery.begin.roster.stream_ids.len())
            {
                return Ok(());
            }
            let attempt = recovery.begin.attempt.clone();
            let snapshot_id = recovery.begin.roster.snapshot_id.clone();
            let mut outbound = Vec::new();
            for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
                let index = direction_index(direction);
                if recovery.progress.snapshot_replied(index) {
                    continue;
                }
                let Some(reply_to) = recovery
                    .progress
                    .snapshot_request_id(index)
                    .map(str::to_owned)
                else {
                    continue;
                };
                let request_id = reply_to.clone();
                let entries = recovery.local_snapshots[index]
                    .values()
                    .cloned()
                    .collect::<Vec<_>>();
                let replay = recovery
                    .local_plans
                    .values()
                    .map(|plan| {
                        ValidatedRecovery::from_sequence_plan(plan)
                            .map(|verdict| {
                                verdict
                                    .replay_ranges()
                                    .iter()
                                    .filter(|range| range.direction == direction)
                                    .map(|range| tunnel_protocol::rotation_control::ReplayRange {
                                        stream_id: range.stream_id,
                                        direction: range.direction,
                                        from: range.first_sequence,
                                        through: range.last_sequence,
                                    })
                                    .collect::<Vec<_>>()
                            })
                            .map_err(|error| ClientError::Protocol(error.to_string()))
                    })
                    .collect::<Result<Vec<_>, _>>()?
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>();
                let message_id_value = message_id();
                let message = ControlMessage::Resumed(Resumed {
                    message_id: message_id_value.clone(),
                    reply_to,
                    attempt: attempt.clone(),
                    snapshot_id: snapshot_id.clone(),
                    stage: ResumeStage::Snapshot,
                    direction,
                    entries,
                    replay,
                });
                if let ControlMessage::Resumed(resumed) = &message {
                    recovery
                        .progress
                        .transition(RecoveryEvent::SnapshotReplied {
                            index,
                            reply_id: message_id_value,
                            reply: resumed.clone(),
                        })
                        .map_err(|illegal| ClientError::Protocol(illegal.detail()))?;
                }
                outbound.push((message, request_id));
            }
            outbound
        };
        for (message, request_id) in outbound {
            let response = message.clone();
            self.send_critical_control(message, None)?;
            self.complete_recovery_message(&request_id, Some(&response))?;
        }
        Ok(())
    }

    fn recovery_obligations_satisfied(&self) -> bool {
        let Some(recovery) = self.recovery.as_ref() else {
            return false;
        };
        for stream_id in &recovery.begin.roster.stream_ids {
            let Some(stream) = self.streams.get(stream_id) else {
                return false;
            };
            for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
                let index = direction_index(direction);
                let Some(peer_snapshot) = recovery.remote_snapshots[index].get(stream_id) else {
                    return false;
                };
                let Some(local_snapshot) = recovery.local_snapshots[index].get(stream_id) else {
                    return false;
                };
                let state = stream.sequence.direction(direction);
                if state.recv_contiguous() < peer_snapshot.last_emitted
                    || state.peer_acked() < local_snapshot.last_emitted
                {
                    return false;
                }
            }
        }
        true
    }

    async fn maybe_finish_recovery(&mut self) -> Result<(), ClientError> {
        if self.recovery.as_ref().is_some_and(|recovery| {
            recovery
                .attempt_deadline_ms
                .is_some_and(|deadline| self.now_ms() >= deadline)
        }) {
            if self.pending_candidate.is_some() {
                return self.expire_pending_candidate().await;
            }
            return Err(ClientError::Transport {
                scope: "retained recovery",
                detail: self.retained_recovery_detail("recovery candidate phase deadline expired"),
            });
        }
        let ready_to_finish = self.recovery.as_ref().is_some_and(|recovery| {
            recovery.progress.both_ready_received()
                && recovery.local_plans.len() == recovery.begin.roster.stream_ids.len()
        });
        if !ready_to_finish || self.candidate.is_none() {
            return Ok(());
        }
        if !self.recovery_obligations_satisfied() {
            return Ok(());
        }
        let needs_fresh_reconcile = self
            .recovery
            .as_ref()
            .is_some_and(|recovery| !recovery.progress.fresh_reconciled());
        if needs_fresh_reconcile {
            // The initial snapshots are immutable obligations. Reconcile only
            // once against the fresh READY pair after replay and ACK progress;
            // feeding the stale initial pair back into StreamState would look
            // like an ACK regression.
            self.maybe_prepare_recovery_plans(false)?;
            if let Some(recovery) = self.recovery.as_mut() {
                recovery
                    .progress
                    .transition(RecoveryEvent::FreshReconciled)
                    .map_err(|illegal| ClientError::Protocol(illegal.detail()))?;
            }
        }
        let (attempt, roster, remote_ready_message_ids, already_ready) = {
            let recovery = self
                .recovery
                .as_ref()
                .ok_or_else(|| ClientError::Protocol("recovery state disappeared".to_owned()))?;
            (
                recovery.begin.attempt.clone(),
                recovery.begin.roster.clone(),
                [0, 1].map(|index| recovery.progress.ready_request_id(index).map(str::to_owned)),
                [0, 1].map(|index| recovery.progress.ready_replied(index)),
            )
        };
        let verdicts = {
            let recovery = self
                .recovery
                .as_ref()
                .ok_or_else(|| ClientError::Protocol("recovery state disappeared".to_owned()))?;
            let mut verdicts = Vec::new();
            for stream_id in &roster.stream_ids {
                let plan = recovery.local_plans.get(stream_id).ok_or_else(|| {
                    ClientError::Protocol(format!("missing recovery plan for stream {stream_id}"))
                })?;
                let verdict = ValidatedRecovery::from_sequence_plan(plan)
                    .map_err(|error| ClientError::Protocol(error.to_string()))?;
                if !verdict.is_ready() {
                    return Ok(());
                }
                verdicts.push(verdict);
            }
            verdicts
        };
        let recovery_attempt_started_at_ms = self.rotation.status().started_at_ms;
        let recovery_attempt_deadline_ms = self.rotation.status().deadline_ms;
        let recovery_attempt = self
            .recovery
            .as_ref()
            .map(|recovery| recovery.begin.attempt_no);
        let candidate = self
            .candidate
            .take()
            .ok_or_else(|| ClientError::Protocol("recovery candidate disappeared".to_owned()))?;
        if !candidate
            .key
            .matches(attempt.new_generation, &attempt.new_connection_id)
        {
            return Err(ClientError::Protocol(
                "recovery candidate identity mismatch".to_owned(),
            ));
        }
        let old = self.install_recovery_successor(candidate)?;
        if old.reader.is_some() || old.writer.is_some() {
            let evidence = close_carrier(old).await;
            if !evidence.is_complete() {
                return Err(ClientError::Transport {
                    scope: "recovery old carrier",
                    detail: "old carrier remained live during recovery activation".to_owned(),
                });
            }
        }
        // Reissued **before** the READY snapshot is taken, and the order is
        // load-bearing (M4-50): the relay validates READY against the credit
        // it has already applied, and the update below travels on the data
        // socket while READY travels on control, so either may arrive first.
        // Taken after, a READY carrying less credit than an update the relay
        // had already applied was refused as `RECOVERY_READY_CONFLICT`
        // (measured on hosted Linux).  Taken after the reissue, READY carries
        // at least what any update does.
        self.reissue_active_receive_controls()?;
        let frozen_snapshots = self.local_resume_snapshots(&roster)?;
        self.rotation
            .reconcile_validated(&attempt, verdicts, self.now_ms())
            .map_err(|error| {
                ClientError::Protocol(format!("recovery activation rejected: {error}"))
            })?;
        let mut ready_messages = Vec::new();
        for direction in [Direction::RelayToConnector, Direction::ConnectorToRelay] {
            let index = direction_index(direction);
            if already_ready[index] {
                continue;
            }
            let Some(reply_to) = remote_ready_message_ids[index].clone() else {
                continue;
            };
            let message = ControlMessage::Resumed(Resumed {
                message_id: message_id(),
                reply_to,
                attempt: attempt.clone(),
                snapshot_id: roster.snapshot_id.clone(),
                stage: ResumeStage::Ready,
                direction,
                entries: frozen_snapshots[index].values().cloned().collect(),
                replay: Vec::new(),
            });
            let request_id = match &message {
                ControlMessage::Resumed(resumed) => resumed.reply_to.clone(),
                _ => unreachable!("recovery ready response is RESUMED"),
            };
            if let ControlMessage::Resumed(resumed) = &message
                && let Some(recovery) = self.recovery.as_mut()
            {
                recovery
                    .progress
                    .transition(RecoveryEvent::ReadyReplied {
                        index,
                        reply: resumed.clone(),
                    })
                    .map_err(|illegal| ClientError::Protocol(illegal.detail()))?;
            }
            ready_messages.push((message, request_id));
        }
        for (message, request_id) in &ready_messages {
            let response = message.clone();
            self.send_critical_control(response.clone(), None)?;
            self.complete_recovery_message(request_id, Some(&response))?;
        }
        if let Some(completed) = self.recovery.take() {
            self.completed_recovery = Some(completed);
        }
        // The completed journal retains its immutable attestation and digest,
        // while closure evidence belongs only to the episode that just ended.
        // Clear it at the verified activation boundary so a later recovery
        // cannot submit historical connection IDs to RotationState.
        self.closed_for_recovery.clear();
        self.released_recovery_connections.clear();
        self.first_recovery_trigger = None;
        self.pending_candidate = None;
        self.recovery_requested = false;
        self.admission.apply(AdmissionEvent::Resume);
        self.rotations_completed = self.rotations_completed.saturating_add(1);
        self.complete_ready_stream_forgets()?;
        self.flush_pending_outputs().await?;
        // Only this path has completed sequence reconciliation, candidate
        // identity validation, old-carrier closure, and both READY replies.
        // Record the reset after the final flush so a failed activation cannot
        // look like a successful recovery in the CLI status stream.
        self.last_recovery_reset_reason = Some(M2_RECOVERY_RESET_FENCED_SUCCESSOR);
        self.last_recovery_successor = Some(attempt);
        self.last_recovery_attempt = recovery_attempt;
        self.last_recovery_attempt_started_at_ms = recovery_attempt_started_at_ms;
        self.last_recovery_attempt_deadline_ms = recovery_attempt_deadline_ms;
        self.publish_status();
        Ok(())
    }

    async fn expire_stream(&mut self, stream_id: u64) -> Result<(), ClientError> {
        self.invalidate_stream(
            stream_id,
            tunnel_protocol::reset_reason::AUTHORIZATION_STALE,
        )
        .await
    }

    async fn invalidate_stream(
        &mut self,
        stream_id: u64,
        reset_reason: u16,
    ) -> Result<(), ClientError> {
        #[cfg(test)]
        {
            self.expire_stream_calls = self.expire_stream_calls.saturating_add(1);
        }
        if self.http_stream_settled(stream_id) {
            // Both terminals are in place; only the owner's STREAM_FORGET
            // remains, and a RESET now would be one it never acknowledges.
            return Ok(());
        }
        self.http_abort(stream_id, reset_reason);
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            // Counted once per stream. The expired-stream selection skips
            // streams already invalidated (task row M6-C88), and the guard
            // also keeps a cancel-invalidated stream from counting as a lapse.
            if stream.auth.transition(AuthEvent::Invalidate).is_ok() {
                self.auth_expired_streams = self.auth_expired_streams.saturating_add(1);
            }
            // An expired authorization deadline stops filesystem dispatch at
            // the provider too: its next host call closes the session instead.
            if let Some(authority) = stream.fs_authority.as_ref() {
                authority.invalidate();
            }
            stream.pending.clear();
            stream.pending_bytes = 0;
        }
        self.emit_or_defer(PendingOutput {
            stream_id,
            kind: FrameKind::Reset,
            payload: Vec::new(),
            reset_reason: Some(reset_reason),
        })
        .await
    }

    async fn flush_pending_outputs(&mut self) -> Result<(), ClientError> {
        while !self.admission.writes_frozen() {
            let Some(output) = self.pending_outputs.pop_front() else {
                break;
            };
            let output_bytes = output.payload.len();
            self.pending_output_bytes = self.pending_output_bytes.saturating_sub(output_bytes);
            match self.emit_output_now(&output) {
                Ok(()) => {}
                Err(ClientError::QueueLimit) => {
                    self.pending_output_bytes =
                        self.pending_output_bytes.saturating_add(output_bytes);
                    self.pending_outputs.push_front(output);
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        self.publish_status();
        Ok(())
    }

    async fn expire_pending_candidate(&mut self) -> Result<(), ClientError> {
        let Some(pending) = self.pending_candidate.as_ref() else {
            return Ok(());
        };
        let attempt = pending.attempt.clone();
        let recovery = pending.recovery;
        let evidence =
            self.close_candidate_resources()
                .await
                .ok_or_else(|| ClientError::Transport {
                    scope: "candidate data carrier",
                    detail: "candidate deadline elapsed without closure evidence".to_owned(),
                })?;
        if recovery {
            self.finish_recovery_candidate_loss(attempt, evidence).await
        } else {
            self.defer_candidate_abort(attempt, evidence, CandidateLoss::Deadline)
        }
    }

    /// Whether the rotation candidate's opened socket has closed while its
    /// `DATA_READY` is still awaited (task row E1-41).
    ///
    /// Nothing reads a candidate before it is installed, so an ingress that
    /// upgraded and then could not route, and closed the socket without a
    /// frame, was noticed only at the candidate deadline.  The socket is
    /// polled here without waiting, on the deadline poll.  A relay sends
    /// nothing on a candidate before the connector's own fences, so any
    /// frame other than a WebSocket ping or pong is treated as the loss of
    /// the candidate, not delivered.
    ///
    /// Only on a session that can report the loss (see
    /// `reports_candidate_failure`), only for a rotation candidate, and
    /// only in `Preparing`.
    fn poll_unattached_candidate(&mut self) -> bool {
        if !self.reports_candidate_failure || self.rotation.phase() != RotationPhase::Preparing {
            return false;
        }
        let Some(pending) = self.pending_candidate.as_mut() else {
            return false;
        };
        if pending.recovery {
            return false;
        }
        let Some(socket) = pending.state.awaiting_ready_socket() else {
            return false;
        };
        // A bounded number of keepalive frames may be skipped in one poll.
        for _ in 0..4 {
            match futures_util::FutureExt::now_or_never(socket.next()) {
                None => return false,
                Some(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => {}
                Some(_) => return true,
            }
        }
        false
    }

    /// Close a rotation candidate whose socket closed before `DATA_READY`
    /// and hand its closure to `defer_candidate_abort`.
    async fn lose_unattached_candidate(&mut self) -> Result<(), ClientError> {
        let Some(pending) = self.pending_candidate.take() else {
            return Ok(());
        };
        let (attempt, dial, socket) = pending.into_resources();
        // The dial task delivered this socket and has nothing left to do.
        let _ = tokio::time::timeout(M2_CLOSE_TIMEOUT, dial).await;
        let connection_id = attempt.new_connection_id.clone();
        let evidence = match socket {
            Some(socket) => close_unattached_socket(*socket, connection_id).await,
            None => ClosureEvidence {
                connection_id,
                local_closed: true,
                peer_closed: false,
            },
        };
        self.defer_candidate_abort(attempt, evidence, CandidateLoss::Closed)
    }

    /// Tell the owner that this attempt's candidate is closed and will not
    /// attach, so it decides `ROTATE_ABORT` now and not at its candidate
    /// handshake deadline (task rows E1-41, E1-51).
    ///
    /// Sent at most once an attempt, only where the owner's WELCOME listed
    /// the feature, and only in `Preparing`: once the candidate is installed
    /// and QUIESCE has begun the owner holds the candidate itself and sees
    /// its close.  The caller has already closed the candidate locally, so
    /// the report is true when it is sent.  It is advisory: a full control
    /// queue drops it and the attempt is left to the owner's deadline, as it
    /// was before the message existed.
    fn report_candidate_failure(
        &mut self,
        attempt: &RotationAttemptIdentity,
        loss: CandidateLoss,
    ) -> Result<(), ClientError> {
        let Some(reason) = loss.report_reason() else {
            return Ok(());
        };
        if !self.reports_candidate_failure
            || self.rotation.phase() != RotationPhase::Preparing
            || self.candidate_failure_reported.as_ref() == Some(attempt)
        {
            return Ok(());
        }
        let report = ControlMessage::RotateCandidateFailed(RotateCandidateFailed {
            message_id: message_id(),
            attempt: attempt.clone(),
            reason: reason.to_owned(),
        });
        match self.send_control(report, None) {
            Ok(()) => {
                self.candidate_failure_reported = Some(attempt.clone());
                Ok(())
            }
            Err(ClientError::QueueLimit) => Ok(()),
            Err(error) => Err(error),
        }
    }

    async fn close_candidate_resources(&mut self) -> Option<ClosureEvidence> {
        let mut evidence = None;
        if let Some(candidate) = self.candidate.take() {
            evidence = Some(close_carrier(candidate).await);
        }
        if let Some(pending) = self.pending_candidate.take() {
            let (attempt, dial, socket) = pending.into_resources();
            dial.abort();
            let _joined = dial.await;
            #[cfg(test)]
            tests::c240_actor_loop::dial_joined(match &_joined {
                Ok(()) => true,
                Err(error) => error.is_cancelled(),
            });
            if let Some(socket) = socket {
                evidence =
                    Some(close_unattached_socket(*socket, attempt.new_connection_id.clone()).await);
            } else if evidence.is_none() {
                // Joining the dial task proves that any socket owned inside
                // the handshake future has been dropped.  It cannot prove a
                // peer close, so retain that distinction in diagnostics.
                evidence = Some(ClosureEvidence {
                    connection_id: attempt.new_connection_id,
                    local_closed: true,
                    peer_closed: false,
                });
            }
        }
        evidence
    }

    async fn close_all_carriers_for_recovery(
        &mut self,
    ) -> Result<BTreeMap<String, ClosureEvidence>, ClientError> {
        let mut evidence = std::mem::take(&mut self.closed_for_recovery);
        if let Some((_, closed)) = self.pending_candidate_close.take() {
            evidence.insert(closed.connection_id.clone(), closed);
        }
        if let Some(candidate) = self.candidate.take() {
            let closed = close_carrier(candidate).await;
            if !closed.is_complete() {
                return Err(ClientError::Transport {
                    scope: "recovery candidate",
                    detail: "candidate local close could not be joined".to_owned(),
                });
            }
            evidence.insert(closed.connection_id.clone(), closed);
        }
        if let Some(retiring) = self.retiring.take() {
            let closed = close_carrier(retiring).await;
            if !closed.is_complete() {
                return Err(ClientError::Transport {
                    scope: "recovery retiring carrier",
                    detail: "retiring local close could not be joined".to_owned(),
                });
            }
            evidence.insert(closed.connection_id.clone(), closed);
        }
        let carried_controls = std::mem::take(&mut self.active.pending_controls);
        let active = std::mem::replace(&mut self.active, recovery_placeholder(carried_controls));
        if active.reader.is_some() || active.writer.is_some() {
            let closed = close_carrier(active).await;
            if !closed.is_complete() {
                return Err(ClientError::Transport {
                    scope: "recovery active carrier",
                    detail: "active local close could not be joined".to_owned(),
                });
            }
            evidence.insert(closed.connection_id.clone(), closed);
        }
        if let Some(pending) = self.pending_candidate.take() {
            let (attempt, dial, socket) = pending.into_resources();
            dial.abort();
            let _ = dial.await;
            // A cancelled and joined dial owns no socket.  It still has
            // a reserved physical identity in RotationState and must be
            // included in the bilateral closure attestation.
            evidence
                .entry(attempt.new_connection_id.clone())
                .or_insert(ClosureEvidence {
                    connection_id: attempt.new_connection_id.clone(),
                    local_closed: true,
                    peer_closed: false,
                });
            if let Some(socket) = socket {
                let closed =
                    close_unattached_socket(*socket, attempt.new_connection_id.clone()).await;
                if !closed.is_complete() {
                    return Err(ClientError::Transport {
                        scope: "recovery pending carrier",
                        detail: "pending local close could not be joined".to_owned(),
                    });
                }
                evidence.insert(closed.connection_id.clone(), closed);
            }
        }
        Ok(evidence)
    }

    /// Record this connector's side of a candidate's closure and await the
    /// owner's ROTATE_ABORT.
    ///
    /// `never_upgraded` is true only when no dial of this candidate ever
    /// completed the upgrade: every one was answered `429` or `503` before
    /// it (task row E1-34, `candidate_redial`).  Each request carried the
    /// ticket, but a relay gives those answers before it reads or redeems
    /// one (`candidate_redial::DialFailure::RefusedBeforeUpgrade`), so no
    /// relay attached a candidate for this attempt, the owner received no
    /// candidate DATA_READY, and it can send neither ROTATE_QUIESCE nor
    /// ROTATE_COMMIT: both follow DATA_READY.  No fence exists and none can
    /// be in flight, and the old carrier is the only data socket.  That is
    /// the state the attempt was in while the dials were still being
    /// refused, in which admission stays open, so it stays open here too,
    /// in `Preparing` only.  The redials end before this connector's
    /// candidate handshake deadline, so freezing here instead refused every
    /// OPEN the owner forwarded from the give-up until the owner's
    /// ROTATE_ABORT at that deadline.
    ///
    /// What still freezes, by design: the owner's ROTATE_ABORT, until its
    /// final ROTATE_ABORTED (`handle_rotate_abort`); this connector's own
    /// handshake deadline, on entering `Aborting`
    /// (`handle_rotation_deadline`), if the owner's ROTATE_ABORT has not
    /// arrived by then; the candidate's deadline expiring with the dial
    /// task still running (`expire_pending_candidate`); and every candidate
    /// failure that is not a refusal throughout, including a last dial cut
    /// at its bound, because a relay may have redeemed the ticket and the
    /// QUIESCE may be on the wire.
    fn defer_candidate_abort(
        &mut self,
        attempt: RotationAttemptIdentity,
        evidence: ClosureEvidence,
        loss: CandidateLoss,
    ) -> Result<(), ClientError> {
        if !evidence.local_closed {
            return Err(ClientError::Transport {
                scope: "candidate data carrier",
                detail: "candidate local closure was not confirmed".to_owned(),
            });
        }
        if self
            .rotation
            .status()
            .attempt
            .as_ref()
            .is_none_or(|current| current != &attempt)
        {
            return Err(ClientError::Protocol(
                "candidate closure attempt no longer matches rotation".to_owned(),
            ));
        }
        if !matches!(
            self.rotation.phase(),
            RotationPhase::Preparing
                | RotationPhase::Quiescing
                | RotationPhase::Draining
                | RotationPhase::Aborting
        ) {
            return Err(ClientError::Transport {
                scope: "candidate data carrier",
                detail: "candidate closed after activation decision".to_owned(),
            });
        }
        if let Some((existing, _)) = self.pending_candidate_close.as_ref()
            && existing != &attempt
        {
            return Err(ClientError::Protocol(
                "multiple candidate closures share one rotation attempt".to_owned(),
            ));
        }
        // The candidate is closed on this side; say so before anything
        // else, so the owner's decision is not waiting on this handler.
        self.report_candidate_failure(&attempt, loss)?;
        self.pending_candidate_close = Some((attempt, evidence));
        self.pending_candidate = None;
        if loss == CandidateLoss::RefusedBeforeUpgrade
            && self.rotation.phase() == RotationPhase::Preparing
        {
            // Nothing was lost: see above.
            self.publish_status();
            return Ok(());
        }
        // The old carrier remains authoritative, but no new sequenced frame
        // may pass while the owner decides ABORT.  Bounded adapter output is
        // retained in the existing queue and control/auth traffic continues.
        self.admission.apply(AdmissionEvent::Freeze);
        self.publish_status();
        Ok(())
    }

    async fn finish_recovery_candidate_loss(
        &mut self,
        attempt: RotationAttemptIdentity,
        evidence: ClosureEvidence,
    ) -> Result<(), ClientError> {
        if self.recovery.is_none() || self.rotation.phase() != RotationPhase::Recovering {
            return Err(ClientError::Transport {
                scope: "recovery candidate",
                detail: "candidate carrier closed outside recovery".to_owned(),
            });
        }
        if !evidence.is_complete() {
            return Err(ClientError::Transport {
                scope: "recovery candidate",
                detail: "candidate local close could not be joined".to_owned(),
            });
        }
        self.rotation
            .candidate_closed(
                &attempt,
                RotationSide::Connector,
                evidence.clone(),
                self.now_ms(),
            )
            .map_err(|error| {
                ClientError::Protocol(format!("recovery candidate closure rejected: {error}"))
            })?;
        self.closed_for_recovery
            .insert(evidence.connection_id.clone(), evidence);
        // The phase deadline belonged to the candidate that is now closed.
        // Left armed, it ended the whole episode at the next maintenance
        // tick although the candidate it bounded was already released and
        // the episode still had budget (E1-33): a candidate the coordinator
        // never saw attach is retried by the coordinator, and the connector
        // has to be there for that RECOVERY_BEGIN.  The wait is bounded by
        // the episode deadline, which `handle_rotation_deadline` enforces.
        if let Some(recovery) = self.recovery.as_mut() {
            recovery.attempt_deadline_ms = None;
        }
        // `candidate_closed` records only this connector's side of the
        // bilateral closure.  RotationState still owns the physical
        // allocation until the next RECOVERY_BEGIN consumes this evidence via
        // `close_for_recovery`; do not mark it released before that handoff.
        if let Some(pending) = self.pending_candidate.take() {
            let (attempt, dial, socket) = pending.into_resources();
            dial.abort();
            let _ = dial.await;
            if let Some(socket) = socket {
                let _ = close_unattached_socket(*socket, attempt.new_connection_id).await;
            }
        }
        self.admission.apply(AdmissionEvent::Freeze);
        self.publish_status();
        Ok(())
    }

    async fn mark_carrier_closed(
        &mut self,
        key: &CarrierKey,
        _local_closed: bool,
        _peer_closed: bool,
    ) -> Result<(), ClientError> {
        if self
            .retiring
            .as_ref()
            .is_some_and(|carrier| carrier.key == *key)
        {
            return Ok(());
        }
        if self
            .candidate
            .as_ref()
            .is_some_and(|carrier| carrier.key == *key)
        {
            let candidate = self.candidate.take().expect("candidate checked above");
            let attempt = self
                .pending_candidate
                .as_ref()
                .map(|pending| pending.attempt.clone())
                .or_else(|| self.rotation.status().attempt)
                .ok_or_else(|| {
                    ClientError::Protocol("candidate closed without an attempt".to_owned())
                })?;
            let mut evidence = close_carrier(candidate).await;
            evidence.peer_closed |= _peer_closed;
            if self.recovery.is_some() {
                return self.finish_recovery_candidate_loss(attempt, evidence).await;
            }
            return self.defer_candidate_abort(attempt, evidence, CandidateLoss::Closed);
        }
        if self.active.key == *key {
            let carried_controls = std::mem::take(&mut self.active.pending_controls);
            let active =
                std::mem::replace(&mut self.active, recovery_placeholder(carried_controls));
            let evidence = close_carrier(active).await;
            if !evidence.is_complete() {
                return Err(ClientError::Transport {
                    scope: "active data carrier",
                    detail: "active carrier close could not be joined".to_owned(),
                });
            }
            self.closed_for_recovery
                .insert(evidence.connection_id.clone(), evidence);
            // Nothing can serve a new stream once the active carrier is gone:
            // it has been replaced by a placeholder until recovery.  Refuse
            // admission in every phase, not only `Active` -- since M7-C97 the
            // `Retiring` phase admits too, and a candidate that died after
            // COMMIT would otherwise keep admitting until RECOVERY_BEGIN.
            // Likewise nothing can carry a sequenced write: since M7-C98 the
            // writer runs in `Retiring` too, so freeze it in every phase
            // rather than let an output reach the placeholder.
            self.admission.apply(AdmissionEvent::Freeze);
            if !self.recovery_requested && self.rotation.phase() == RotationPhase::Active {
                self.recovery_requested = true;
                self.admission.apply(AdmissionEvent::Freeze);
                let request = ControlMessage::RotateRequest(RotateRequest {
                    message_id: message_id(),
                    reply_to: String::new(),
                    session_id: self.session.session_id.clone(),
                    epoch: self.session.epoch,
                    owner_id: self.owner_id.clone(),
                    generation: key.generation,
                    connection_id: key.connection_id.clone(),
                    desired_interval_ms: None,
                    reason: Some("data_loss".to_owned()),
                });
                self.send_critical_control(request, None)?;
            }
            self.publish_status();
            return Ok(());
        }
        Ok(())
    }

    async fn close_all_carriers(&mut self) {
        if let Some(candidate) = self.candidate.take() {
            let _ = close_carrier(candidate).await;
        }
        if let Some(retiring) = self.retiring.take() {
            let _ = close_carrier(retiring).await;
        }
        let active = std::mem::replace(
            &mut self.active,
            Carrier {
                key: CarrierKey::new(0, "shutdown"),
                local_addr: None,
                tx: mpsc::channel(1).0,
                pending_controls: BTreeMap::new(),
                reader_cancel: CancellationToken::new(),
                reader: None,
                writer: None,
            },
        );
        let _ = close_carrier(active).await;
        if let Some(pending) = self.pending_candidate.take() {
            let (attempt, dial, socket) = pending.into_resources();
            dial.abort();
            let _joined = dial.await;
            #[cfg(test)]
            tests::c240_actor_loop::dial_joined(match &_joined {
                Ok(()) => true,
                Err(error) => error.is_cancelled(),
            });
            if let Some(socket) = socket {
                let _ = close_unattached_socket(*socket, attempt.new_connection_id).await;
            }
        }
    }
}

async fn close_unattached_socket(
    mut socket: ClientWebSocket,
    connection_id: String,
) -> ClosureEvidence {
    let close_completed = tokio::time::timeout(M2_CLOSE_TIMEOUT, socket.close(None))
        .await
        .is_ok();
    // Dropping the owned socket after the bounded close attempt is the local
    // teardown proof even when the peer does not complete a WebSocket close
    // handshake.  Keep the graceful result separate for diagnostics.
    let local_closed = true;
    let peer_closed = if close_completed {
        matches!(
            tokio::time::timeout(M2_CLOSE_TIMEOUT, async {
                loop {
                    match socket.next().await {
                        Some(Ok(Message::Close(_))) | None => break true,
                        Some(Ok(_)) => continue,
                        Some(Err(_)) => break true,
                    }
                }
            })
            .await,
            Ok(true)
        )
    } else {
        false
    };
    ClosureEvidence {
        connection_id,
        local_closed,
        peer_closed,
    }
}

fn direction_index(direction: Direction) -> usize {
    match direction {
        Direction::RelayToConnector => 0,
        Direction::ConnectorToRelay => 1,
    }
}

fn direction_snapshot_from_resume(state: &ResumeDirectionState) -> DirectionSnapshot {
    DirectionSnapshot {
        last_emitted: state.last_emitted,
        peer_acked: state.peer_acked,
        recv_contiguous: state.recv_contiguous,
        delivered_contiguous: state.delivered_contiguous,
        send_credit: state.send_credit,
        sent_bytes: state.sent_bytes,
        receive_credit: state.receive_credit,
        received_bytes: state.received_bytes,
        send_terminal: state.send_terminal.map(Into::into),
        send_terminal_sequence: state.send_terminal_sequence(),
        receive_terminal: state.receive_terminal.map(Into::into),
        receive_terminal_sequence: state.receive_terminal_sequence(),
        replay_floor: state.replay_floor,
        replay_bytes: 0,
        reorder_frames: 0,
        reorder_bytes: 0,
    }
}

fn no_stream_forget_state(stream_id: u64) -> ResumeDirectionState {
    ResumeDirectionState {
        stream_id,
        ..ResumeDirectionState::default()
    }
}

async fn join_carrier_task(mut task: JoinHandle<()>) -> bool {
    join_carrier_task_with_timeout(&mut task, M2_CLOSE_TIMEOUT).await
}

async fn join_carrier_task_with_timeout(task: &mut JoinHandle<()>, timeout: Duration) -> bool {
    match tokio::time::timeout(timeout, &mut *task).await {
        Ok(_joined) => {
            #[cfg(test)]
            tests::c240_actor_loop::carrier_task_joined(_joined.is_ok());
            true
        }
        Err(_) => {
            #[cfg(test)]
            tests::c240_actor_loop::carrier_task_joined(false);
            // A timed-out task still owns the sink until it is explicitly
            // aborted and joined.  Dropping the handle here would detach the
            // task and invalidate the local-closure evidence.
            task.abort();
            let _ = task.await;
            true
        }
    }
}

async fn close_carrier(mut carrier: Carrier) -> ClosureEvidence {
    let connection_id = carrier.key.connection_id.clone();
    carrier.reader_cancel.cancel();
    let (reply, wait) = oneshot::channel();
    let sent_close = matches!(
        tokio::time::timeout(
            M2_CLOSE_TIMEOUT,
            carrier.tx.send(CarrierCommand::Close(reply))
        )
        .await,
        Ok(Ok(()))
    );
    // The writer can exit on the session's cancellation while this Close is
    // being queued.  tokio's receiver drains its queue when it is dropped,
    // but a send that reserved its slot before the drop and stores its value
    // after the drain leaves the Close stranded until the last sender (held
    // here) is dropped, so its reply never comes.  A finished writer answers
    // no command, so its completion ends the wait as well (task row
    // M6-C158); without this, shutdown waited the whole close timeout.
    let mut writer_finished = false;
    let _writer_closed = if sent_close {
        match carrier.writer.as_mut() {
            Some(writer) => tokio::time::timeout(M2_CLOSE_TIMEOUT, async {
                tokio::select! {
                    biased;
                    reply = wait => reply.is_ok(),
                    _joined = writer => {
                        #[cfg(test)]
                        tests::c240_actor_loop::carrier_task_joined(_joined.is_ok());
                        writer_finished = true;
                        false
                    }
                }
            })
            .await
            .unwrap_or(false),
            None => tokio::time::timeout(M2_CLOSE_TIMEOUT, wait).await.is_ok(),
        }
    } else {
        false
    };
    // A writer whose completion was observed above has been joined; its
    // handle must not be polled again.
    if writer_finished {
        carrier.writer = None;
    }
    let writer_joined = if let Some(writer) = carrier.writer.take() {
        join_carrier_task(writer).await
    } else {
        true
    };
    let reader_joined = if let Some(reader) = carrier.reader.take() {
        join_carrier_task(reader).await
    } else {
        true
    };
    #[cfg(test)]
    tests::c240_actor_loop::carrier_closed(&connection_id, writer_joined && reader_joined);
    ClosureEvidence {
        connection_id,
        // Joining both carrier tasks proves that no local task still owns the
        // socket.  This remains true for the forced abort path above; peer
        // closure is tracked separately by the protocol handshake.
        local_closed: writer_joined && reader_joined,
        peer_closed: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) mod c240_actor_loop;
    mod c240_queue_boundary;
    mod e1_31_forget_behind_refresh;
    #[cfg(unix)]
    mod fs_report_retirement;
    mod retained_output_accounting;
    use crate::test_hooks;
    use futures_util::{SinkExt, StreamExt};
    use std::sync::{Arc, atomic::AtomicBool};
    use tokio::{
        net::{TcpListener, TcpStream},
        sync::{Notify, watch},
        time::timeout,
    };
    use tokio_tungstenite::{WebSocketStream, accept_async, connect_async};

    const TEST_OWNER_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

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
        let cancellation = CancellationToken::new();
        let config = RuntimeConfig::default();
        let session = SessionInfo {
            session_id: "session".to_owned(),
            epoch: 1,
            generation: 1,
        };
        let owner_id = "owner".to_owned();
        let active_key = CarrierKey::new(session.generation, "active");
        let (tx, receiver) = mpsc::channel(capacity);
        let active = Carrier {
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
        let (control_queue, control_receiver) = OutboundQueue::new(
            control_capacity,
            M2_CONTROL_QUEUE_BYTES,
            cancellation.clone(),
        );
        let data_budget = Arc::new(QueueBudget {
            bytes: std::sync::atomic::AtomicUsize::new(0),
            maximum: config.limits.max_queue_bytes,
        });
        let (status, _status_receiver) = watch::channel(ConnectionStatus::default());
        let (events, _event_receiver) = mpsc::channel(M2_EVENT_CAPACITY);
        let open_journal = OpenJournal::new(
            retained_stream_limit(config.limits.max_streams).max(1),
            config.limits.max_queue_bytes.min(MAX_JOURNAL_BYTES),
        );
        let pending_open_budget = Arc::new(QueueBudget {
            bytes: std::sync::atomic::AtomicUsize::new(0),
            maximum: pending_open_budget_max(
                config.limits.max_streams,
                config.limits.max_queue_bytes,
            ),
        });
        let actor = M2Actor {
            config,
            session,
            owner_id,
            owner_fence: None,
            rotation,
            control_queue,
            pending_critical_controls: VecDeque::new(),
            pending_critical_control_bytes: 0,
            data_budget,
            events,
            http_handlers: HttpHandlers::default(),
            http_requests: mpsc::channel(1).0,
            active,
            candidate: None,
            retiring: None,
            pending_candidate: None,
            pending_candidate_close: None,
            reports_candidate_failure: false,
            candidate_failure_reported: None,
            recovery: None,
            completed_recovery: None,
            control_journal: None,
            rotation_journal: None,
            rotation_journal_attempt: None,
            rotation_journal_deadline_ms: None,
            rotation_prepare_message_id: None,
            phase_ids: RotationPhaseMessageIds::default(),
            rotation_reply_cache: BTreeMap::new(),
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
            streams: BTreeMap::new(),
            open_journal,
            pending_open_budget,
            pending_open: None,
            pending_open_queue: VecDeque::new(),
            pending_authorization_refreshes: BTreeMap::new(),
            admission: Admission::Open,
            auth_expired_streams: 0,
            open_refusals_sent: crate::OpenRefusalCounts::default(),
            #[cfg(test)]
            expire_stream_calls: 0,
            #[cfg(test)]
            published_statuses: mpsc::unbounded_channel(),
            published_history: Vec::new(),
            pending_outputs: VecDeque::new(),
            pending_output_bytes: 0,
            peer_fence: None,
            local_fence: None,
            sent_drain_proof: false,
            quiesce: QuiesceStep::Idle,
            pending_retire: None,
            pending_forgets: BTreeMap::new(),
            open_retention_exhausted_since: None,
            open_retention_paused_at: None,
            #[cfg(test)]
            read_gate_probe: None,
            forgotten_stream_through: 0,
            retired_streams: RetiredStreamIds::default(),
            peer_fence_message_id: None,
            rotation_started: Instant::now(),
            rotations_completed: 0,
            socket_receive_timeouts: 0,
            late_candidate_readiness_ignored: 0,
            fs_counters: crate::FsCounters::default(),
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

    /// The candidate lifecycle's whole transition table: every legal
    /// transition, and every other (state, event) pair refused with the
    /// state unchanged and a carried socket handed back.
    #[test]
    fn candidate_state_transition_table_is_exact() {
        use super::candidate_state::IllegalCandidateTransition;
        type State = CandidateState<u8>;
        fn after(events: &[CandidateEvent<u8>]) -> State {
            let mut state = State::dialing();
            for event in events {
                let event = match event {
                    CandidateEvent::SocketOpened(socket) => CandidateEvent::SocketOpened(*socket),
                    CandidateEvent::ReadyAcked => CandidateEvent::ReadyAcked,
                    CandidateEvent::Install => CandidateEvent::Install,
                };
                state.transition(event).expect("legal path");
            }
            state
        }
        let opened = || CandidateEvent::SocketOpened(7u8);
        let dialing = || after(&[]);
        let socket_open = || after(&[opened()]);
        let ready_acked = || after(&[CandidateEvent::ReadyAcked]);
        let installable = || after(&[opened(), CandidateEvent::ReadyAcked]);
        let installed = || {
            after(&[
                CandidateEvent::ReadyAcked,
                opened(),
                CandidateEvent::Install,
            ])
        };

        // Legal transitions, in either arrival order.
        assert_eq!(dialing().name(), "dialing");
        assert_eq!(socket_open().name(), "socket_open");
        assert_eq!(ready_acked().name(), "ready_acked");
        assert_eq!(installable().name(), "installable");
        assert_eq!(
            after(&[CandidateEvent::ReadyAcked, opened()]),
            installable(),
            "either arrival order reaches the same installable state"
        );
        assert_eq!(installed().name(), "installed");
        let mut state = installable();
        assert!(state.is_installable());
        assert_eq!(state.transition(CandidateEvent::Install), Ok(Some(7)));
        assert!(!state.is_installable());
        assert_eq!(state.into_socket(), None, "an installed socket is gone");

        // Only `Installable` is installable, and only socket-holding states
        // give a socket back when the candidate is given up.
        for (state, holds) in [
            (dialing(), None),
            (socket_open(), Some(7)),
            (ready_acked(), None),
            (installable(), Some(7)),
            (installed(), None),
        ] {
            assert_eq!(state.is_installable(), state.name() == "installable");
            assert_eq!(state.into_socket(), holds);
        }

        // Every other pair is refused and leaves the state as it was.
        type Make = fn() -> CandidateEvent<u8>;
        let second: Make = || CandidateEvent::SocketOpened(9);
        let ready: Make = || CandidateEvent::ReadyAcked;
        let install: Make = || CandidateEvent::Install;
        let illegal: [(State, Make, &str, Option<u8>); 10] = [
            (dialing(), install, "install", None),
            (socket_open(), second, "socket_opened", Some(9)),
            (socket_open(), install, "install", None),
            (ready_acked(), ready, "ready_acked", None),
            (ready_acked(), install, "install", None),
            (installable(), second, "socket_opened", Some(9)),
            (installable(), ready, "ready_acked", None),
            (installed(), second, "socket_opened", Some(9)),
            (installed(), ready, "ready_acked", None),
            (installed(), install, "install", None),
        ];
        for (mut state, event, name, socket) in illegal {
            let from = state.name();
            let held = match from {
                "socket_open" | "installable" => Some(7),
                _ => None,
            };
            assert_eq!(
                state.transition(event()),
                Err(IllegalCandidateTransition {
                    from,
                    event: name,
                    socket,
                }),
                "{from} must refuse {name}"
            );
            assert_eq!(state.name(), from, "a refused event changes nothing");
            assert_eq!(state.into_socket(), held, "the held socket is kept");
        }
    }

    /// A retained FORGET's proof has one transition: awaited to validated.
    #[test]
    fn forget_proof_converges_once_and_only_from_awaiting() {
        let deadline = Instant::now();
        let mut proof = ForgetProof::Awaiting { deadline };
        assert!(proof.pending());
        assert_eq!(proof.deadline(), Some(deadline));
        assert_eq!(proof.converged(), Ok(()));
        assert_eq!(proof, ForgetProof::Validated);
        assert!(!proof.pending());
        assert_eq!(proof.deadline(), None, "a validated proof has no deadline");
        assert_eq!(proof.converged(), Err(ForgetProofAlreadyValidated));
        assert_eq!(proof, ForgetProof::Validated, "a refusal changes nothing");
    }

    fn last_published_status(actor: &mut M2Actor) -> ConnectionStatus {
        published_statuses(actor)
            .last()
            .cloned()
            .expect("a status was published")
    }

    /// M7-C167: every OPEN refusal the connector sends is counted under its
    /// fixed code in the published status, once per refusal, and the status
    /// carries no reason text.
    #[tokio::test]
    async fn m7c167_sent_open_refusals_are_counted_by_code_in_the_status() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        assert_eq!(
            actor.open_refusals_sent,
            crate::OpenRefusalCounts::default()
        );

        // A draining connector refuses GOAWAY "connector is draining"
        // (journaled path).
        actor.admission.apply(AdmissionEvent::GoAway);
        for stream_id in [9, 11] {
            actor
                .handle_control(ControlMessage::Open(test_open(stream_id)))
                .await
                .expect("a draining connector refuses the OPEN");
        }
        let refused: Vec<_> = drain_control_messages(&mut control_receiver)
            .into_iter()
            .filter_map(|message| match message {
                ControlMessage::Rejected(rejected) => Some(rejected.code),
                _ => None,
            })
            .collect();
        assert_eq!(refused, ["GOAWAY", "GOAWAY"]);
        let status = last_published_status(&mut actor);
        assert_eq!(status.open_refusals_sent.get("GOAWAY"), Some(2));

        // A retried OPEN answered from the journal is not a new refusal.
        actor
            .handle_control(ControlMessage::Open(test_open(9)))
            .await
            .expect("a retried OPEN is answered from the journal");
        let replayed = drain_control_messages(&mut control_receiver);
        assert!(
            replayed
                .iter()
                .any(|message| matches!(message, ControlMessage::Rejected(rejected) if rejected.stream_id == 9)),
            "the retry is answered with the stored refusal"
        );
        assert_eq!(
            last_published_status(&mut actor)
                .open_refusals_sent
                .get("GOAWAY"),
            Some(2)
        );

        // A stream past the retry horizon is refused STREAM_EXISTS without
        // journaling (the other send path).
        actor.forgotten_stream_through = 5;
        actor
            .handle_control(ControlMessage::Open(test_open(3)))
            .await
            .expect("a forgotten stream is refused");
        let status = last_published_status(&mut actor);
        let counts: Vec<_> = status.open_refusals_sent.iter().collect();
        assert_eq!(
            counts,
            [
                ("GOAWAY", 2),
                ("RESOURCE_EXHAUSTED", 0),
                ("EXPORT_DENIED", 0),
                ("OPERATION_DENIED", 0),
                ("STREAM_EXISTS", 1),
                ("STALE_REQUEST", 0),
                ("AUTHORIZATION_EXPIRED", 0),
                ("CANCELLED", 0),
            ]
        );
        assert_eq!(status.open_refusals_sent.get("goaway"), None);
        assert_eq!(status.open_refusals_sent.get("connector is draining"), None);
        let rendered = format!("{:?}", status.open_refusals_sent);
        for refusal in tunnel_protocol::open_refusal::ALL {
            assert!(
                !rendered.contains(refusal.reason()) && !rendered.contains(refusal.category()),
                "the counter carries no reason text or category: {rendered}"
            );
        }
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

    #[tokio::test]
    async fn terminal_stream_does_not_consume_active_open_capacity() {
        let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let mut terminal = test_stream();
        terminal
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("an open response direction accepts its FIN");
        actor.streams.insert(1, terminal);
        for stream_id in 2..=64 {
            actor.streams.insert(stream_id, test_stream());
        }
        assert_eq!(actor.streams.len(), 64);
        assert_eq!(
            actor
                .streams
                .values()
                .filter(|stream| !stream.terminal())
                .count(),
            63
        );
        for stream_id in 1..=64 {
            let open = test_open(stream_id);
            let canonical = encode_control(&ControlMessage::Open(open.clone()))
                .expect("test OPEN should encode");
            assert!(matches!(
                actor.open_journal.observe(
                    &open.message_id,
                    &canonical,
                    open.stream_id,
                    &open.operation_id,
                ),
                Ok(OpenJournalObservation::New)
            ));
        }
        assert_eq!(actor.open_journal.active_entries, 64);

        let open = test_open(65);
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("one terminal entry must leave one active OPEN slot");
        assert!(actor.streams.contains_key(&open.stream_id));
    }

    #[tokio::test]
    async fn retained_terminal_table_has_a_separate_bounded_limit() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        for stream_id in 1..=128 {
            let mut stream = test_stream();
            if stream_id > 63 {
                stream
                    .output
                    .transition(OutputEvent::FinSequenced)
                    .expect("an open response direction accepts its FIN");
            }
            actor.streams.insert(stream_id, stream);
        }
        assert_eq!(
            actor
                .streams
                .values()
                .filter(|stream| !stream.terminal())
                .count(),
            63
        );
        assert_eq!(actor.streams.len(), 128);

        let open = test_open(129);
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("retained-table exhaustion must be a typed rejection");
        assert!(!actor.streams.contains_key(&open.stream_id));
        assert!(matches!(
            drain_control_messages(&mut control_receiver).last(),
            Some(ControlMessage::Rejected(rejected))
                if rejected.code == "RESOURCE_EXHAUSTED"
                    && rejected.stream_id == open.stream_id
        ));
    }

    #[tokio::test]
    async fn open_burst_defers_without_half_admission_and_delivers_after_writer_drain() {
        let (mut actor, active_key, mut carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        fill_control_queue_before_open(&mut actor)
            .await
            .expect("initial OPEN burst should be admitted");
        assert_eq!(control_receiver.len(), 15);
        let queued_bytes_before_open = actor.control_queue.budget.current();
        let result = actor
            .handle_control(ControlMessage::Open(test_open(9)))
            .await;
        result.expect("queue pressure should defer one bounded OPEN");
        assert_eq!(control_receiver.len(), 15);
        assert_eq!(
            actor.control_queue.budget.current(),
            queued_bytes_before_open
        );
        assert_eq!(actor.streams.len(), 8);
        assert!(actor.streams.contains_key(&1));
        assert!(!actor.streams.contains_key(&9));
        assert!(actor.pending_open.is_some());
        let pending_auth_deadline = actor
            .pending_open
            .as_ref()
            .and_then(|pending| pending.authorization.as_ref())
            .map(|authorization| authorization.auth_deadline.monotonic)
            .expect("valid deferred OPEN should retain its challenge deadline");
        let pending_operation_deadline = actor
            .pending_open
            .as_ref()
            .expect("pending OPEN should retain its operation deadline")
            .operation_deadline
            .monotonic;
        assert_eq!(actor.active.key, active_key);
        assert!(actor.candidate.is_none());
        assert!(actor.retiring.is_none());

        // The carrier remains live while the control writer drains the two
        // slots required by one OPEN. The operation deadline is anchored at
        // receipt, and the first challenge deadline is retained rather than
        // regenerated while the pair waits for bounded queue capacity.
        assert!(matches!(
            carrier_receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        control_receiver
            .try_recv()
            .expect("first queued control response should drain");
        control_receiver
            .try_recv()
            .expect("second queued control response should drain");
        assert_eq!(control_receiver.len(), 13);
        actor
            .flush_pending_open()
            .expect("drained queue should admit the deferred OPEN");
        assert!(actor.pending_open.is_none());
        assert_eq!(actor.streams.len(), 9);
        assert!(actor.streams.contains_key(&9));
        assert_eq!(control_receiver.len(), 15);
        assert_eq!(actor.active.key, active_key);
        assert!(matches!(
            carrier_receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        let stream = actor.streams.get(&9).expect("deferred stream admitted");
        assert!(stream.auth.refresh_in_flight());
        assert_eq!(
            stream.auth.deadline.monotonic, pending_auth_deadline,
            "admission retry must not refresh the authorization deadline"
        );
        assert_eq!(
            stream.auth.operation_deadline.monotonic, pending_operation_deadline,
            "admission retry must not refresh the operation deadline"
        );
        assert!(
            !stream
                .auth
                .deadline
                .expired_at(Instant::now(), SystemTime::now())
        );

        let mut queued_messages = Vec::new();
        while let Ok(item) = control_receiver.try_recv() {
            let Message::Text(text) = &item.message else {
                continue;
            };
            queued_messages
                .push(decode_control(text.as_bytes()).expect("queued control JSON should decode"));
        }
        assert!(matches!(
            queued_messages.get(queued_messages.len().saturating_sub(2)),
            Some(ControlMessage::Opened(opened)) if opened.stream_id == 9
        ));
        assert!(matches!(
            queued_messages.last(),
            Some(ControlMessage::AuthorizationChallenge(challenge)) if challenge.stream_id == 9
        ));
        assert_eq!(actor.control_queue.budget.current(), 0);
    }

    #[tokio::test]
    async fn pending_open_fifo_preserves_deadlines_and_admits_without_protocol_failure() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        fill_control_queue_before_open(&mut actor)
            .await
            .expect("initial OPEN burst should be admitted");
        actor
            .handle_control(ControlMessage::Open(test_open(9)))
            .await
            .expect("first OPEN should be retained at the atomic pair boundary");
        let first_deadline = actor
            .pending_open
            .as_ref()
            .expect("first deferred OPEN should occupy the atomic head")
            .operation_deadline
            .monotonic;

        actor
            .handle_control(ControlMessage::Open(test_open(10)))
            .await
            .expect("second OPEN should enter the bounded FIFO");
        assert_eq!(actor.pending_open_queue.len(), 1);
        let second_deadline = actor
            .pending_open_queue
            .front()
            .expect("second OPEN should retain its queue entry")
            .operation_deadline
            .monotonic;
        assert!(
            second_deadline >= first_deadline,
            "each queued OPEN must retain its receive-time operation deadline"
        );
        assert_eq!(actor.streams.len(), 8);

        control_receiver
            .try_recv()
            .expect("first queued control response should drain");
        control_receiver
            .try_recv()
            .expect("second queued control response should drain");
        actor
            .flush_pending_open()
            .expect("head OPEN should admit after its pair has room");
        // The same flush goes on to the next queued OPEN (M6-C142); the
        // writer has one slot left, so it becomes the head and waits.
        assert_eq!(
            actor.pending_open.as_ref().map(|open| open.open.stream_id),
            Some(10)
        );
        assert!(actor.pending_open_queue.is_empty());
        assert_eq!(actor.streams.len(), 9);
        assert_eq!(
            actor
                .streams
                .get(&9)
                .expect("head OPEN should be admitted")
                .auth
                .operation_deadline
                .monotonic,
            first_deadline
        );

        control_receiver
            .try_recv()
            .expect("first admitted pair should drain before the FIFO head");
        control_receiver
            .try_recv()
            .expect("second admitted pair should drain before the FIFO head");
        actor
            .flush_pending_open()
            .expect("FIFO OPEN should admit after its pair has room");
        assert!(actor.pending_open.is_none());
        assert!(actor.pending_open_queue.is_empty());
        assert_eq!(actor.streams.len(), 10);
        assert_eq!(
            actor
                .streams
                .get(&10)
                .expect("FIFO OPEN should be admitted")
                .auth
                .operation_deadline
                .monotonic,
            second_deadline
        );
    }

    #[tokio::test]
    async fn deferred_open_refuses_after_drain_without_closing_existing_carrier() {
        let (mut actor, active_key, mut carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        fill_control_queue_before_open(&mut actor)
            .await
            .expect("initial OPEN burst should be admitted");
        let queued_bytes_before_open = actor.control_queue.budget.current();
        let result = actor
            .handle_control(ControlMessage::Open(test_open(9)))
            .await;
        result.expect("queue pressure should defer one bounded OPEN");
        assert_eq!(control_receiver.len(), 15);
        assert_eq!(
            actor.control_queue.budget.current(),
            queued_bytes_before_open
        );
        assert_eq!(actor.streams.len(), 8);
        assert!(actor.streams.contains_key(&1));
        assert!(actor.pending_open.is_some());
        control_receiver
            .try_recv()
            .expect("first queued control response should drain");
        control_receiver
            .try_recv()
            .expect("second queued control response should drain");
        actor.admission.apply(AdmissionEvent::GoAway);
        actor
            .flush_pending_open()
            .expect("drained queue should emit a bounded refusal");
        assert!(actor.pending_open.is_none());
        assert_eq!(actor.streams.len(), 8);
        assert!(!actor.streams.contains_key(&9));
        assert_eq!(control_receiver.len(), 14);
        assert_eq!(actor.active.key, active_key);
        assert!(actor.candidate.is_none());
        assert!(actor.retiring.is_none());
        assert!(matches!(
            carrier_receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        let mut rejected_stream = false;
        while let Ok(item) = control_receiver.try_recv() {
            let Message::Text(text) = &item.message else {
                continue;
            };
            if let ControlMessage::Rejected(rejected) =
                decode_control(text.as_bytes()).expect("queued control JSON should decode")
                && rejected.stream_id == 9
            {
                assert_eq!(rejected.code, "GOAWAY");
                rejected_stream = true;
            }
        }
        assert!(
            rejected_stream,
            "deferred OPEN should receive a typed refusal"
        );
        assert_eq!(actor.control_queue.budget.current(), 0);
    }

    #[tokio::test]
    async fn deferred_open_expiry_emits_bounded_refusal_without_admission() {
        let (mut actor, active_key, mut carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        fill_control_queue_before_open(&mut actor)
            .await
            .expect("initial OPEN burst should be admitted");
        actor
            .handle_control(ControlMessage::Open(test_open(9)))
            .await
            .expect("queue pressure should defer one bounded OPEN");
        let pending = actor
            .pending_open
            .as_mut()
            .expect("queue pressure should retain the OPEN");
        let expired_started = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("test instant should support a bounded subtraction");
        let expired_wall = SystemTime::now()
            .checked_sub(Duration::from_secs(1))
            .expect("test wall clock should support a bounded subtraction");
        pending
            .authorization
            .as_mut()
            .expect("valid deferred OPEN should retain its challenge")
            .auth_deadline =
            DualDeadline::new(expired_started, expired_wall, Duration::from_millis(1))
                .expect("expired test deadline should be representable");

        control_receiver
            .try_recv()
            .expect("first queued control response should drain");
        control_receiver
            .try_recv()
            .expect("second queued control response should drain");
        actor
            .flush_pending_open()
            .expect("expired OPEN should receive a bounded refusal");
        assert!(actor.pending_open.is_none());
        assert_eq!(actor.streams.len(), 8);
        assert!(!actor.streams.contains_key(&9));
        assert_eq!(control_receiver.len(), 14);
        assert_eq!(actor.active.key, active_key);
        assert!(matches!(
            carrier_receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        let mut saw_expired = false;
        while let Ok(item) = control_receiver.try_recv() {
            let Message::Text(text) = &item.message else {
                continue;
            };
            if let ControlMessage::Rejected(rejected) =
                decode_control(text.as_bytes()).expect("queued control JSON should decode")
                && rejected.stream_id == 9
            {
                assert_eq!(rejected.code, "AUTHORIZATION_EXPIRED");
                saw_expired = true;
            }
        }
        assert!(saw_expired, "expired OPEN should receive a typed refusal");
        assert_eq!(actor.control_queue.budget.current(), 0);
    }

    /// M6-C88: a stream whose authorization has lapsed is expired once.
    /// Before the fix every later tick selected it again, because the
    /// selection never checked `auth.invalidated`, and re-ran the expiry
    /// until the stream was forgotten -- 235 times for one stream in the
    /// M6-C84 reproduction.
    #[tokio::test]
    async fn a_lapsed_stream_is_expired_once_not_on_every_tick() {
        let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let mut stream = test_stream();
        stream.sequence = StreamState::new(7, 1_024).expect("test stream sequence");
        stream.auth.transition(AuthEvent::Confirm).expect("confirm");
        let past = Instant::now()
            .checked_sub(Duration::from_millis(10))
            .expect("a monotonic instant 10 ms ago");
        stream.auth.deadline = DualDeadline::new(past, SystemTime::now(), Duration::from_millis(1))
            .expect("an already-lapsed deadline");
        actor.streams.insert(7, stream);

        for _ in 0..5 {
            actor
                .refresh_authorizations()
                .await
                .expect("a refresh tick over a lapsed stream");
        }
        assert_eq!(actor.expire_stream_calls, 1, "expired once, then skipped");
        assert_eq!(actor.auth_expired_streams, 1);
        assert!(
            actor
                .streams
                .get(&7)
                .is_none_or(|stream| stream.auth.invalidated())
        );
    }

    /// M4-70 observes the RESET emitted by the real deadline/invalidation
    /// entry points, including a terminal held behind a rotation freeze.
    async fn m4c70_reset_for_cause(local_deadline: Option<bool>, frozen: bool, reason: u16) {
        let (mut actor, _key, mut receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = test_stream();
        stream.sequence = StreamState::new(7, 1_024).expect("stream sequence");
        stream.auth.transition(AuthEvent::Confirm).expect("confirm");
        let live = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
            .expect("live deadline");
        let expired = DualDeadline::new(
            Instant::now() - Duration::from_secs(1),
            SystemTime::now(),
            Duration::from_millis(1),
        )
        .expect("expired deadline");
        stream.auth.deadline = if local_deadline == Some(true) {
            expired
        } else {
            live
        };
        stream.auth.operation_deadline = if local_deadline == Some(false) {
            expired
        } else {
            live
        };
        stream.pending.push_back(BufferedInput::Data(vec![0x2a]));
        stream.pending_bytes = 1;
        actor.streams.insert(7, stream);
        actor.admission.apply(if frozen {
            AdmissionEvent::Freeze
        } else {
            AdmissionEvent::Resume
        });
        if local_deadline.is_some() {
            actor.refresh_authorizations().await.expect("deadline pass");
        } else {
            actor
                .handle_authorization_invalidated(AuthorizationInvalidated::new(
                    "m4c70-invalidation",
                    "session",
                    1,
                    7,
                    "challenge",
                    1,
                    "grant unavailable",
                ))
                .await
                .expect("explicit invalidation");
        }
        assert!(actor.streams[&7].auth.invalidated());
        assert!(actor.streams[&7].pending.is_empty());
        assert_eq!(actor.streams[&7].pending_bytes, 0);
        assert_eq!(actor.pending_output_bytes, 0);
        if frozen {
            assert!(receiver.try_recv().is_err(), "no data writes during freeze");
            assert_eq!(actor.pending_outputs.len(), 1);
            assert_eq!(actor.pending_outputs[0].reset_reason, Some(reason));
            actor.admission.apply(AdmissionEvent::Resume);
            actor.flush_pending_outputs().await.expect("terminal flush");
        }
        let mut reasons = Vec::new();
        while let Ok(command) = receiver.try_recv() {
            if let CarrierCommand::Frame(frame) = command {
                let frame = Frame::decode(&frame.bytes).expect("emitted frame");
                if let Some(reason) = frame.reset_reason().expect("reset framing") {
                    reasons.push(reason);
                }
            }
        }
        assert_eq!(
            reasons,
            [reason],
            "exactly one RESET for the observed cause"
        );
        assert!(actor.pending_outputs.is_empty());
    }

    #[tokio::test]
    async fn m4c70_local_authorization_lapse_emits_retryable_reset() {
        m4c70_reset_for_cause(Some(true), false, 4_006).await;
    }

    #[tokio::test]
    async fn m4c70_local_operation_deadline_emits_retryable_reset() {
        m4c70_reset_for_cause(Some(false), false, 4_006).await;
    }

    #[tokio::test]
    async fn m4c70_explicit_authorization_invalidation_remains_terminal() {
        m4c70_reset_for_cause(None, false, 4_001).await;
    }

    #[tokio::test]
    async fn m4c70_a_frozen_lapse_keeps_its_retryable_reason() {
        m4c70_reset_for_cause(Some(true), true, 4_006).await;
    }

    #[tokio::test]
    async fn refresh_burst_does_not_fail_on_bounded_control_queue() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let operation_deadline =
            DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
                .expect("test operation deadline");
        for stream_id in 1..=20 {
            let mut stream = test_stream();
            stream.sequence = StreamState::new(stream_id, 1_024).expect("test stream sequence");
            stream.auth.transition(AuthEvent::Confirm).expect("confirm");
            stream.auth.operation_deadline = operation_deadline;
            actor.streams.insert(stream_id, stream);
        }

        let result = actor.refresh_authorizations().await;
        assert!(
            result.is_ok(),
            "refreshing many established streams must defer bounded queue pressure, got {result:?}"
        );
        assert_eq!(actor.streams.len(), 20);
        assert_eq!(control_receiver.len(), 16);
        assert_eq!(actor.pending_authorization_refreshes.len(), 1);
        let first_pending_deadline = actor
            .pending_authorization_refreshes
            .get(&17)
            .expect("the first deferred refresh should belong to stream 17")
            .auth_deadline
            .monotonic;

        let mut queued_refresh_ids = BTreeSet::new();
        for _ in 0..4 {
            let item = control_receiver
                .try_recv()
                .expect("one queued challenge should drain before each retry");
            let Message::Text(text) = &item.message else {
                panic!("queued refresh should be a text control message");
            };
            if let ControlMessage::AuthorizationChallenge(challenge) =
                decode_control(text.as_bytes()).expect("queued challenge should decode")
            {
                queued_refresh_ids.insert(challenge.stream_id);
            }
            actor
                .refresh_authorizations()
                .await
                .expect("a drained control slot should release one refresh");
            assert!(actor.pending_authorization_refreshes.len() <= 1);
        }
        while let Ok(item) = control_receiver.try_recv() {
            let Message::Text(text) = &item.message else {
                continue;
            };
            if let ControlMessage::AuthorizationChallenge(challenge) =
                decode_control(text.as_bytes()).expect("queued challenge should decode")
            {
                queued_refresh_ids.insert(challenge.stream_id);
            }
        }
        assert!(
            actor.pending_authorization_refreshes.is_empty(),
            "all prepared refreshes should drain without extending their deadlines"
        );
        assert_eq!(queued_refresh_ids.len(), 20);
        assert_eq!(
            actor
                .streams
                .get(&17)
                .expect("stream 17 remains established")
                .auth
                .deadline
                .monotonic,
            first_pending_deadline,
            "a deferred refresh must retain its original absolute deadline"
        );
        for (&stream_id, stream) in &actor.streams {
            assert!(
                stream.auth.refresh_in_flight() && queued_refresh_ids.contains(&stream_id),
                "stream {stream_id} was not marked in-flight only after its challenge queued"
            );
        }
        assert_eq!(actor.control_queue.budget.current(), 0);
    }

    /// Task row M4-55: a filesystem session is not ended at one request's
    /// deadline.  Before the fix `prepare_pending_open` gave an `fs_9p` OPEN
    /// `limits.operation_timeout_ms` (30 s by default) as its operation
    /// deadline, so the refresh tick expired every live filesystem session
    /// 30 s after its OPEN and reset it `AUTHORIZATION_EXPIRED`, which the
    /// relay closes 1008 `AUTH_EXPIRED`.  The control is an `http-forward/1`
    /// request, which is one exchange and still takes that deadline.
    #[tokio::test]
    async fn a_filesystem_session_outlives_the_single_operation_timeout() {
        async fn expired_after_the_operation_timeout(operation: &str) -> u64 {
            let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
                test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
            actor.config.limits.operation_timeout_ms = 1;
            let mut open = test_open(1);
            open.operation = operation.to_owned();
            let reservation = actor
                .reserve_pending_open(&open)
                .expect("the OPEN is within its budget");
            let pending = actor
                .prepare_pending_open(open, reservation)
                .expect("the OPEN is well formed");
            let mut stream = test_stream();
            stream.operation = operation.to_owned();
            stream.sequence = StreamState::new(1, 1_024).expect("test stream sequence");
            stream.auth.transition(AuthEvent::Confirm).expect("confirm");
            stream.auth.deadline =
                DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(5))
                    .expect("a confirmed five-second window");
            stream.auth.operation_deadline = pending.operation_deadline;
            actor.streams.insert(1, stream);
            tokio::time::sleep(Duration::from_millis(20)).await;
            actor
                .refresh_authorizations()
                .await
                .expect("a refresh tick");
            actor.auth_expired_streams
        }

        assert_eq!(
            expired_after_the_operation_timeout(FS_STREAM_OPERATION).await,
            0,
            "a live filesystem session must not expire at the single-operation timeout"
        );
        assert_eq!(
            expired_after_the_operation_timeout(HTTP_FORWARD_OPERATION).await,
            1,
            "an http-forward/1 request still ends at the single-operation timeout"
        );
    }

    /// Task row M4-71: an admitted `http-forward/1` exchange is not ended at
    /// the single-request timeout.  Before the fix the actor gave it
    /// `limits.operation_timeout_ms` (30 s by default) as its operation
    /// deadline and clamped the bridge's absolute deadline to it, so a live
    /// SSE GET was reset 30 s after its OPEN.  Now the timeout survives only
    /// as the bridge's response-head bound; the actor's deadline is a
    /// backstop behind the export's absolute deadline.  The control is the
    /// same stream carrying the un-admitted deadline, which still expires.
    #[tokio::test]
    async fn an_admitted_http_exchange_outlives_the_single_operation_timeout() {
        const TIMEOUT_MS: u64 = 50;
        async fn expired_count(admitted: bool) -> (u64, Option<Duration>, Duration) {
            let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
                test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
            actor.config.limits.operation_timeout_ms = TIMEOUT_MS;
            let mut open = test_open(1);
            open.operation = HTTP_FORWARD_OPERATION.to_owned();
            let reservation = actor
                .reserve_pending_open(&open)
                .expect("the OPEN is within its budget");
            let pending = actor
                .prepare_pending_open(open, reservation)
                .expect("the OPEN is well formed");
            let export = tunnel_http_bridge::BridgeConfig::default();
            let (config, backstop) = m2_http::http_exchange_bounds(
                export,
                pending.operation_deadline,
                Instant::now(),
                SystemTime::now(),
            )
            .expect("an unexpired OPEN is admitted");
            let mut stream = test_stream();
            stream.operation = HTTP_FORWARD_OPERATION.to_owned();
            stream.sequence = StreamState::new(1, 1_024).expect("test stream sequence");
            stream.auth.transition(AuthEvent::Confirm).expect("confirm");
            stream.auth.deadline =
                DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(5))
                    .expect("a confirmed five-second window");
            stream.auth.operation_deadline = if admitted {
                backstop
            } else {
                pending.operation_deadline
            };
            let backstop_remaining = stream.auth.operation_deadline.remaining(Instant::now());
            actor.streams.insert(1, stream);
            tokio::time::sleep(Duration::from_millis(TIMEOUT_MS * 2)).await;
            actor
                .refresh_authorizations()
                .await
                .expect("a refresh tick");
            (
                actor.auth_expired_streams,
                config.response_head_deadline(),
                if admitted {
                    backstop_remaining
                } else {
                    Duration::ZERO
                },
            )
        }

        let (expired, head, backstop) = expired_count(true).await;
        assert_eq!(
            expired, 0,
            "an admitted http-forward/1 exchange must not expire at the single-request timeout"
        );
        let head = head.expect("the single-request timeout survives as the response-head bound");
        assert!(
            head > Duration::ZERO && head <= Duration::from_millis(TIMEOUT_MS),
            "the head bound is what remains of the OPEN's timeout: {head:?}"
        );
        assert!(
            backstop >= tunnel_http_bridge::BridgeConfig::default().discard_bound(),
            "the actor's deadline lies behind the bridge's own terminal bound: {backstop:?}"
        );
        let (expired, _, _) = expired_count(false).await;
        assert_eq!(
            expired, 1,
            "the control: the un-admitted single-request deadline still expires"
        );
        let past = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_millis(1))
            .expect("a one-millisecond deadline");
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(
            m2_http::http_exchange_bounds(
                tunnel_http_bridge::BridgeConfig::default(),
                past,
                Instant::now(),
                SystemTime::now(),
            )
            .is_none(),
            "an OPEN whose single-request timeout already passed is refused, not admitted"
        );
    }

    /// M4-71 through the real admission path: an `http-forward/1` OPEN
    /// admitted by `handle_control` carries the backstop, not the
    /// single-request timeout, as its operation deadline.  Deleting the
    /// assignment of the backstop in `try_admit_open` leaves the 50 ms
    /// timeout on the stream, and this fails.
    #[tokio::test]
    async fn an_admitted_http_open_takes_the_backstop_as_its_operation_deadline() {
        let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        actor.config.limits.operation_timeout_ms = 50;
        actor.config.exports.insert(
            "http-svc".to_owned(),
            crate::ExportConfig {
                kind: crate::ExportKind::HttpForward,
                device_canary: None,
                mcp: None,
                acp: None,
                cua: None,
                fs: None,
            },
        );
        let profile = tunnel_http_bridge::Profile {
            request: tunnel_http_forward::RequestPolicy::new(1_024).expect("request policy"),
            response: tunnel_http_forward::ResponsePolicy::new(1_024).expect("response policy"),
        };
        let handler = |_request: http::Request<tunnel_http_bridge::ChannelBody>|
         -> crate::http_forward::HttpHandlerFuture {
            Box::pin(async { Err(crate::http_forward::HttpHandlerError) })
        };
        actor.http_handlers = HttpHandlers::new().with_export(
            "http-svc".to_owned(),
            crate::http_forward::HttpExport {
                profile: std::sync::Arc::new(profile),
                config: tunnel_http_bridge::BridgeConfig::default(),
                handler: std::sync::Arc::new(handler),
            },
        );
        let open = Open::new(
            "open-message-1",
            "session",
            1,
            1,
            "operation-1",
            "http-svc",
            HTTP_FORWARD_OPERATION,
            1_024,
            1_024,
        );
        actor
            .handle_control(ControlMessage::Open(open))
            .await
            .expect("the OPEN is admitted");
        let stream = actor.streams.get(&1).expect("the http stream was admitted");
        let remaining = stream.auth.operation_deadline.remaining(Instant::now());
        assert!(
            remaining >= tunnel_http_bridge::BridgeConfig::default().discard_bound(),
            "the admitted stream's operation deadline is the backstop, not the 50 ms timeout: {remaining:?}"
        );
    }

    /// A filesystem stream's authorization refresh must actually be sent.
    ///
    /// `refresh_authorizations` selects `FS_STREAM_OPERATION` alongside
    /// `echo_stream` and `HTTP_FORWARD_OPERATION`, builds the challenge, and
    /// then re-validates the stream before queueing it.  When that second
    /// match omitted the filesystem operation the challenge was built and
    /// silently dropped every tick, so a filesystem session could never renew
    /// its grant and expired at its admission deadline while it was still in
    /// use.  This is the regression test for docs/tasks.md row **M4-22**.
    #[tokio::test]
    async fn filesystem_stream_authorization_refresh_is_queued() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let operation_deadline =
            DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
                .expect("test operation deadline");
        let mut stream = test_stream();
        stream.operation = FS_STREAM_OPERATION.to_owned();
        stream.sequence = StreamState::new(1, 1_024).expect("test stream sequence");
        stream.auth.transition(AuthEvent::Confirm).expect("confirm");
        stream.auth.operation_deadline = operation_deadline;
        actor.streams.insert(1, stream);

        actor
            .refresh_authorizations()
            .await
            .expect("refreshing a filesystem stream must not fail");

        let mut challenged = BTreeSet::new();
        while let Ok(item) = control_receiver.try_recv() {
            let Message::Text(text) = &item.message else {
                continue;
            };
            if let ControlMessage::AuthorizationChallenge(challenge) =
                decode_control(text.as_bytes()).expect("queued challenge should decode")
            {
                challenged.insert(challenge.stream_id);
            }
        }
        assert!(
            challenged.contains(&1),
            "a filesystem stream's refresh challenge must reach the control queue, \
             otherwise the session expires at its admission deadline and cannot renew"
        );
        assert!(
            actor
                .streams
                .get(&1)
                .expect("the filesystem stream remains established")
                .auth
                .refresh_in_flight(),
            "the filesystem stream must be marked in flight once its challenge queued"
        );
    }

    /// Task row M4-50, measured on hosted x86_64 Linux with an instrumented
    /// connector: a consumer read released receive credit while a retained
    /// recovery had no data socket, the credit was deferred onto the
    /// recovery stand-in, and flushing it met the stand-in's closed sender --
    /// a `data writer` transport error that ended a healthy session (gate 11,
    /// 10 of 10 hosted runs). The stand-in has no socket to fail; its debts
    /// must wait, on the timer's flush too.
    #[tokio::test]
    async fn credit_released_during_recovery_waits_on_the_stand_in() {
        let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let mut stream = test_stream();
        stream.sequence = StreamState::new(1, 1_024).expect("test stream sequence");
        actor.streams.insert(1, stream);
        // The data socket failed: the stand-in replaces the active carrier.
        drop(std::mem::replace(
            &mut actor.active,
            recovery_placeholder(BTreeMap::new()),
        ));
        let key = actor.active.key.clone();
        assert!(is_recovery_placeholder(&key));
        actor
            .defer_window_update(&key, 1, 64)
            .expect("the debt is recorded");
        actor
            .flush_pending_carrier_controls_for_key(&key)
            .expect("a flush to the stand-in is not a transport failure");
        actor
            .flush_pending_carrier_controls()
            .expect("nor is the timer's flush of every carrier");
        assert_eq!(
            actor.active.pending_controls[&1].released_window_bytes, 64,
            "the debt waits on the stand-in"
        );
    }

    /// Task row M4-50, the other half: when recovery activates, the stand-in's
    /// debts move to the successor and the cumulative credit is reissued
    /// there. Before this the stand-in was dropped with its debts, so credit
    /// released mid-recovery never reached the relay.
    #[tokio::test]
    async fn the_recovery_successor_inherits_and_reissues_the_stand_ins_credit() {
        let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let mut stream = test_stream();
        stream.sequence = StreamState::new(1, 1_024).expect("test stream sequence");
        actor.streams.insert(1, stream);
        let mut debts = BTreeMap::new();
        let mut debt = PendingCarrierControl::default();
        debt.record_window(64).expect("bounded");
        debts.insert(1, debt);
        drop(std::mem::replace(
            &mut actor.active,
            recovery_placeholder(debts),
        ));

        let (successor_tx, mut successor_rx) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        let successor = Carrier {
            key: CarrierKey::new(2, "recovery-successor"),
            local_addr: None,
            tx: successor_tx,
            pending_controls: BTreeMap::new(),
            reader_cancel: CancellationToken::new(),
            reader: None,
            writer: None,
        };
        let stand_in = actor
            .install_recovery_successor(successor)
            .expect("the successor installs");
        assert!(is_recovery_placeholder(&stand_in.key));
        actor
            .reissue_active_receive_controls()
            .expect("the successor accepts the reissued credit");
        let mut window = None;
        while let Ok(command) = successor_rx.try_recv() {
            if let CarrierCommand::Frame(frame) = command {
                let decoded = Frame::decode(&frame.bytes).expect("frame decodes");
                if decoded.kind == FrameKind::WindowUpdate {
                    window = Some(decoded.window);
                }
            }
        }
        assert_eq!(
            window,
            Some(1_024 + 64),
            "the credit released during recovery reaches the relay on the successor"
        );
    }

    /// The deferred half of the same rule: a filesystem refresh that hit
    /// bounded control-queue pressure must still be sent once a slot frees.
    /// `flush_pending_authorization_refreshes` re-validates the operation the
    /// same way, and omitted the filesystem operation for the same reason.
    /// Also docs/tasks.md row **M4-22**.
    #[tokio::test]
    async fn deferred_filesystem_authorization_refresh_is_flushed() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let operation_deadline =
            DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
                .expect("test operation deadline");
        let mut stream = test_stream();
        stream.operation = FS_STREAM_OPERATION.to_owned();
        stream.sequence = StreamState::new(1, 1_024).expect("test stream sequence");
        stream.auth.transition(AuthEvent::Confirm).expect("confirm");
        stream.auth.operation_deadline = operation_deadline;
        actor.streams.insert(1, stream);

        let auth_deadline =
            DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(5))
                .expect("test auth deadline");
        let challenge = AuthorizationChallenge::new(
            message_id(),
            actor.session.session_id.clone(),
            actor.session.epoch,
            1,
            "challenge".to_owned(),
            "nonce".to_owned(),
            "echo".to_owned(),
            "permission".to_owned(),
            1,
        );
        actor.pending_authorization_refreshes.insert(
            1,
            PendingAuthorizationRefresh {
                challenge,
                auth_deadline,
            },
        );

        actor
            .flush_pending_authorization_refreshes(Instant::now(), SystemTime::now())
            .await
            .expect("flushing a deferred filesystem refresh must not fail");

        let mut challenged = BTreeSet::new();
        while let Ok(item) = control_receiver.try_recv() {
            let Message::Text(text) = &item.message else {
                continue;
            };
            if let ControlMessage::AuthorizationChallenge(challenge) =
                decode_control(text.as_bytes()).expect("queued challenge should decode")
            {
                challenged.insert(challenge.stream_id);
            }
        }
        assert!(
            challenged.contains(&1),
            "a deferred filesystem refresh must be queued once control capacity frees"
        );
        assert!(
            actor.pending_authorization_refreshes.is_empty(),
            "the deferred filesystem refresh must not be left pending forever"
        );
    }

    #[tokio::test]
    async fn saturated_carrier_keeps_critical_slots_and_cancellation_responsive() {
        let (sender, mut receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        for _ in 0..(M2_CARRIER_QUEUE_FRAMES - M2_CARRIER_RESERVED_FRAMES) {
            sender
                .try_send(CarrierCommand::Barrier)
                .expect("bulk queue should accept its non-reserved capacity");
        }
        assert_eq!(sender.capacity(), M2_CARRIER_RESERVED_FRAMES);

        let mut pending = PendingCarrierControl::default();
        for acknowledged in 0..1_024 {
            pending.record_ack(acknowledged);
            pending
                .record_window(1)
                .expect("bounded test counter cannot overflow");
        }
        assert_eq!(pending.acknowledged, Some(1_023));
        assert_eq!(pending.released_window_bytes, 1_024);

        // Critical control messages can still make progress from the reserved
        // part of the fixed carrier queue while bulk work remains saturated.
        for _ in 0..M2_CARRIER_RESERVED_FRAMES {
            sender
                .try_send(CarrierCommand::Barrier)
                .expect("reserved carrier slot should accept control traffic");
        }
        assert_eq!(sender.capacity(), 0);
        assert!(
            sender.try_send(CarrierCommand::Barrier).is_err(),
            "the fixed queue must remain bounded"
        );

        let cancellation = CancellationToken::new();
        cancellation.cancel();
        assert!(cancellation.is_cancelled());

        drop(sender);
        while receiver.recv().await.is_some() {}
    }

    /// Task row E1-28: a WebSocket Ping on a data socket is answered by the
    /// WebSocket layer, once.  The actor queues nothing for it -- a Pong of
    /// its own was a second one on the wire -- so a Ping costs no carrier
    /// slot, even with only the reserved slots left.
    #[tokio::test]
    async fn a_data_socket_ping_queues_nothing_on_the_carrier() {
        let (mut actor, key, mut receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let ping = |payload: Vec<u8>| CarrierEvent::Message {
            key: key.clone(),
            message: Box::new(Message::Ping(payload.into())),
        };
        actor
            .handle_carrier_event(ping(vec![1]))
            .await
            .expect("a data-socket Ping is accepted");
        assert_eq!(
            actor.active.tx.capacity(),
            M2_CARRIER_QUEUE_FRAMES,
            "no Pong was queued for the writer"
        );

        for _ in 0..(M2_CARRIER_QUEUE_FRAMES - M2_CARRIER_RESERVED_FRAMES) {
            actor
                .active
                .tx
                .try_send(CarrierCommand::Barrier)
                .expect("bulk queue should accept its non-reserved capacity");
        }
        actor
            .handle_carrier_event(ping(vec![2]))
            .await
            .expect("a Ping on a saturated carrier is accepted");
        assert_eq!(
            actor.active.tx.capacity(),
            M2_CARRIER_RESERVED_FRAMES,
            "the reserved slots are untouched"
        );

        drop(actor);
        let mut queued = 0;
        while let Some(command) = receiver.recv().await {
            assert!(matches!(command, CarrierCommand::Barrier));
            queued += 1;
        }
        assert_eq!(queued, M2_CARRIER_QUEUE_FRAMES - M2_CARRIER_RESERVED_FRAMES);
    }

    /// A relay FIN can arrive after the connector has already reset a stream
    /// whose authorization was invalidated: the invalidation travels on the
    /// control socket while the FIN travels on the data carrier.  That FIN
    /// must not be retained as adapter input debt.  An invalidated stream can
    /// never be confirmed, so nothing would ever drain it, and the owner's
    /// STREAM_FORGET proof rejects a stream still holding undrained input,
    /// which fails the whole session with a protocol error.
    #[tokio::test]
    async fn invalidated_stream_retains_no_undrainable_input_debt() {
        let (mut actor, key, mut receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = test_stream();
        stream.sequence = StreamState::new(7, 1_024).expect("test stream sequence");
        actor.streams.insert(7, stream);
        actor
            .expire_stream(7)
            .await
            .expect("an invalidated stream resets");
        assert!(actor.streams[&7].auth.invalidated());
        actor
            .handle_frame(key.clone(), Frame::fin(1, 1, 7, 1, 0))
            .await
            .expect("a late relay FIN is accepted");
        let stream = &actor.streams[&7];
        assert!(
            stream.pending.is_empty() && stream.pending_bytes == 0,
            "an invalidated stream must not retain input nothing can drain"
        );

        drop(actor);
        while receiver.recv().await.is_some() {}
    }

    /// What the connector did with one stream whose refresh challenge the
    /// relay refused.
    struct RefusedRefresh {
        /// The FIN and RESET frames the connector put on the carrier.
        terminals: Vec<FrameKind>,
        /// `auth_expired_streams`.
        lapses: u64,
        input_fin: bool,
        awaiting_close: bool,
        /// The reason code of each RESET in `terminals`.
        reset_reasons: Vec<u16>,
        /// DATA frames the connector put on the carrier: answers to records
        /// it dispatched.
        dispatched: usize,
    }

    /// Drive stream 7, confirmed and then refreshing, through `before` (relay
    /// frames taken while the challenge is outstanding), the invalidation
    /// with `reason`, `after` (relay frames taken once it is refused), and
    /// optionally the refused challenge's deadline.
    async fn refused_refresh(
        before: Vec<Frame>,
        reason: &str,
        after: Vec<Frame>,
        deadline_passes: bool,
    ) -> RefusedRefresh {
        let (mut actor, key, mut receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = test_stream();
        stream.sequence = StreamState::new(7, 1_024).expect("test stream sequence");
        stream.auth.transition(AuthEvent::Confirm).expect("confirm");
        stream.auth.transition(AuthEvent::Refresh).expect("refresh");
        let long = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
            .expect("test deadline");
        stream.auth.deadline = long;
        stream.auth.operation_deadline = long;
        actor.streams.insert(7, stream);
        for frame in before {
            actor
                .handle_frame(key.clone(), frame)
                .await
                .expect("the relay frame is buffered behind the refresh");
        }
        let session_id = actor.session.session_id.clone();
        let epoch = actor.session.epoch;
        // Twice: a repeated answer must change nothing.
        for message_id in ["invalidation", "invalidation-again"] {
            actor
                .handle_authorization_invalidated(AuthorizationInvalidated::new(
                    message_id,
                    session_id.clone(),
                    epoch,
                    7,
                    "challenge",
                    1,
                    reason,
                ))
                .await
                .expect("the invalidation is handled");
        }
        for frame in after {
            actor
                .handle_frame(key.clone(), frame)
                .await
                .expect("the relay frame is taken after the refusal");
        }
        if deadline_passes {
            let past = Instant::now()
                .checked_sub(Duration::from_secs(1))
                .expect("a past instant");
            actor.streams.get_mut(&7).expect("stream").auth.deadline = DualDeadline::new(
                past,
                SystemTime::now() - Duration::from_secs(1),
                Duration::from_millis(1),
            )
            .expect("an expired deadline");
            actor
                .refresh_authorizations()
                .await
                .expect("the deadline pass");
        }
        let mut terminals = Vec::new();
        let mut reset_reasons = Vec::new();
        let mut dispatched = 0;
        while let Ok(command) = receiver.try_recv() {
            if let CarrierCommand::Frame(frame) = command {
                let frame = Frame::decode(&frame.bytes).expect("frame decodes");
                if matches!(frame.kind, FrameKind::Fin | FrameKind::Reset) {
                    terminals.push(frame.kind);
                }
                if let Ok(Some(reason)) = frame.reset_reason() {
                    reset_reasons.push(reason);
                }
                if frame.kind == FrameKind::Data {
                    dispatched += 1;
                }
            }
        }
        let stream = &actor.streams[&7];
        assert!(
            stream.auth.invalidated(),
            "a refused refresh can never be confirmed"
        );
        assert!(
            stream.pending.is_empty() && stream.pending_bytes == 0,
            "nothing undrainable is retained"
        );
        let outcome = RefusedRefresh {
            terminals,
            lapses: actor.auth_expired_streams,
            input_fin: stream.input.fin(),
            awaiting_close: stream.peer_close_awaited,
            reset_reasons,
            dispatched,
        };
        drop(actor);
        while receiver.recv().await.is_some() {}
        outcome
    }

    /// A refresh refused on its merits is an authorization lapse whichever
    /// socket is read first (the E1-28 rule; review of the combined E1-27
    /// and E1-31 tree).  Since task row E1-27 the relay answers a refresh
    /// for a stream it closed cleanly on its merits, so a consumer that
    /// closes inside the refresh round trip while its grant is revoked gets
    /// the refusal an open stream would: "authorization changed", "grant
    /// unavailable", "authorization expired".  The relay's FIN travels on
    /// the data socket and that refusal on control.  With the FIN read first
    /// the connector answered it with a clean FIN and counted nothing; with
    /// the refusal read first it reset the stream and counted a lapse.  The
    /// authorization really did end while the stream existed, so both orders
    /// are RESET `AUTHORIZATION_EXPIRED` and one counted lapse, with only a
    /// FIN held and with records and the FIN held, and no held record is
    /// ever dispatched.  `stream closed` keeps its own handling: a clean FIN
    /// and no lapse when nothing was withheld.
    #[tokio::test]
    async fn a_refresh_refused_on_its_merits_is_a_lapse_in_either_socket_order() {
        let fin = || Frame::fin(1, 1, 7, 1, 0);
        let fin_after_record = || Frame::fin(1, 1, 7, 2, 0);
        let mut wrong = Vec::new();
        for reason in [
            "authorization changed",
            "grant unavailable",
            "authorization expired",
            STREAM_CLOSED,
        ] {
            for (held, frames) in [
                ("FIN", vec![fin()]),
                ("record + FIN", vec![one_record(), fin_after_record()]),
            ] {
                for fin_first in [true, false] {
                    let case = format!("{reason:?}, {held} held, fin_first={fin_first}");
                    let (before, after) = if fin_first {
                        (frames.clone(), Vec::new())
                    } else {
                        (Vec::new(), frames.clone())
                    };
                    let outcome = refused_refresh(before, reason, after, false).await;
                    let clean_close = reason == STREAM_CLOSED && held == "FIN";
                    let expected = if clean_close {
                        (vec![FrameKind::Fin], Vec::new(), 0, true)
                    } else {
                        (
                            vec![FrameKind::Reset],
                            vec![tunnel_protocol::reset_reason::AUTHORIZATION_EXPIRED],
                            1,
                            false,
                        )
                    };
                    let got = (
                        outcome.terminals.clone(),
                        outcome.reset_reasons.clone(),
                        outcome.lapses,
                        outcome.input_fin,
                    );
                    if got != expected || outcome.dispatched != 0 || outcome.awaiting_close {
                        wrong.push(format!(
                            "{case}: (terminals, reasons, lapses, input_fin)={got:?} \
                             expected {expected:?}; dispatched={} awaiting={}",
                            outcome.dispatched, outcome.awaiting_close
                        ));
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    const STREAM_CLOSED: &str = tunnel_protocol::control::AUTHORIZATION_INVALIDATED_STREAM_CLOSED;

    fn one_record() -> Frame {
        Frame::data(1, 1, 7, 1, 0, vec![0, 0, 0, 1, 0x2a])
    }

    /// Task row E1-13 (the intermittent missing device FIN): the consumer
    /// closes a long-lived stream while the connector's periodic refresh
    /// challenge is outstanding.  The relay's FIN is buffered behind that
    /// challenge and the relay, whose stream is already terminal, answers
    /// the challenge with an invalidation.  The connector must finish the
    /// stream with its own FIN, as it does outside the refresh window, and
    /// must not report a clean close as an authorization lapse.  The FIN
    /// travels on the data socket and the invalidation on the control
    /// socket, so both orders are driven.
    #[tokio::test]
    async fn e1_13_a_clean_close_during_a_refresh_is_answered_with_fin() {
        let fin = || Frame::fin(1, 1, 7, 1, 0);
        for (order, before, after) in [
            ("the FIN first", vec![fin()], Vec::new()),
            ("the invalidation first", Vec::new(), vec![fin()]),
        ] {
            let outcome = refused_refresh(before, STREAM_CLOSED, after, false).await;
            assert_eq!(outcome.terminals, [FrameKind::Fin], "{order}");
            assert!(outcome.input_fin, "{order}: the relay's FIN was taken");
            assert!(!outcome.awaiting_close, "{order}");
            assert_eq!(
                outcome.lapses, 0,
                "{order}: a clean close is not an authorization lapse"
            );
        }
        // Only `stream closed` is answered this way.  A refusal on the
        // merits is a lapse even with the FIN in hand; see
        // `a_refresh_refused_on_its_merits_is_a_lapse_in_either_socket_order`.
        let outcome =
            refused_refresh(vec![fin()], "authorization changed", Vec::new(), false).await;
        assert_eq!(outcome.terminals, [FrameKind::Reset]);
        assert_eq!(outcome.lapses, 1);
    }

    /// While the relay's terminal frame is still on its way the connector
    /// sends no terminal of its own, and it waits no longer than the refused
    /// challenge's deadline before resetting as it did before.
    #[tokio::test]
    async fn e1_13_the_wait_for_the_relay_terminal_is_bounded_by_the_challenge_deadline() {
        let waiting = refused_refresh(Vec::new(), STREAM_CLOSED, Vec::new(), false).await;
        assert!(waiting.terminals.is_empty(), "{:?}", waiting.terminals);
        assert!(waiting.awaiting_close);
        assert_eq!(waiting.lapses, 0);

        let overdue = refused_refresh(Vec::new(), STREAM_CLOSED, Vec::new(), true).await;
        assert_eq!(overdue.terminals, [FrameKind::Reset]);
        assert!(!overdue.awaiting_close);
        assert_eq!(overdue.lapses, 1);
    }

    /// The controls: a record the refused refresh withheld was never
    /// dispatched, so the stream is still reset -- a FIN there would report a
    /// dropped record as a completed exchange -- in either order; and any
    /// other refusal with no relay FIN in hand is still an immediate reset
    /// and an authorization lapse.
    #[tokio::test]
    async fn e1_13_a_refused_refresh_with_withheld_input_or_a_real_refusal_still_resets() {
        let fin_after_record = || Frame::fin(1, 1, 7, 2, 0);
        for (case, before, reason, after) in [
            (
                "a record and the FIN buffered",
                vec![one_record(), fin_after_record()],
                STREAM_CLOSED,
                Vec::new(),
            ),
            (
                "a record and the FIN after the refusal",
                Vec::new(),
                STREAM_CLOSED,
                vec![one_record(), fin_after_record()],
            ),
            (
                "a real refusal",
                Vec::new(),
                "authorization changed",
                vec![Frame::fin(1, 1, 7, 1, 0)],
            ),
        ] {
            let outcome = refused_refresh(before, reason, after, false).await;
            assert_eq!(outcome.terminals, [FrameKind::Reset], "{case}");
            assert!(!outcome.input_fin, "{case}");
            assert!(!outcome.awaiting_close, "{case}");
            assert_eq!(outcome.lapses, 1, "{case}");
        }
    }

    /// Task row E1-27, the connector's half.  Records and the relay's FIN are
    /// held behind a refresh challenge.  The relay now answers that challenge
    /// on its merits even though its own stream is terminal, so a still-valid
    /// authorization is confirmed: the held records are dispatched in the
    /// order they arrived, under that real confirmation, and the stream then
    /// ends with a FIN.  (The refusal the relay used to give for the same
    /// frames resets the stream with nothing dispatched: see
    /// `e1_13_a_refused_refresh_with_withheld_input_or_a_real_refusal_still_resets`,
    /// which is unchanged.  A reason string never unlocks dispatch.)
    #[tokio::test]
    async fn e1_27_records_and_a_fin_held_behind_a_refresh_are_dispatched_in_order_when_confirmed()
    {
        let (mut actor, key, mut receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = test_stream();
        stream.sequence = StreamState::new(7, 1_024).expect("test stream sequence");
        stream.auth.transition(AuthEvent::Confirm).expect("confirm");
        stream.auth.transition(AuthEvent::Refresh).expect("refresh");
        let long = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(60))
            .expect("test deadline");
        stream.auth.deadline = long;
        stream.auth.operation_deadline = long;
        actor.streams.insert(7, stream);
        for frame in [
            Frame::data(1, 1, 7, 1, 0, vec![0, 0, 0, 1, 0x2a]),
            Frame::data(1, 1, 7, 2, 0, vec![0, 0, 0, 1, 0x2b]),
            Frame::fin(1, 1, 7, 3, 0),
        ] {
            actor
                .handle_frame(key.clone(), frame)
                .await
                .expect("the relay frame is buffered behind the refresh");
        }
        let held = |receiver: &mut mpsc::Receiver<CarrierCommand>| {
            let mut frames = Vec::new();
            while let Ok(command) = receiver.try_recv() {
                if let CarrierCommand::Frame(frame) = command {
                    let frame = Frame::decode(&frame.bytes).expect("frame decodes");
                    if matches!(
                        frame.kind,
                        FrameKind::Data | FrameKind::Fin | FrameKind::Reset
                    ) {
                        frames.push((frame.kind, frame.sequence, frame.payload));
                    }
                }
            }
            frames
        };
        assert!(
            held(&mut receiver).is_empty(),
            "nothing is dispatched or answered before the challenge is"
        );
        assert_eq!(actor.streams[&7].pending.len(), 3, "all three are held");

        let session_id = actor.session.session_id.clone();
        let epoch = actor.session.epoch;
        actor
            .handle_authorization_confirmed(AuthorizationConfirmed::new(
                "confirmation",
                "challenge-message",
                session_id,
                epoch,
                7,
                "challenge",
                "nonce",
                "permission",
                1,
                2_000,
            ))
            .await
            .expect("the confirmation is handled");

        let frames = held(&mut receiver);
        let kinds: Vec<(FrameKind, u64)> = frames
            .iter()
            .map(|(kind, sequence, _)| (*kind, *sequence))
            .collect();
        assert_eq!(
            kinds,
            [
                (FrameKind::Data, 1),
                (FrameKind::Data, 2),
                (FrameKind::Fin, 3)
            ],
            "both records are answered in order, then the FIN"
        );
        assert_eq!(frames[0].2.last(), Some(&0x2a), "the first record first");
        assert_eq!(frames[1].2.last(), Some(&0x2b), "the second record second");
        let stream = &actor.streams[&7];
        assert!(stream.input.fin(), "the relay's FIN was taken");
        assert!(stream.pending.is_empty() && stream.pending_bytes == 0);
        assert_eq!(actor.auth_expired_streams, 0, "nothing lapsed");

        drop(actor);
        while receiver.recv().await.is_some() {}
    }

    /// Task row E1-28: the relay itself RESETs a stream while a refresh is
    /// outstanding, and answers the challenge `stream closed`.  The RESET
    /// travels on the data socket and the answer on the control socket.  With
    /// the answer read first the connector waited for the terminal frame and
    /// counted nothing; with the RESET read first the same answer counted an
    /// authorization lapse.  Nothing lapsed in either: the relay ended the
    /// stream and no record was withheld.  Both orders are driven, and both
    /// put the same single RESET on the carrier.
    #[tokio::test]
    async fn e1_28_a_relay_reset_during_a_refresh_is_no_lapse_in_either_order() {
        let reset = || Frame::reset(1, 1, 7, 1, 0, tunnel_protocol::reset_reason::CANCELLED);
        for (order, before, after) in [
            ("the RESET first", vec![reset()], Vec::new()),
            ("the refusal first", Vec::new(), vec![reset()]),
        ] {
            let outcome = refused_refresh(before, STREAM_CLOSED, after, false).await;
            assert_eq!(
                outcome.lapses, 0,
                "{order}: the relay ending the stream is not an authorization lapse"
            );
            assert_eq!(outcome.terminals, [FrameKind::Reset], "{order}");
            assert!(!outcome.input_fin, "{order}");
            assert!(!outcome.awaiting_close, "{order}");
        }
    }

    /// The other half of the rule, in every order the two sockets allow: a
    /// record withheld behind the refused refresh was never dispatched, so
    /// the refusal is a lapse whether the relay's RESET discarded the record
    /// before the answer was read, arrived after it, or both frames followed
    /// it; and a refusal for any reason other than `stream closed` is a
    /// lapse wherever the RESET falls.
    #[tokio::test]
    async fn e1_28_a_withheld_record_or_a_real_refusal_is_a_lapse_in_every_order() {
        let reset_after_record =
            || Frame::reset(1, 1, 7, 2, 0, tunnel_protocol::reset_reason::CANCELLED);
        let reset = || Frame::reset(1, 1, 7, 1, 0, tunnel_protocol::reset_reason::CANCELLED);
        for (case, before, reason, after) in [
            (
                "the record and the RESET first",
                vec![one_record(), reset_after_record()],
                STREAM_CLOSED,
                Vec::new(),
            ),
            (
                "the record, the refusal, the RESET",
                vec![one_record()],
                STREAM_CLOSED,
                vec![reset_after_record()],
            ),
            (
                "the refusal first",
                Vec::new(),
                STREAM_CLOSED,
                vec![one_record(), reset_after_record()],
            ),
            (
                "a real refusal after the RESET",
                vec![reset()],
                "authorization changed",
                Vec::new(),
            ),
            (
                "a real refusal before the RESET",
                Vec::new(),
                "authorization changed",
                vec![reset()],
            ),
        ] {
            let outcome = refused_refresh(before, reason, after, false).await;
            assert_eq!(outcome.lapses, 1, "{case}");
            assert_eq!(outcome.terminals, [FrameKind::Reset], "{case}");
            assert!(!outcome.awaiting_close, "{case}");
        }
    }

    /// Task row M6-C296 (the cause of the M6-C256 hosted failure): the relay
    /// can reset a stream whose first challenge is still outstanding, and
    /// send STREAM_FORGET as soon as the RESET is acknowledged, before or
    /// without the invalidation that answers the challenge.  Input buffered
    /// for the confirmation must not survive that RESET as adapter input debt.
    #[tokio::test]
    async fn m6c296_a_relay_reset_before_confirmation_discards_buffered_input() {
        let (mut actor, key, mut receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = test_stream();
        stream.sequence = StreamState::new(7, 1_024).expect("test stream sequence");
        actor.streams.insert(7, stream);
        assert!(!actor.streams[&7].auth.confirmed());
        assert!(!actor.streams[&7].auth.invalidated());
        actor
            .handle_frame(key.clone(), Frame::data(1, 1, 7, 1, 0, vec![0x2a]))
            .await
            .expect("relay data is buffered for the confirmation");
        assert_eq!(
            (
                actor.streams[&7].pending.len(),
                actor.streams[&7].pending_bytes
            ),
            (1, 1),
            "the control: unconfirmed input is buffered until the RESET"
        );
        actor
            .handle_frame(
                key.clone(),
                Frame::reset(1, 1, 7, 2, 0, tunnel_protocol::reset_reason::CANCELLED),
            )
            .await
            .expect("the relay RESET is accepted");
        let stream = &actor.streams[&7];
        assert!(stream.input.reset());
        assert!(
            stream.pending.is_empty() && stream.pending_bytes == 0,
            "input buffered for a confirmation is discarded by the relay's RESET"
        );

        drop(actor);
        while receiver.recv().await.is_some() {}
    }

    /// Task row M6-C159 (the mechanism behind M6-C149): the connector's ACK
    /// of the relay's terminal is sent at once, not coalesced until the
    /// 100 ms deadline tick.  Both FORGET proofs wait for it, so deferring it
    /// held every finished echo's OPEN journal entry for up to a tick and
    /// capped one device near 565 echoes per second (measured locally and on
    /// hosted Linux; about 1,140 per second at 64 workers with no refusal once
    /// it is sent at once, measured locally).  A non-terminal frame's ACK is
    /// still coalesced.
    #[tokio::test]
    async fn m6c159_the_ack_of_a_relay_terminal_is_sent_at_once() {
        let (mut actor, key, mut receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = test_stream();
        stream.sequence = StreamState::new(7, 1_024).expect("test stream sequence");
        stream.auth.transition(AuthEvent::Confirm).expect("confirm");
        actor.streams.insert(7, stream);
        let queued_acks = |receiver: &mut mpsc::Receiver<CarrierCommand>| {
            let mut acks = Vec::new();
            while let Ok(command) = receiver.try_recv() {
                if let CarrierCommand::Frame(frame) = command {
                    let decoded = Frame::decode(&frame.bytes).expect("frame decodes");
                    if decoded.kind == FrameKind::Ack {
                        acks.push(decoded.ack);
                    }
                }
            }
            acks
        };

        actor
            .handle_frame(key.clone(), Frame::data(1, 1, 7, 1, 0, vec![0x2a]))
            .await
            .expect("relay data is accepted");
        assert!(
            queued_acks(&mut receiver).is_empty(),
            "a data frame's ACK is still coalesced for the tick"
        );
        actor
            .handle_frame(key.clone(), Frame::fin(1, 1, 7, 2, 0))
            .await
            .expect("the relay FIN is accepted");
        assert_eq!(
            queued_acks(&mut receiver),
            vec![2],
            "the terminal's cumulative ACK is on the carrier without waiting for a tick"
        );
    }

    #[tokio::test]
    async fn saturated_carrier_preserves_data_fifo_and_reserved_feedback() {
        let (mut actor, key, mut receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        for _ in 0..(M2_CARRIER_QUEUE_FRAMES - M2_CARRIER_RESERVED_FRAMES) {
            actor
                .active
                .tx
                .try_send(CarrierCommand::Barrier)
                .expect("bulk carrier queue should accept its non-reserved capacity");
        }

        let mut stream = test_stream();
        stream.sequence = StreamState::new(7, 1_024).expect("test stream sequence");
        stream.auth.transition(AuthEvent::Confirm).expect("confirm");
        actor.streams.insert(7, stream);
        let first = record(b"first");
        let second = record(b"second");

        // Exercise the authenticated inbound path rather than appending
        // PendingOutput values directly. The full carrier leaves only reserved
        // capacity, so both DATA responses and the terminal FIN are retained
        // in the same-stream FIFO while ACK/WINDOW feedback is coalesced.
        actor
            .handle_frame(key.clone(), Frame::data(1, 1, 7, 1, 0, first.clone()))
            .await
            .expect("first DATA should defer under carrier pressure");
        actor
            .handle_frame(key.clone(), Frame::data(1, 1, 7, 2, 0, second.clone()))
            .await
            .expect("second DATA should defer behind the first");
        actor
            .handle_frame(key.clone(), Frame::fin(1, 1, 7, 3, 0))
            .await
            .expect("FIN should defer behind both DATA records");

        assert_eq!(actor.pending_outputs.len(), 3);
        assert_eq!(
            actor
                .pending_outputs
                .iter()
                .map(|output| output.kind)
                .collect::<Vec<_>>(),
            vec![FrameKind::Data, FrameKind::Data, FrameKind::Fin]
        );
        let pending_control = actor
            .active
            .pending_controls
            .get(&7)
            .expect("inbound DATA/FIN should retain feedback for the full carrier");
        assert_eq!(pending_control.acknowledged, Some(3));
        assert_eq!(
            pending_control.released_window_bytes,
            first.len() + second.len()
        );

        while receiver.try_recv().is_ok() {}
        actor
            .flush_pending_outputs()
            .await
            .expect("drained carrier should flush the retained FIFO");
        actor
            .flush_pending_carrier_controls()
            .expect("reserved ACK/WINDOW feedback should flush after the FIFO");
        assert!(actor.pending_outputs.is_empty());
        assert!(actor.active.pending_controls.is_empty());

        let mut frames = Vec::new();
        while let Ok(command) = receiver.try_recv() {
            if let CarrierCommand::Frame(frame) = command {
                frames.push(Frame::decode(&frame.bytes).expect("deferred frame should decode"));
            }
        }
        assert_eq!(frames.len(), 5);
        assert_eq!(frames[0].kind, FrameKind::Data);
        assert_eq!(frames[1].kind, FrameKind::Data);
        assert_eq!(frames[2].kind, FrameKind::Fin);
        assert_eq!(frames[0].sequence, 1);
        assert_eq!(frames[1].sequence, 2);
        assert_eq!(frames[2].sequence, 3);
        assert_eq!(frames[0].payload, first);
        assert_eq!(frames[1].payload, second);
        assert_eq!(frames[3].kind, FrameKind::Ack);
        assert_eq!(frames[3].ack, 3);
        assert_eq!(frames[4].kind, FrameKind::WindowUpdate);
        assert_eq!(
            frames[4].window,
            1_024 + first.len() as u64 + second.len() as u64
        );
    }

    #[test]
    fn retained_same_stream_outputs_cannot_be_overtaken_by_terminal_frame() {
        let mut pending = VecDeque::from([PendingOutput {
            stream_id: 7,
            kind: FrameKind::Data,
            payload: vec![1],
            reset_reason: None,
        }]);
        assert!(has_pending_output_for_stream(&pending, 7));
        assert!(!has_pending_output_for_stream(&pending, 8));

        pending.push_back(PendingOutput {
            stream_id: 7,
            kind: FrameKind::Data,
            payload: vec![2],
            reset_reason: None,
        });
        pending.push_back(PendingOutput {
            stream_id: 7,
            kind: FrameKind::Fin,
            payload: Vec::new(),
            reset_reason: None,
        });
        assert_eq!(
            pending.iter().map(|output| output.kind).collect::<Vec<_>>(),
            vec![FrameKind::Data, FrameKind::Data, FrameKind::Fin]
        );
    }

    #[tokio::test]
    async fn housekeeping_frames_do_not_generate_ack_feedback() {
        let (mut actor, key, _receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        actor.streams.insert(1, test_stream());
        actor
            .handle_frame(key.clone(), Frame::ack(1, 1, 1, 0))
            .await
            .expect("ACK is accepted without feedback");
        actor
            .handle_frame(key, Frame::window_update(1, 1, 1, 2_048))
            .await
            .expect("WINDOW_UPDATE is accepted without feedback");
        assert!(actor.active.pending_controls.is_empty());
    }

    #[test]
    fn minimum_queue_budget_retains_bulk_and_critical_capacity() {
        let minimum = 256 * 1024;
        let reserved = critical_reserved_bytes(minimum);
        assert_eq!(reserved, minimum / 4);
        let maximum_record = Frame::data(1, 1, 1, 1, 0, vec![0x5a; MAX_PAYLOAD_LEN])
            .encode()
            .expect("maximum record frame fits protocol bound");
        assert!(
            minimum - reserved >= maximum_record.len().saturating_mul(2),
            "minimum budget must retain a record and its bounded carrier copy"
        );
        assert_eq!(
            critical_reserved_bytes(8 * 1024 * 1024),
            M2_CARRIER_RESERVED_BYTES
        );
    }

    #[test]
    fn m2_hello_advertises_owner_fencing_opt_in() {
        let ControlMessage::Hello(hello) = m2_hello(&RuntimeConfig::default()) else {
            panic!("M2 hello must be HELLO");
        };
        assert!(
            hello
                .features
                .iter()
                .any(|feature| feature == OWNER_FENCING_FEATURE)
        );
    }

    #[test]
    fn owner_fence_context_rejects_stale_welcome_identity() {
        let welcome = owner_fence_welcome();
        let fence = OwnerFence::new(
            "fence",
            "session",
            7,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "nonce",
            20_000,
        );
        assert!(validate_owner_fence_context(&fence, &welcome, TEST_OWNER_ID).is_err());
    }

    #[test]
    fn owner_fence_gate_blocks_admission_until_acknowledgement() {
        let welcome = owner_fence_welcome();
        let fence = OwnerFence::new(
            "fence",
            welcome.session_id.clone(),
            welcome.epoch,
            TEST_OWNER_ID,
            "nonce",
            20_000,
        );
        validate_owner_fence_context(&fence, &welcome, TEST_OWNER_ID).expect("fence context");
        let mut state = OwnerFenceState::new(welcome.session_id.clone()).expect("state");
        let acknowledgement = state.accept_fence(&fence, "ack", 100).expect("fence");
        assert!(state.authorize(TEST_OWNER_ID, welcome.epoch, 101).is_err());
        state
            .acknowledgement_sent(&acknowledgement, 102)
            .expect("acknowledgement");
        state
            .authorize(TEST_OWNER_ID, welcome.epoch, 20_000)
            .expect("latched owner remains authorized");
    }

    #[test]
    fn owner_fence_late_ack_is_rejected_without_data_admission() {
        let welcome = owner_fence_welcome();
        let fence = OwnerFence::new(
            "fence",
            welcome.session_id.clone(),
            welcome.epoch,
            TEST_OWNER_ID,
            "nonce",
            1,
        );
        let mut state = OwnerFenceState::new(welcome.session_id.clone()).expect("state");
        let acknowledgement = state.accept_fence(&fence, "ack", 100).expect("fence");
        assert!(state.acknowledgement_sent(&acknowledgement, 101).is_err());
        assert!(state.authorize(TEST_OWNER_ID, welcome.epoch, 102).is_err());
    }

    #[test]
    fn parser_consumes_a_complete_record_in_one_outer_frame() {
        let mut buffer = Vec::new();
        let mut expected = None;
        let responses = parse_echo_records(&mut buffer, &mut expected, "canary", &record(b"abc"))
            .expect("complete record parses");
        assert_eq!(responses.len(), 1);
        assert_eq!(&responses[0][..4], &(9_u32.to_be_bytes()));
        assert_eq!(&responses[0][4..], b"canaryabc");
        assert!(buffer.is_empty());
        assert_eq!(expected, None);
    }

    #[test]
    fn parser_retains_split_header_and_payload_until_complete() {
        let encoded = record(b"split");
        let mut buffer = Vec::new();
        let mut expected = None;
        assert!(
            parse_echo_records(&mut buffer, &mut expected, "", &encoded[..2])
                .expect("header fragment parses")
                .is_empty()
        );
        let responses = parse_echo_records(&mut buffer, &mut expected, "", &encoded[2..])
            .expect("payload fragment parses");
        assert_eq!(responses.len(), 1);
        assert_eq!(&responses[0][..], &record(b"split"));
        assert!(buffer.is_empty());
        assert_eq!(expected, None);
    }

    #[test]
    fn parser_consumes_coalesced_and_empty_records() {
        let mut payload = record(b"first");
        payload.extend_from_slice(&record(b""));
        payload.extend_from_slice(&record(b"third"));
        let mut buffer = Vec::new();
        let mut expected = None;
        let responses = parse_echo_records(&mut buffer, &mut expected, "x", &payload)
            .expect("coalesced records parse");
        assert_eq!(responses.len(), 3);
        assert_eq!(&responses[1][..], &record(b"x"));
        assert!(buffer.is_empty());
        assert_eq!(expected, None);
    }

    #[test]
    fn parser_accepts_maximum_record_and_canary() {
        let body = vec![0x5a; M2_MAX_RECORD_BYTES];
        let canary = "c".repeat(M2_MAX_CANARY_BYTES);
        let encoded = record(&body);
        let mut buffer = Vec::new();
        let mut expected = None;
        let responses = parse_echo_records(&mut buffer, &mut expected, &canary, &encoded)
            .expect("maximum bounded record parses");
        assert_eq!(responses.len(), 1);
        assert_eq!(responses[0].len(), M2_MAX_STREAM_RESPONSE_BYTES);
        assert!(buffer.is_empty());
    }

    #[tokio::test]
    async fn non_stream_echo_maximum_body_with_canary_stays_within_credit() {
        let (mut actor, _active_key, mut carrier_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = test_stream();
        stream.operation = "echo".to_owned();
        stream.export.device_canary = Some("c".repeat(M2_MAX_CANARY_BYTES));
        stream.auth.transition(AuthEvent::Confirm).expect("confirm");
        stream.sequence = StreamState::with_credits(
            1,
            (M2_MAX_RECORD_BYTES + M2_MAX_CANARY_BYTES) as u64,
            (M2_MAX_RECORD_BYTES + M2_MAX_CANARY_BYTES) as u64,
        )
        .expect("maximum non-stream echo credit is valid");
        actor.streams.insert(1, stream);

        actor
            .dispatch_payload(1, vec![0x5a; M2_MAX_RECORD_BYTES])
            .await
            .expect("maximum non-stream echo should emit both response frames");

        let mut frames = Vec::new();
        while let Ok(command) = carrier_receiver.try_recv() {
            if let CarrierCommand::Frame(frame) = command {
                frames.push(Frame::decode(&frame.bytes).expect("response frame decodes"));
            }
        }
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].kind, FrameKind::Data);
        assert_eq!(frames[1].kind, FrameKind::Data);
        assert_eq!(frames[0].payload.len(), MAX_PAYLOAD_LEN);
        assert_eq!(frames[1].payload.len(), M2_MAX_CANARY_BYTES);
        assert_eq!(frames[0].sequence, 1);
        assert_eq!(frames[1].sequence, 2);
        assert_eq!(
            frames
                .iter()
                .map(|frame| frame.payload.len())
                .sum::<usize>(),
            M2_MAX_RECORD_BYTES + M2_MAX_CANARY_BYTES
        );
    }

    #[test]
    fn parser_rejects_record_length_above_bound() {
        let mut buffer = Vec::new();
        let mut expected = None;
        let invalid = (M2_MAX_RECORD_BYTES as u32 + 1).to_be_bytes();
        assert!(parse_echo_records(&mut buffer, &mut expected, "", &invalid).is_err());
    }

    fn test_stream() -> M2Stream {
        let started = Instant::now();
        let deadline = DualDeadline::new(started, SystemTime::now(), Duration::from_secs(1))
            .expect("test deadline");
        M2Stream {
            export: super::super::ExportConfig::default(),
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
            pending: VecDeque::new(),
            pending_bytes: 0,
            record_buffer: Vec::new(),
            record_expected: None,
            input: InputState::Open,
            output: OutputState::Open,
            http: None,
            fs_authority: None,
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

    #[test]
    fn reset_admission_is_idempotent_before_and_after_flush() {
        let mut stream = test_stream();
        assert!(queue_reset_once(&mut stream));
        assert!(!queue_reset_once(&mut stream));
        assert!(stream.output.reset_queued());

        stream
            .output
            .transition(OutputEvent::ResetSequenced)
            .expect("a queued RESET is sequenced");
        assert!(!queue_reset_once(&mut stream));
    }

    #[test]
    fn stream_forget_accepts_complementary_sender_receiver_state() {
        let stream_id = 7;
        let mut relay = StreamState::new(stream_id, 128).expect("relay sequence");
        let mut connector = StreamState::new(stream_id, 128).expect("connector sequence");

        let request = Frame::data(1, 1, stream_id, 1, 0, b"req".to_vec());
        connector
            .send_frame(Direction::ConnectorToRelay, &request)
            .expect("connector DATA is admitted");
        relay
            .receive_frame(Direction::ConnectorToRelay, &request)
            .expect("relay receives connector DATA");
        let request_fin = Frame::fin(1, 1, stream_id, 2, 0);
        connector
            .send_frame(Direction::ConnectorToRelay, &request_fin)
            .expect("connector FIN is admitted");
        relay
            .receive_frame(Direction::ConnectorToRelay, &request_fin)
            .expect("relay receives connector FIN");
        relay
            .mark_delivered(Direction::ConnectorToRelay, 2)
            .expect("relay delivers connector request");

        let response = Frame::data(1, 1, stream_id, 1, 2, b"resp".to_vec());
        relay
            .send_frame(Direction::RelayToConnector, &response)
            .expect("relay DATA is admitted");
        connector
            .receive_frame(Direction::RelayToConnector, &response)
            .expect("connector receives relay DATA");
        let response_fin = Frame::fin(1, 1, stream_id, 2, 2);
        relay
            .send_frame(Direction::RelayToConnector, &response_fin)
            .expect("relay FIN is admitted");
        connector
            .receive_frame(Direction::RelayToConnector, &response_fin)
            .expect("connector receives relay FIN");
        connector
            .mark_delivered(Direction::RelayToConnector, 2)
            .expect("connector delivers relay response");

        let final_ack = Frame::ack(1, 1, stream_id, 2);
        connector
            .send_frame(Direction::ConnectorToRelay, &final_ack)
            .expect("connector ACK is admitted");
        relay
            .receive_frame(Direction::ConnectorToRelay, &final_ack)
            .expect("relay receives connector ACK");

        let owner_state = ResumeDirectionState::from_sequence_snapshot(
            stream_id,
            relay.snapshot().direction(Direction::RelayToConnector),
        )
        .expect("relay sender snapshot encodes");
        M2Actor::validate_owner_stream_forget_state(
            &connector,
            Direction::RelayToConnector,
            &owner_state,
        )
        .expect("complementary endpoint state is valid");

        let mut byte_mismatch = owner_state.clone();
        byte_mismatch.sent_bytes += 1;
        assert!(
            M2Actor::validate_owner_stream_forget_state(
                &connector,
                Direction::RelayToConnector,
                &byte_mismatch,
            )
            .is_err()
        );

        let mut terminal_mismatch = owner_state.clone();
        terminal_mismatch.send_terminal =
            Some(tunnel_protocol::rotation_control::TerminalState::Reset { reason: 9 });
        assert!(
            M2Actor::validate_owner_stream_forget_state(
                &connector,
                Direction::RelayToConnector,
                &terminal_mismatch,
            )
            .is_err()
        );

        let mut replay_gap = owner_state.clone();
        replay_gap.peer_acked = replay_gap.last_emitted - 1;
        replay_gap.replay_floor = Some(replay_gap.last_emitted);
        assert!(
            M2Actor::validate_owner_stream_forget_state(
                &connector,
                Direction::RelayToConnector,
                &replay_gap,
            )
            .is_err()
        );

        let mut wrong_direction = owner_state;
        assert!(
            M2Actor::validate_owner_stream_forget_state(
                &connector,
                Direction::ConnectorToRelay,
                &wrong_direction,
            )
            .is_err()
        );
        wrong_direction.stream_id = stream_id + 1;
        assert!(
            M2Actor::validate_owner_stream_forget_state(
                &connector,
                Direction::RelayToConnector,
                &wrong_direction,
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn stream_forget_waits_for_owner_ack_on_independent_data_channel() {
        let stream_id = 41;
        let mut relay = StreamState::new(stream_id, 1_024).expect("relay sequence");
        let mut connector = StreamState::new(stream_id, 1_024).expect("connector sequence");

        // Complete both terminal directions, but deliberately send the relay's
        // terminal frame without an ACK for the connector's C2R FIN. The
        // connector can therefore send its final C2R ACK to the owner while
        // its local C2R sender still has peer_acked < last_emitted. The owner
        // observes that ACK and may publish STREAM_FORGET before its separate
        // data-channel ACK reaches the connector.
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
            .expect("relay observes the final C2R ACK");

        let relay_snapshot = relay.snapshot();
        assert_eq!(
            relay_snapshot
                .direction(Direction::ConnectorToRelay)
                .receive_terminal,
            Some(tunnel_protocol::sequence::Terminal::Fin)
        );
        assert_eq!(
            relay_snapshot
                .direction(Direction::ConnectorToRelay)
                .delivered_contiguous,
            1
        );
        let owner_state = ResumeDirectionState::from_sequence_snapshot(
            stream_id,
            relay_snapshot.direction(Direction::RelayToConnector),
        )
        .expect("owner terminal snapshot encodes");
        assert_eq!(owner_state.stream_id, stream_id);
        assert_eq!(
            owner_state.send_terminal,
            Some(tunnel_protocol::rotation_control::TerminalState::Fin)
        );
        assert_eq!(owner_state.peer_acked, owner_state.last_emitted);
        assert_eq!(
            connector
                .direction(Direction::ConnectorToRelay)
                .peer_acked(),
            0,
            "the connector has sent its final C2R ACK, but the owner's data ACK has not arrived"
        );
        assert_eq!(
            connector
                .direction(Direction::ConnectorToRelay)
                .send_terminal(),
            Some(tunnel_protocol::sequence::Terminal::Fin)
        );
        assert_eq!(
            connector
                .direction(Direction::RelayToConnector)
                .receive_terminal(),
            Some(tunnel_protocol::sequence::Terminal::Fin)
        );

        assert!(
            M2Actor::validate_owner_stream_forget_state(
                &connector,
                Direction::RelayToConnector,
                &owner_state,
            )
            .is_err(),
            "the owner proof is valid while the connector sender is still awaiting its data ACK"
        );

        let (mut actor, key, mut carrier_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = test_stream();
        stream.sequence = connector;
        stream.input.transition(InputEvent::Fin);
        stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("an open response direction accepts its FIN");
        actor.streams.insert(stream_id, stream);
        let forget = tunnel_protocol::rotation_control::StreamForget {
            message_id: "forget-before-owner-ack".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id,
            operation_id: "operation".to_owned(),
            direction: Direction::RelayToConnector,
            final_state: owner_state,
        };
        assert_eq!(forget.session_id, "session");
        assert_eq!(forget.epoch, 1);
        assert_eq!(forget.stream_id, stream_id);
        assert_eq!(forget.operation_id, "operation");
        assert_eq!(
            actor
                .streams
                .get(&stream_id)
                .expect("stream identity is retained")
                .operation_id,
            forget.operation_id
        );

        // This is the independent control-channel overtaking point. The proof
        // is authenticated and terminal, but local C2R peer_acked is still
        // behind; the staged runtime must retain the stream for revalidation.
        actor
            .handle_control(ControlMessage::StreamForget(forget))
            .await
            .expect("overtaking STREAM_FORGET enters bounded proof-pending state");
        assert!(actor.streams.contains_key(&stream_id));
        assert!(
            actor
                .pending_forgets
                .get(&stream_id)
                .is_some_and(|pending| {
                    pending.barriers.queued(&key) && pending.barriers.completed_len() == 0
                })
        );
        assert!(matches!(
            carrier_receiver
                .try_recv()
                .expect("proof-pending FORGET queues a carrier barrier"),
            CarrierCommand::Barrier
        ));

        // The owner's final data-channel ACK arrives after STREAM_FORGET. It
        // closes the exact C2R sender proof without changing the terminal
        // identity or either stream cursor.
        actor
            .handle_frame(key.clone(), Frame::ack(1, 1, stream_id, 1))
            .await
            .expect("later owner ACK must converge the local sender proof");
        let local = actor
            .streams
            .get(&stream_id)
            .expect("stream remains until its barrier completes")
            .sequence
            .snapshot();
        assert_eq!(
            local.direction(Direction::ConnectorToRelay).peer_acked,
            local.direction(Direction::ConnectorToRelay).last_emitted
        );
        assert_eq!(
            local.direction(Direction::ConnectorToRelay).send_terminal,
            Some(tunnel_protocol::sequence::Terminal::Fin)
        );
        assert_eq!(
            local
                .direction(Direction::RelayToConnector)
                .receive_terminal,
            Some(tunnel_protocol::sequence::Terminal::Fin)
        );
        assert!(actor.streams.contains_key(&stream_id));
        let pending_proof = actor
            .pending_forgets
            .get(&stream_id)
            .expect("proof remains retained until the barrier completes");
        M2Actor::validate_owner_stream_forget_state(
            &actor
                .streams
                .get(&stream_id)
                .expect("stream remains for final validation")
                .sequence,
            Direction::RelayToConnector,
            &pending_proof.forget.final_state,
        )
        .expect("the later owner ACK completes the exact terminal proof");

        actor
            .handle_barrier_complete(&key)
            .expect("the retained carrier barrier completes after the ACK");
        assert!(
            !actor.streams.contains_key(&stream_id),
            "reclamation must wait for both the later ACK and the carrier barrier"
        );
        assert!(!actor.pending_forgets.contains_key(&stream_id));
        assert_eq!(actor.forgotten_stream_through, stream_id);
    }

    /// An HTTP stream whose request FIN was received in order.
    fn http_stream_with_request_fin(stream_id: u64) -> M2Stream {
        let (notifier, _signal) = tunnel_http_bridge::reset_signal_pair();
        let mut stream = test_stream();
        stream.operation = HTTP_FORWARD_OPERATION.to_owned();
        stream.operation_id = format!("http-operation-{stream_id}");
        stream.sequence = StreamState::new(stream_id, 1024).expect("test sequence");
        stream.http = Some(m2_http::DeviceHttpState::new(
            notifier,
            1024,
            tunnel_http_bridge::PauseController::new(false),
            None,
        ));
        stream
            .sequence
            .receive_frame(
                Direction::RelayToConnector,
                &Frame::fin(1, 1, stream_id, 1, 0),
            )
            .expect("request FIN");
        stream
    }

    fn cancel_for(stream_id: u64) -> Cancel {
        Cancel::new(
            format!("cancel-{stream_id}"),
            "session",
            1,
            stream_id,
            format!("http-operation-{stream_id}"),
        )
    }

    /// Review item 2: an owner CANCEL for an exchange whose response FIN is
    /// already sequenced, or already retained behind a writer freeze, must not
    /// queue a RESET after that FIN: the owner reclaims the stream on both
    /// FINs and never acknowledges the trailing RESET.
    #[tokio::test]
    async fn owner_cancel_after_a_settled_http_exchange_emits_no_reset() {
        let (mut actor, _key, mut carrier_receiver, _control) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);

        let sequenced = 11;
        let mut stream = http_stream_with_request_fin(sequenced);
        stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("an open response direction accepts its FIN");
        actor.streams.insert(sequenced, stream);
        actor
            .handle_cancel(cancel_for(sequenced))
            .await
            .expect("cancel is accepted");
        let stream = actor.streams.get(&sequenced).expect("stream retained");
        assert!(
            !stream.output.reset() && !stream.output.reset_queued(),
            "no RESET after the sequenced FIN"
        );
        assert!(carrier_receiver.try_recv().is_err(), "nothing was queued");
        assert!(
            stream
                .http
                .as_ref()
                .is_some_and(|http| http.cancel_received)
        );

        let deferred = 13;
        actor
            .streams
            .insert(deferred, http_stream_with_request_fin(deferred));
        actor.admission.apply(AdmissionEvent::Freeze);
        actor
            .emit_or_defer(PendingOutput {
                stream_id: deferred,
                kind: FrameKind::Fin,
                payload: Vec::new(),
                reset_reason: None,
            })
            .await
            .expect("FIN deferred behind the freeze");
        actor
            .handle_cancel(cancel_for(deferred))
            .await
            .expect("cancel is accepted");
        let kinds = actor
            .pending_outputs
            .iter()
            .filter(|output| output.stream_id == deferred)
            .map(|output| output.kind)
            .collect::<Vec<_>>();
        assert_eq!(
            kinds,
            vec![FrameKind::Fin],
            "no RESET behind the deferred FIN"
        );
        let stream = actor.streams.get(&deferred).expect("stream retained");
        assert!(!stream.output.reset_queued());

        // Expiry follows the same rule for the deferred FIN.
        actor
            .expire_stream(deferred)
            .await
            .expect("expiry of a settled exchange is a no-op");
        assert_eq!(
            actor
                .pending_outputs
                .iter()
                .filter(|output| output.stream_id == deferred)
                .count(),
            1
        );

        // An unfinished exchange is still reset by the CANCEL.
        let unfinished = 15;
        let mut stream = http_stream_with_request_fin(unfinished);
        stream.sequence = StreamState::new(unfinished, 1024).expect("test sequence");
        actor.streams.insert(unfinished, stream);
        actor
            .handle_cancel(cancel_for(unfinished))
            .await
            .expect("cancel is accepted");
        assert!(
            actor
                .pending_outputs
                .iter()
                .any(|output| output.stream_id == unfinished && output.kind == FrameKind::Reset),
            "an unfinished exchange still gets its RESET"
        );
    }

    #[tokio::test]
    async fn stream_forget_proof_deadline_is_absolute_and_not_reset_by_retry() {
        let stream_id = 42;
        let (sequence, final_state) = test_owner_forget_before_owner_ack(stream_id);
        let (mut actor, key, mut carrier_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = test_stream();
        stream.sequence = sequence;
        stream.input.transition(InputEvent::Fin);
        stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("an open response direction accepts its FIN");
        actor.streams.insert(stream_id, stream);
        let forget = tunnel_protocol::rotation_control::StreamForget {
            message_id: "forget-deadline-fixed".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id,
            operation_id: "operation".to_owned(),
            direction: Direction::RelayToConnector,
            final_state,
        };

        actor
            .handle_control(ControlMessage::StreamForget(forget.clone()))
            .await
            .expect("incomplete but convergent proof is retained");
        let initial_deadline = actor
            .pending_forgets
            .get(&stream_id)
            .and_then(|pending| pending.proof.deadline())
            .expect("proof-pending FORGET has an absolute deadline");
        assert!(matches!(
            carrier_receiver
                .try_recv()
                .expect("initial FORGET barrier is queued"),
            CarrierCommand::Barrier
        ));

        actor
            .handle_control(ControlMessage::StreamForget(forget))
            .await
            .expect("same proof is idempotent while it remains pending");
        assert_eq!(
            actor
                .pending_forgets
                .get(&stream_id)
                .and_then(|pending| pending.proof.deadline()),
            Some(initial_deadline),
            "a duplicate control message must not extend the proof window"
        );

        // Completing the physical barrier before the missing ACK only resets
        // the bounded carrier barrier set; it must not renew the proof clock.
        actor
            .handle_barrier_complete(&key)
            .expect("premature barrier completion remains bounded");
        assert!(actor.streams.contains_key(&stream_id));
        assert_eq!(
            actor
                .pending_forgets
                .get(&stream_id)
                .and_then(|pending| pending.proof.deadline()),
            Some(initial_deadline),
            "barrier retry must retain the original absolute deadline"
        );
        assert!(
            actor
                .pending_forgets
                .get(&stream_id)
                .is_some_and(|pending| pending.barriers.queued_len() == 0)
        );

        actor
            .pending_forgets
            .get_mut(&stream_id)
            .expect("pending proof remains retained")
            .proof
            .set_awaited_deadline(Instant::now() - Duration::from_millis(1));
        let error = actor
            .retry_pending_forget_barriers()
            .expect_err("an expired proof must fail closed");
        assert!(
            is_expired_forget_proof(&error),
            "a consistent proof that ran out of time is the retryable expiry: {error:?}"
        );
        assert!(actor.streams.contains_key(&stream_id));
        assert!(actor.pending_forgets.contains_key(&stream_id));
    }

    #[tokio::test]
    /// The owner's final ACK processed after the deadline completes the
    /// proof (task row M6-C105, review): validation runs before the clock is
    /// consulted, because a proof that is complete when it is examined is
    /// complete, and the deadline bounds retention rather than proving
    /// anything. Before M6-C105 this ACK could not rescue the proof and the
    /// session failed. Reclamation still waits for the carrier barriers.
    async fn stream_forget_owner_ack_processed_after_expiry_completes_the_proof() {
        let stream_id = 43;
        let (sequence, final_state) = test_owner_forget_before_owner_ack(stream_id);
        let (mut actor, key, mut carrier_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = test_stream();
        stream.sequence = sequence;
        stream.input.transition(InputEvent::Fin);
        stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("an open response direction accepts its FIN");
        actor.streams.insert(stream_id, stream);
        actor
            .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
                message_id: "forget-late-ack-after-expiry".to_owned(),
                reply_to: String::new(),
                session_id: "session".to_owned(),
                epoch: 1,
                stream_id,
                operation_id: "operation".to_owned(),
                direction: Direction::RelayToConnector,
                final_state,
            })
            .expect("incomplete but convergent proof is retained");
        assert!(matches!(
            carrier_receiver
                .try_recv()
                .expect("initial FORGET barrier is queued"),
            CarrierCommand::Barrier
        ));
        actor
            .pending_forgets
            .get_mut(&stream_id)
            .expect("proof remains retained")
            .proof
            .set_awaited_deadline(Instant::now() - Duration::from_millis(1));

        actor
            .handle_frame(key, Frame::ack(1, 1, stream_id, 1))
            .await
            .expect("an ACK that completes the proof is accepted after the deadline");
        let pending = actor
            .pending_forgets
            .get(&stream_id)
            .expect("the FORGET waits for its carrier barriers");
        assert!(!pending.proof.pending(), "the proof is complete");
        assert!(pending.proof.deadline().is_none());
        assert!(
            actor.streams.contains_key(&stream_id),
            "nothing is reclaimed before the barriers complete"
        );
        assert_eq!(actor.forgotten_stream_through, 0);
    }

    fn is_expired_forget_proof(error: &ClientError) -> bool {
        matches!(
            error,
            ClientError::Transport { scope, detail }
                if *scope == crate::STREAM_FORGET_PROOF_SCOPE
                    && detail == crate::STREAM_FORGET_PROOF_EXPIRED
        )
    }

    /// Task row M6-C159: under load the FORGET's barrier usually completes
    /// before the owner's final data-channel ACK, so the barrier set is reset
    /// and the FORGET waits.  Another FORGET's arrival must not re-queue it
    /// (a barrier/reset busy loop), and the ACK that completes the proof must
    /// queue the barrier again at once; before this only the 100 ms deadline
    /// tick did,
    /// so every such FORGET held its OPEN journal entry for a tick and one
    /// device's echo rate was capped near 128 entries per tick (measured on
    /// hosted Linux: 127 of 128 journal entries held by FORGETs with no
    /// barrier queued, `RESOURCE_EXHAUSTED` "OPEN idempotency retention is
    /// full" from about 555 echoes per second).
    #[tokio::test]
    async fn m6c159_the_owner_ack_that_completes_a_forget_proof_queues_its_barrier_at_once() {
        let stream_id = 43;
        let (sequence, final_state) = test_owner_forget_before_owner_ack(stream_id);
        let (mut actor, key, mut carrier_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = test_stream();
        stream.sequence = sequence;
        stream.input.transition(InputEvent::Fin);
        stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("an open response direction accepts its FIN");
        actor.streams.insert(stream_id, stream);
        actor
            .handle_control(ControlMessage::StreamForget(
                tunnel_protocol::rotation_control::StreamForget {
                    message_id: format!("forget-m6c159-{stream_id}"),
                    reply_to: String::new(),
                    session_id: "session".to_owned(),
                    epoch: 1,
                    stream_id,
                    operation_id: "operation".to_owned(),
                    direction: Direction::RelayToConnector,
                    final_state,
                },
            ))
            .await
            .expect("a proof awaiting only the owner ACK is retained");
        assert!(matches!(
            carrier_receiver.try_recv(),
            Ok(CarrierCommand::Barrier)
        ));

        // The barrier drains before the owner's ACK: the proof still fails,
        // so the barrier set is reset and nothing is queued.
        actor
            .handle_barrier_complete(&key)
            .expect("a barrier that beats the ACK leaves the FORGET retained");
        assert!(actor.streams.contains_key(&stream_id));
        assert!(actor.pending_forgets.get(&stream_id).is_some_and(
            |pending| pending.proof.pending()
                && pending.barriers.queued_len() == 0
                && pending.barriers.completed_len() == 0
        ));
        assert!(carrier_receiver.try_recv().is_err());

        // Another stream's FORGET arriving now queues only its own barrier:
        // re-queuing this reset one on every arrival was a barrier/reset
        // busy loop under load.
        let other = stream_id + 2;
        let (other_sequence, other_final) = test_owner_forget_before_owner_ack(other);
        let mut other_stream = test_stream();
        other_stream.sequence = other_sequence;
        other_stream.input.transition(InputEvent::Fin);
        other_stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("an open response direction accepts its FIN");
        actor.streams.insert(other, other_stream);
        actor
            .handle_control(ControlMessage::StreamForget(
                tunnel_protocol::rotation_control::StreamForget {
                    message_id: format!("forget-m6c159-{other}"),
                    reply_to: String::new(),
                    session_id: "session".to_owned(),
                    epoch: 1,
                    stream_id: other,
                    operation_id: "operation".to_owned(),
                    direction: Direction::RelayToConnector,
                    final_state: other_final,
                },
            ))
            .await
            .expect("the other FORGET is retained too");
        assert!(matches!(
            carrier_receiver.try_recv(),
            Ok(CarrierCommand::Barrier)
        ));
        assert!(
            carrier_receiver.try_recv().is_err(),
            "the reset FORGET's barrier is not re-queued by another arrival"
        );
        assert!(
            actor
                .pending_forgets
                .get(&stream_id)
                .is_some_and(|pending| pending.barriers.queued_len() == 0)
        );

        // The owner's ACK completes the proof and queues the barrier now,
        // without waiting for a deadline tick.
        actor
            .handle_frame(key.clone(), Frame::ack(1, 1, stream_id, 1))
            .await
            .expect("the owner ACK converges the proof");
        assert!(
            matches!(carrier_receiver.try_recv(), Ok(CarrierCommand::Barrier)),
            "the converging ACK queues the FORGET barrier at once"
        );
        assert!(
            actor
                .pending_forgets
                .get(&stream_id)
                .is_some_and(|pending| !pending.proof.pending() && pending.barriers.queued(&key))
        );
        actor
            .handle_barrier_complete(&key)
            .expect("the requeued barrier completes the FORGET");
        assert!(!actor.streams.contains_key(&stream_id));
        assert!(!actor.pending_forgets.contains_key(&stream_id));
        assert_eq!(actor.forgotten_stream_through, stream_id);
    }

    /// Retain a proof-pending FORGET for `stream_id`: the owner's control
    /// message has arrived, the owner's final data-channel ACK for the
    /// connector's FIN has not. Returns the actor, the carrier key and the
    /// held ACK.
    async fn retained_forget_awaiting_owner_ack(stream_id: u64) -> (M2Actor, CarrierKey, Frame) {
        let (sequence, final_state) = test_owner_forget_before_owner_ack(stream_id);
        let (mut actor, key, mut carrier_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = test_stream();
        stream.sequence = sequence;
        stream.input.transition(InputEvent::Fin);
        stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("an open response direction accepts its FIN");
        actor.streams.insert(stream_id, stream);
        actor
            .handle_control(ControlMessage::StreamForget(
                tunnel_protocol::rotation_control::StreamForget {
                    message_id: format!("forget-m6c105-{stream_id}"),
                    reply_to: String::new(),
                    session_id: "session".to_owned(),
                    epoch: 1,
                    stream_id,
                    operation_id: "operation".to_owned(),
                    direction: Direction::RelayToConnector,
                    final_state,
                },
            ))
            .await
            .expect("a consistent proof awaiting only the owner ACK is retained");
        assert!(matches!(
            carrier_receiver
                .try_recv()
                .expect("initial FORGET barrier is queued"),
            CarrierCommand::Barrier
        ));
        assert!(
            actor.pending_forgets.get(&stream_id).is_some_and(
                |pending| pending.proof.pending() && pending.proof.deadline().is_some()
            )
        );
        (actor, key, Frame::ack(1, 1, stream_id, 1))
    }

    /// Task row M6-C105, the live defect: `tunnel-client connect` frozen for
    /// 40 s (SIGSTOP) with an echo in flight exited 1 with a non-retryable
    /// `PROTOCOL_ERROR` "STREAM_FORGET terminal proof did not converge before
    /// its deadline". The owner's FORGET had been retained waiting for the
    /// owner's final data-channel ACK; the process was stopped for longer
    /// than the 5 s window (`std::time::Instant` keeps running while a
    /// process is stopped); on resume the actor's biased select runs the
    /// deadline tick before the data reader delivers the ACK -- or the relay
    /// has evicted the session and the ACK never comes. Nothing the peer sent
    /// was wrong: the expiry must be a retryable transport failure, so the
    /// reconnect loop starts a fresh session.
    #[tokio::test]
    async fn m6c105_a_forget_proof_outlived_by_a_stall_expires_retryable() {
        let stream_id = 44;
        let (mut actor, _key, _held_ack) = retained_forget_awaiting_owner_ack(stream_id).await;

        // The stall: the window passes with the ACK still unread.
        actor
            .pending_forgets
            .get_mut(&stream_id)
            .expect("proof remains retained")
            .proof
            .set_awaited_deadline(Instant::now() - Duration::from_secs(35));

        // What the deadline tick runs first after the resume.
        let error = actor
            .retry_pending_forget_barriers()
            .expect_err("an expired proof still ends the session");
        assert_eq!(error.code(), "TRANSPORT_ERROR", "{error:?}");
        assert!(error.retryable(), "a stall is retryable: {error:?}");
        assert!(is_expired_forget_proof(&error), "{error:?}");
        assert_eq!(
            error.to_string(),
            "STREAM_FORGET terminal proof did not converge before its deadline"
        );
        // Nothing was reclaimed or reported complete by the expiry: the
        // stream, its FORGET and the watermark are untouched, and the session
        // ends with them.
        assert!(actor.streams.contains_key(&stream_id));
        assert!(actor.pending_forgets.contains_key(&stream_id));
        assert_eq!(actor.forgotten_stream_through, 0);

        // The actor loop ends the session on this error, so the held ACK is
        // never read in this session; the successor starts without it.
    }

    /// M6-C121 review probe: the M6-C105 invalid-owner-snapshot proof (more
    /// bytes sent than send credit) with the connector's own C2R FIN never
    /// emitted.  The owner publishes STREAM_FORGET only after it has received
    /// the connector's C2R terminal, so a FORGET that arrives before this
    /// connector emitted one contradicts the connector's state; together
    /// with an invalid snapshot it must stay a non-retryable
    /// `PROTOCOL_ERROR`, whether refused at once or at expiry, and never be
    /// laundered into the retryable expiry.
    #[tokio::test]
    async fn m6c121_a_forget_before_the_connector_terminal_with_an_invalid_snapshot_stays_a_protocol_error()
     {
        let stream_id = 48;
        let mut relay = StreamState::new(stream_id, 1_024).expect("relay sequence");
        let mut connector = StreamState::new(stream_id, 1_024).expect("connector sequence");
        for frame in [
            Frame::data(1, 1, stream_id, 1, 0, b"synth".to_vec()),
            Frame::fin(1, 1, stream_id, 2, 0),
        ] {
            relay
                .send_frame(Direction::RelayToConnector, &frame)
                .expect("relay frame is admitted");
            connector
                .receive_frame(Direction::RelayToConnector, &frame)
                .expect("connector receives relay frame");
        }
        connector
            .mark_delivered(Direction::RelayToConnector, 2)
            .expect("connector delivers relay DATA and FIN");
        let connector_ack = Frame::ack(1, 1, stream_id, 2);
        connector
            .send_frame(Direction::ConnectorToRelay, &connector_ack)
            .expect("connector ACK is admitted");
        relay
            .receive_frame(Direction::ConnectorToRelay, &connector_ack)
            .expect("relay observes the ACK");
        let mut final_state = ResumeDirectionState::from_sequence_snapshot(
            stream_id,
            relay.snapshot().direction(Direction::RelayToConnector),
        )
        .expect("owner terminal snapshot encodes");
        assert_eq!(final_state.sent_bytes, 5);
        final_state.send_credit = 1;

        let (mut actor, _key, _carrier_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = test_stream();
        stream.sequence = connector;
        stream.input.transition(InputEvent::Fin);
        actor.streams.insert(stream_id, stream);
        let forget = tunnel_protocol::rotation_control::StreamForget {
            message_id: "forget-m6c121-probe".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id,
            operation_id: "operation".to_owned(),
            direction: Direction::RelayToConnector,
            final_state,
        };
        let error = match actor
            .handle_control(ControlMessage::StreamForget(forget))
            .await
        {
            Err(error) => error,
            Ok(()) => {
                actor
                    .pending_forgets
                    .get_mut(&stream_id)
                    .expect("a retained proof")
                    .proof
                    .set_awaited_deadline(Instant::now() - Duration::from_millis(1));
                actor
                    .retry_pending_forget_barriers()
                    .expect_err("an expired proof ends the session")
            }
        };
        assert_eq!(error.code(), "PROTOCOL_ERROR", "{error:?}");
        assert!(!error.retryable(), "{error:?}");
        assert!(actor.streams.contains_key(&stream_id));
        assert_eq!(actor.forgotten_stream_through, 0);
    }

    /// M6-C121, the narrowing clause: deferred output behind an emitted,
    /// unacknowledged C2R terminal is held only if the full validation holds
    /// with that output and the owner's ACK treated as pending.  Here the
    /// shape is the measured one but the owner snapshot is invalid in itself
    /// (M6-C105's probe: more bytes sent than send credit), so the FORGET
    /// must stay a non-retryable `PROTOCOL_ERROR`, whether refused at once or
    /// at expiry, and never become the retryable expiry.  Without this test
    /// the clause had no witness: dropping the full validation from
    /// `stream_forget_connector_sender_lagging` left every test green
    /// (verification of M6-C141, 2026-09-28).
    #[tokio::test]
    async fn m6c121_deferred_output_behind_an_emitted_terminal_with_an_invalid_snapshot_stays_a_protocol_error()
     {
        let stream_id = 50;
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
        for frame in [
            Frame::data(1, 1, stream_id, 1, 0, b"synth".to_vec()),
            Frame::fin(1, 1, stream_id, 2, 0),
        ] {
            relay
                .send_frame(Direction::RelayToConnector, &frame)
                .expect("relay frame is admitted");
            connector
                .receive_frame(Direction::RelayToConnector, &frame)
                .expect("connector receives relay frame");
        }
        connector
            .mark_delivered(Direction::RelayToConnector, 2)
            .expect("connector delivers relay DATA and FIN");
        let connector_ack = Frame::ack(1, 1, stream_id, 2);
        connector
            .send_frame(Direction::ConnectorToRelay, &connector_ack)
            .expect("connector final C2R ACK is admitted");
        relay
            .receive_frame(Direction::ConnectorToRelay, &connector_ack)
            .expect("relay observes final C2R ACK");
        let mut final_state = ResumeDirectionState::from_sequence_snapshot(
            stream_id,
            relay.snapshot().direction(Direction::RelayToConnector),
        )
        .expect("owner terminal snapshot encodes");
        assert_eq!(final_state.sent_bytes, 5);
        final_state.send_credit = 1;

        let (mut actor, _key, _carrier_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = test_stream();
        stream.sequence = connector;
        stream.input.transition(InputEvent::Fin);
        stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("an open response direction accepts its FIN");
        actor.streams.insert(stream_id, stream);
        actor.pending_outputs.push_back(PendingOutput {
            stream_id,
            kind: FrameKind::Data,
            payload: b"deferred".to_vec(),
            reset_reason: None,
        });
        actor.pending_output_bytes = 8;
        let forget = tunnel_protocol::rotation_control::StreamForget {
            message_id: "forget-m6c121-deferred-invalid".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id,
            operation_id: "operation".to_owned(),
            direction: Direction::RelayToConnector,
            final_state,
        };
        assert!(
            actor.stream_forget_proof_may_converge_with(&forget, true),
            "the probe has the measured shape: only deferred output and the owner's ACK lag"
        );
        let error = match actor
            .handle_control(ControlMessage::StreamForget(forget))
            .await
        {
            Err(error) => error,
            Ok(()) => {
                actor
                    .pending_forgets
                    .get_mut(&stream_id)
                    .expect("a retained proof")
                    .proof
                    .set_awaited_deadline(Instant::now() - Duration::from_millis(1));
                actor
                    .retry_pending_forget_barriers()
                    .expect_err("an expired proof ends the session")
            }
        };
        assert_eq!(error.code(), "PROTOCOL_ERROR", "{error:?}");
        assert!(!error.retryable(), "{error:?}");
        assert!(actor.streams.contains_key(&stream_id));
        assert_eq!(actor.forgotten_stream_through, 0);
    }

    /// M6-C121, the measured shape: under a consumer flood the owner's
    /// STREAM_FORGET arrived while this connector had emitted its C2R
    /// terminal (not yet acknowledged) and still held deferred output for
    /// the stream in `pending_outputs`.  `stream_forget_proof_may_converge`
    /// refused any deferred output outright, so `connect` exited with the
    /// terminal "STREAM_FORGET connector sender evidence is incomplete".
    /// The full validation holds with that output and the owner's ACK
    /// pending, so the FORGET must be held for the bounded window, never
    /// reclaim the stream, and expire as the retryable M6-C105 outcome.
    #[tokio::test]
    async fn m6c121_a_forget_with_deferred_output_behind_an_emitted_terminal_is_held_then_retryable()
     {
        let stream_id = 47;
        let (sequence, final_state) = test_owner_forget_before_owner_ack(stream_id);
        let (mut actor, _key, _carrier_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = test_stream();
        stream.sequence = sequence;
        stream.input.transition(InputEvent::Fin);
        stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("an open response direction accepts its FIN");
        actor.streams.insert(stream_id, stream);
        actor.pending_outputs.push_back(PendingOutput {
            stream_id,
            kind: FrameKind::Data,
            payload: b"deferred".to_vec(),
            reset_reason: None,
        });
        actor.pending_output_bytes = 8;
        let forget = tunnel_protocol::rotation_control::StreamForget {
            message_id: "forget-m6c121-deferred".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id,
            operation_id: "operation".to_owned(),
            direction: Direction::RelayToConnector,
            final_state,
        };
        assert!(
            !actor.stream_forget_proof_may_converge(&forget),
            "the M6-C105 precondition alone refuses deferred output"
        );
        actor
            .handle_control(ControlMessage::StreamForget(forget))
            .await
            .unwrap_or_else(|error| {
                panic!(
                    "deferred output behind an emitted terminal must not end connect: {}",
                    error.safe_message()
                )
            });
        assert!(
            actor.pending_forgets.get(&stream_id).is_some_and(
                |pending| pending.proof.pending() && pending.proof.deadline().is_some()
            )
        );
        actor
            .retry_pending_forget_barriers()
            .expect("within the window the proof stays retained");
        assert!(actor.streams.contains_key(&stream_id));

        actor
            .pending_forgets
            .get_mut(&stream_id)
            .expect("proof remains retained")
            .proof
            .set_awaited_deadline(Instant::now() - Duration::from_millis(1));
        let error = actor
            .retry_pending_forget_barriers()
            .expect_err("an expired proof still ends the session");
        assert!(error.retryable(), "{error:?}");
        assert!(is_expired_forget_proof(&error), "{error:?}");
        assert!(actor.streams.contains_key(&stream_id));
        assert_eq!(actor.forgotten_stream_through, 0);
    }

    /// M6-C121, review of PR #182: the owner publishes STREAM_FORGET only
    /// after it has received this connector's C2R terminal, so a FORGET
    /// that arrives before the connector emitted one is a contradiction
    /// even when the owner's own R2C proof is consistent.  It must stay a
    /// non-retryable `PROTOCOL_ERROR`, never a held or retryable proof.
    #[tokio::test]
    async fn m6c121_a_forget_before_the_connector_emitted_its_terminal_stays_a_protocol_error() {
        let stream_id = 49;
        let mut relay = StreamState::new(stream_id, 1_024).expect("relay sequence");
        let mut connector = StreamState::new(stream_id, 1_024).expect("connector sequence");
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
            .expect("connector ACK is admitted");
        relay
            .receive_frame(Direction::ConnectorToRelay, &connector_ack)
            .expect("relay receives connector ACK");
        let final_state = ResumeDirectionState::from_sequence_snapshot(
            stream_id,
            relay.snapshot().direction(Direction::RelayToConnector),
        )
        .expect("owner terminal snapshot encodes");

        let (mut actor, _key, _carrier_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = test_stream();
        stream.sequence = connector;
        stream.input.transition(InputEvent::Fin);
        actor.streams.insert(stream_id, stream);
        let error = actor
            .handle_control(ControlMessage::StreamForget(
                tunnel_protocol::rotation_control::StreamForget {
                    message_id: "forget-m6c121-no-terminal".to_owned(),
                    reply_to: String::new(),
                    session_id: "session".to_owned(),
                    epoch: 1,
                    stream_id,
                    operation_id: "operation".to_owned(),
                    direction: Direction::RelayToConnector,
                    final_state,
                },
            ))
            .await
            .expect_err("a FORGET before the connector's terminal is refused");
        assert_eq!(error.code(), "PROTOCOL_ERROR", "{error:?}");
        assert!(!error.retryable(), "{error:?}");
        assert!(actor.pending_forgets.is_empty());
        assert!(actor.streams.contains_key(&stream_id));
    }

    /// The other half of M6-C105: an expired proof that the connector's own
    /// evidence now **contradicts** is the peer's protocol violation, and
    /// stays the validator's non-retryable error rather than being laundered
    /// into a retryable expiry.
    #[tokio::test]
    async fn m6c105_an_expired_forget_proof_contradicted_by_evidence_stays_a_protocol_error() {
        let stream_id = 45;
        let (mut actor, _key, _held_ack) = retained_forget_awaiting_owner_ack(stream_id).await;
        let pending = actor
            .pending_forgets
            .get_mut(&stream_id)
            .expect("proof remains retained");
        // The owner's R2C sender evidence no longer matches what this
        // connector received.
        pending.forget.final_state.sent_bytes += 1;
        pending
            .proof
            .set_awaited_deadline(Instant::now() - Duration::from_millis(1));

        let error = actor
            .retry_pending_forget_barriers()
            .expect_err("contradicting evidence fails closed");
        assert_eq!(error.code(), "PROTOCOL_ERROR", "{error:?}");
        assert!(!error.retryable(), "{error:?}");
        assert!(
            matches!(
                &error,
                ClientError::Protocol(message)
                    if message == "STREAM_FORGET owner and connector receive evidence mismatch"
            ),
            "{error:?}"
        );
        assert!(actor.pending_forgets.contains_key(&stream_id));
        assert_eq!(actor.forgotten_stream_through, 0);
    }

    /// M6-C105, review: an owner snapshot that is invalid **in itself** --
    /// here more bytes sent than send credit -- passes the convergence
    /// precondition, which compares it only with the connector's receive
    /// side, yet is a protocol violation that the sequence reconciliation's
    /// snapshot invariants refuse. An expired proof carrying it must stay a
    /// non-retryable `PROTOCOL_ERROR`, not become a retryable expiry.
    #[tokio::test]
    async fn m6c105_an_expired_forget_proof_with_an_invalid_owner_snapshot_stays_a_protocol_error()
    {
        let stream_id = 46;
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
        for frame in [
            Frame::data(1, 1, stream_id, 1, 0, b"synth".to_vec()),
            Frame::fin(1, 1, stream_id, 2, 0),
        ] {
            relay
                .send_frame(Direction::RelayToConnector, &frame)
                .expect("relay frame is admitted");
            connector
                .receive_frame(Direction::RelayToConnector, &frame)
                .expect("connector receives relay frame");
        }
        connector
            .mark_delivered(Direction::RelayToConnector, 2)
            .expect("connector delivers relay DATA and FIN");
        let connector_ack = Frame::ack(1, 1, stream_id, 2);
        connector
            .send_frame(Direction::ConnectorToRelay, &connector_ack)
            .expect("connector final C2R ACK is admitted");
        relay
            .receive_frame(Direction::ConnectorToRelay, &connector_ack)
            .expect("relay observes final C2R ACK");
        let mut final_state = ResumeDirectionState::from_sequence_snapshot(
            stream_id,
            relay.snapshot().direction(Direction::RelayToConnector),
        )
        .expect("owner terminal snapshot encodes");
        assert_eq!(final_state.sent_bytes, 5);
        final_state.send_credit = 1;

        let (mut actor, _key, mut carrier_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let mut stream = test_stream();
        stream.sequence = connector;
        stream.input.transition(InputEvent::Fin);
        stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("an open response direction accepts its FIN");
        actor.streams.insert(stream_id, stream);
        let forget = tunnel_protocol::rotation_control::StreamForget {
            message_id: "forget-m6c105-invalid-snapshot".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id,
            operation_id: "operation".to_owned(),
            direction: Direction::RelayToConnector,
            final_state,
        };
        assert!(
            actor.stream_forget_proof_may_converge(&forget),
            "the precondition alone does not see the invalid snapshot"
        );
        actor
            .handle_control(ControlMessage::StreamForget(forget))
            .await
            .expect("retained while the owner ACK is pending, as before M6-C105");
        assert!(matches!(
            carrier_receiver
                .try_recv()
                .expect("initial FORGET barrier is queued"),
            CarrierCommand::Barrier
        ));
        actor
            .pending_forgets
            .get_mut(&stream_id)
            .expect("proof remains retained")
            .proof
            .set_awaited_deadline(Instant::now() - Duration::from_millis(1));

        let error = actor
            .retry_pending_forget_barriers()
            .expect_err("an expired proof fails closed");
        assert_eq!(error.code(), "PROTOCOL_ERROR", "{error:?}");
        assert!(!error.retryable(), "{error:?}");
        assert!(!is_expired_forget_proof(&error), "{error:?}");
        assert!(actor.pending_forgets.contains_key(&stream_id));
        assert_eq!(actor.forgotten_stream_through, 0);
    }

    #[tokio::test]
    async fn stream_forget_clears_ack_deadline_but_waits_for_active_roster_and_barriers() {
        let (mut actor, active_key, mut active_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let candidate_key = CarrierKey::new(2, "candidate");
        let (candidate_tx, mut candidate_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        actor.candidate = Some(Carrier {
            key: candidate_key.clone(),
            local_addr: None,
            tx: candidate_tx,
            pending_controls: BTreeMap::new(),
            reader_cancel: CancellationToken::new(),
            reader: None,
            writer: None,
        });
        let attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "rotation",
            active_key.generation,
            candidate_key.generation,
            active_key.connection_id.clone(),
            candidate_key.connection_id.clone(),
        );
        let now = actor.now_ms();
        actor
            .rotation
            .prepare(attempt.clone(), now)
            .expect("rotation prepares");
        actor
            .rotation
            .candidate_ready(&attempt, now)
            .expect("candidate is ready");
        actor
            .rotation
            .quiesce(
                &attempt,
                tunnel_protocol::rotation_control::StreamRoster::new("snapshot", vec![1]),
                now,
            )
            .expect("rotation enters quiescing");

        let (sequence, final_state) = test_owner_forget_before_owner_ack(1);
        let mut stream = test_stream();
        stream.sequence = sequence;
        stream.input.transition(InputEvent::Fin);
        stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("an open response direction accepts its FIN");
        actor.streams.insert(1, stream);
        actor
            .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
                message_id: "forget-converged-before-active".to_owned(),
                reply_to: String::new(),
                session_id: "session".to_owned(),
                epoch: 1,
                stream_id: 1,
                operation_id: "operation".to_owned(),
                direction: Direction::RelayToConnector,
                final_state,
            })
            .expect("proof-pending FORGET queues both immutable barriers");
        let pending = actor
            .pending_forgets
            .get(&1)
            .expect("proof remains roster-retained");
        assert!(pending.proof.pending());
        assert!(pending.proof.deadline().is_some());
        assert!(pending.defer_reclamation);
        assert_eq!(pending.barriers.queued_len(), 2);
        assert!(matches!(
            active_receiver
                .try_recv()
                .expect("active carrier barrier is queued"),
            CarrierCommand::Barrier
        ));
        assert!(matches!(
            candidate_receiver
                .try_recv()
                .expect("candidate carrier barrier is queued"),
            CarrierCommand::Barrier
        ));

        // The ACK converges the proof while the rotation still owns the
        // immutable roster. Refresh must clear only the proof lease; the
        // stream and both original carrier barriers remain retained.
        actor
            .handle_frame(active_key.clone(), Frame::ack(1, 1, 1, 1))
            .await
            .expect("timely owner ACK converges the proof");
        let pending = actor
            .pending_forgets
            .get(&1)
            .expect("proof remains retained after ACK");
        assert!(!pending.proof.pending());
        assert!(pending.proof.deadline().is_none());
        assert!(actor.streams.contains_key(&1));

        actor
            .handle_barrier_complete(&candidate_key)
            .expect("candidate barrier completes while quiescing");
        actor
            .handle_barrier_complete(&active_key)
            .expect("active barrier completes while quiescing");
        assert!(actor.streams.contains_key(&1));
        let pending = actor
            .pending_forgets
            .get(&1)
            .expect("stream remains in immutable roster");
        assert!(pending.defer_reclamation);
        assert!(pending.proof.deadline().is_none());
        assert_eq!(
            pending.barriers.queued_len(),
            pending.barriers.completed_len()
        );
        assert_eq!(actor.rotation.phase(), RotationPhase::Quiescing);

        actor
            .rotation
            .abort(&attempt, actor.now_ms(), RecoveryReason::ControlLost)
            .expect("test rotation aborts before commit");
        let close_time = actor.now_ms();
        actor
            .rotation
            .candidate_closed(
                &attempt,
                RotationSide::Connector,
                ClosureEvidence::closed(candidate_key.connection_id.clone()),
                close_time,
            )
            .expect("connector candidate closure is recorded");
        actor
            .rotation
            .candidate_closed(
                &attempt,
                RotationSide::Owner,
                ClosureEvidence::closed(candidate_key.connection_id),
                close_time,
            )
            .expect("owner candidate closure activates the old carrier");
        assert_eq!(actor.rotation.phase(), RotationPhase::Active);
        actor
            .complete_ready_stream_forgets()
            .expect("active phase permits completed roster cleanup");
        assert!(!actor.streams.contains_key(&1));
        assert!(!actor.pending_forgets.contains_key(&1));
        assert_eq!(actor.forgotten_stream_through, 1);
    }

    #[test]
    fn stream_forget_rejects_immutable_nonconvergent_terminal_proof() {
        let (mut actor, _key, mut carrier_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let (sequence, mut final_state) = test_owner_forget_before_owner_ack(1);
        let mut stream = test_stream();
        stream.sequence = sequence;
        stream.input.transition(InputEvent::Fin);
        stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("an open response direction accepts its FIN");
        final_state.send_terminal =
            Some(tunnel_protocol::rotation_control::TerminalState::Reset { reason: 77 });
        actor.streams.insert(1, stream);
        let error = actor
            .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
                message_id: "forget-immutable-terminal-mismatch".to_owned(),
                reply_to: String::new(),
                session_id: "session".to_owned(),
                epoch: 1,
                stream_id: 1,
                operation_id: "operation".to_owned(),
                direction: Direction::RelayToConnector,
                final_state,
            })
            .expect_err("a terminal mismatch cannot converge from later ACK progress");
        assert!(matches!(error, ClientError::Protocol(_)));
        assert!(actor.streams.contains_key(&1));
        assert!(actor.pending_forgets.is_empty());
        assert!(carrier_receiver.try_recv().is_err());
    }

    #[test]
    fn stream_forget_rejects_immutable_credit_mismatch() {
        let (mut actor, _key, mut carrier_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let (sequence, mut final_state) = test_owner_forget_before_owner_ack(1);
        let mut stream = test_stream();
        stream.sequence = sequence;
        stream.input.transition(InputEvent::Fin);
        stream
            .output
            .transition(OutputEvent::FinSequenced)
            .expect("an open response direction accepts its FIN");
        final_state.send_credit = final_state
            .send_credit
            .checked_add(1)
            .expect("test credit remains bounded");
        actor.streams.insert(1, stream);
        let error = actor
            .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
                message_id: "forget-immutable-credit-mismatch".to_owned(),
                reply_to: String::new(),
                session_id: "session".to_owned(),
                epoch: 1,
                stream_id: 1,
                operation_id: "operation".to_owned(),
                direction: Direction::RelayToConnector,
                final_state,
            })
            .expect_err("a credit mismatch cannot converge from later ACK progress");
        assert!(matches!(error, ClientError::Protocol(_)));
        assert!(actor.streams.contains_key(&1));
        assert!(actor.pending_forgets.is_empty());
        assert!(carrier_receiver.try_recv().is_err());
    }

    /// A proven FORGET releases input buffered behind an unanswered
    /// challenge (task row E1-31, `tests/e1_31_forget_behind_refresh.rs`).
    /// Every other form is state nothing legitimate produces, and still
    /// fails closed: input queued on a stream whose grant is confirmed,
    /// which dispatches instead of buffering; a byte count with no input
    /// behind it; and a partly reassembled record, which every RESET frees
    /// when it is queued and a FIN never leaves behind.
    #[test]
    fn stream_forget_rejects_local_adapter_input_debt() {
        for debt in 0..4 {
            let (mut actor, _key, mut carrier_receiver, _control_receiver) =
                test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
            let (mut stream, final_state) = test_stream_with_owner_forget_proof(1);
            match debt {
                0 => {
                    stream.auth.transition(AuthEvent::Confirm).expect("confirm");
                    stream.pending.push_back(BufferedInput::Fin);
                    stream.pending_bytes = 1;
                }
                1 => stream.pending_bytes = 1,
                2 => stream.record_buffer.push(0),
                3 => stream.record_expected = Some(1),
                _ => unreachable!(),
            }
            actor.streams.insert(1, stream);
            let error = actor
                .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
                    message_id: format!("adapter-debt-{debt}"),
                    reply_to: String::new(),
                    session_id: "session".to_owned(),
                    epoch: 1,
                    stream_id: 1,
                    operation_id: "operation".to_owned(),
                    direction: Direction::RelayToConnector,
                    final_state,
                })
                .expect_err("local adapter debt must block physical reclamation");
            assert!(
                matches!(&error, ClientError::Protocol(message)
                    if message == "STREAM_FORGET before local adapter input debt drained"),
                "debt {debt}: {error:?}"
            );
            assert!(actor.pending_forgets.is_empty());
            assert!(carrier_receiver.try_recv().is_err());
        }
    }

    #[tokio::test]
    async fn stream_forget_waits_for_carrier_barrier_before_removal() {
        let (mut actor, key, mut receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let (stream, final_state) = test_stream_with_owner_forget_proof(1);
        actor.streams.insert(1, stream);
        let forget = tunnel_protocol::rotation_control::StreamForget {
            message_id: "forget".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id: 1,
            operation_id: "operation".to_owned(),
            direction: Direction::RelayToConnector,
            final_state,
        };
        actor
            .handle_stream_forget(forget)
            .expect("forget barrier is scheduled");
        assert!(actor.streams.contains_key(&1));
        assert!(matches!(
            receiver.try_recv().expect("barrier queued"),
            CarrierCommand::Barrier
        ));

        actor
            .handle_barrier_complete(&key)
            .expect("completed barrier proves carrier drain");
        assert!(!actor.streams.contains_key(&1));
        actor
            .handle_frame(key, Frame::data(1, 1, 1, 1, 0, vec![0x5a]))
            .await
            .expect("late forgotten frame is ignored");
        assert!(receiver.try_recv().is_err());
    }

    /// Task row M7-C84: a stop that lands while a STREAM_FORGET barrier is
    /// pending.  The stop's cancellation has already stopped the carrier
    /// writer, so queuing the barrier fails with exactly the error hosted
    /// `verify-m7-membership-hint-drop` cleanup reported; the session must
    /// report that as the stop it is, and without a stop still fail.
    #[tokio::test]
    async fn a_stop_during_a_pending_forget_barrier_ends_the_session_as_stopped() {
        let (mut actor, _key, receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let (stream, final_state) = test_stream_with_owner_forget_proof(1);
        actor.streams.insert(1, stream);
        let forget = tunnel_protocol::rotation_control::StreamForget {
            message_id: "forget".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id: 1,
            operation_id: "operation".to_owned(),
            direction: Direction::RelayToConnector,
            final_state,
        };
        // The carrier writer exits on the shared token, dropping its receiver.
        drop(receiver);
        let error = actor
            .handle_stream_forget(forget)
            .expect_err("a barrier cannot be queued to a stopped writer");
        assert!(matches!(
            &error,
            ClientError::Transport { scope: "stream forget barrier", detail }
                if detail == "data writer stopped before barrier completion"
        ));
        assert!(
            m2_session_result(true, Err(error)).is_ok(),
            "after a stop, the stop's own teardown error is a stop"
        );
        assert!(matches!(
            m2_session_result(
                false,
                Err(ClientError::Transport {
                    scope: "stream forget barrier",
                    detail: "data writer stopped before barrier completion".to_owned(),
                })
            ),
            Err(ClientError::Transport { .. })
        ));
        assert!(m2_session_result(false, Ok(())).is_ok());
    }

    #[test]
    fn stream_forget_drains_a_ready_candidate_before_removal() {
        let (mut actor, active_key, mut active_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let candidate_key = CarrierKey::new(2, "candidate");
        let (candidate_tx, mut candidate_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        actor.candidate = Some(Carrier {
            key: candidate_key.clone(),
            local_addr: None,
            tx: candidate_tx,
            pending_controls: BTreeMap::new(),
            reader_cancel: CancellationToken::new(),
            reader: None,
            writer: None,
        });

        let (stream, final_state) = test_stream_with_owner_forget_proof(1);
        actor.streams.insert(1, stream);
        let forget = tunnel_protocol::rotation_control::StreamForget {
            message_id: "forget-candidate".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id: 1,
            operation_id: "operation".to_owned(),
            direction: Direction::RelayToConnector,
            final_state,
        };
        actor
            .handle_stream_forget(forget)
            .expect("forget barriers include candidate");
        assert!(matches!(
            active_receiver.try_recv().expect("active barrier queued"),
            CarrierCommand::Barrier
        ));
        assert!(matches!(
            candidate_receiver
                .try_recv()
                .expect("candidate barrier queued"),
            CarrierCommand::Barrier
        ));

        actor
            .handle_barrier_complete(&candidate_key)
            .expect("candidate barrier proves candidate drain");
        assert!(actor.streams.contains_key(&1));
        actor
            .handle_barrier_complete(&active_key)
            .expect("active barrier completes forget");
        assert!(!actor.streams.contains_key(&1));
    }

    #[test]
    fn stream_forget_after_quiesce_stays_in_immutable_roster() {
        let (mut actor, active_key, mut active_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let candidate_key = CarrierKey::new(2, "candidate");
        let (candidate_tx, mut candidate_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        actor.candidate = Some(Carrier {
            key: candidate_key.clone(),
            local_addr: None,
            tx: candidate_tx,
            pending_controls: BTreeMap::new(),
            reader_cancel: CancellationToken::new(),
            reader: None,
            writer: None,
        });

        let attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "rotation",
            active_key.generation,
            candidate_key.generation,
            active_key.connection_id.clone(),
            candidate_key.connection_id.clone(),
        );
        let now = actor.now_ms();
        actor
            .rotation
            .prepare(attempt.clone(), now)
            .expect("rotation prepares");
        actor
            .rotation
            .candidate_ready(&attempt, now)
            .expect("candidate is ready");
        actor
            .rotation
            .quiesce(
                &attempt,
                tunnel_protocol::rotation_control::StreamRoster::new("snapshot", vec![1]),
                now,
            )
            .expect("rotation enters quiescing");

        let (stream, final_state) = test_stream_with_owner_forget_proof(1);
        actor.streams.insert(1, stream);
        let forget = tunnel_protocol::rotation_control::StreamForget {
            message_id: "forget-after-quiesce".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id: 1,
            operation_id: "operation".to_owned(),
            direction: Direction::RelayToConnector,
            final_state,
        };
        actor
            .handle_stream_forget(forget)
            .expect("post-quiesce forget barriers are scheduled");
        assert!(matches!(
            active_receiver.try_recv().expect("active barrier queued"),
            CarrierCommand::Barrier
        ));
        assert!(matches!(
            candidate_receiver
                .try_recv()
                .expect("candidate barrier queued"),
            CarrierCommand::Barrier
        ));

        actor
            .handle_barrier_complete(&candidate_key)
            .expect("candidate barrier completes");
        actor
            .handle_barrier_complete(&active_key)
            .expect("active barrier completes");
        assert!(actor.streams.contains_key(&1));
        assert!(
            actor
                .pending_forgets
                .get(&1)
                .is_some_and(|pending| pending.defer_reclamation)
        );
    }

    #[test]
    fn receive_credit_is_reissued_after_old_writer_debt() {
        let (mut actor, old_key, _old_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        actor.streams.insert(1, test_stream());
        actor
            .active
            .pending_controls
            .entry(1)
            .or_default()
            .record_window(64)
            .expect("test credit remains bounded");

        let new_key = CarrierKey::new(2, "candidate");
        let (new_tx, mut new_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        let new_carrier = Carrier {
            key: new_key,
            local_addr: None,
            tx: new_tx,
            pending_controls: BTreeMap::new(),
            reader_cancel: CancellationToken::new(),
            reader: None,
            writer: None,
        };
        let old = std::mem::replace(&mut actor.active, new_carrier);
        assert_eq!(old.key, old_key);
        actor.retiring = Some(old);
        actor
            .reissue_active_receive_controls()
            .expect("new carrier accepts absolute credit replay");

        let CarrierCommand::Frame(frame) = new_receiver
            .try_recv()
            .expect("reissued window update queued")
        else {
            panic!("expected a reissued window update frame");
        };
        let decoded = Frame::decode(&frame.bytes).expect("window update decodes");
        assert_eq!(decoded.kind, FrameKind::WindowUpdate);
        assert!(decoded.window >= 1_088);
        assert!(
            actor
                .retiring
                .as_ref()
                .expect("old carrier retained for retirement")
                .pending_controls
                .is_empty()
        );
    }

    #[test]
    fn partial_receive_control_migration_clears_only_accepted_stream_debt() {
        let (mut actor, old_key, _old_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        actor.streams.insert(1, test_stream());
        let mut stream_two = test_stream();
        stream_two.sequence = StreamState::new(2, 1_024).expect("second stream sequence");
        actor.streams.insert(2, stream_two);
        for stream_id in [1, 2] {
            let pending = actor.active.pending_controls.entry(stream_id).or_default();
            pending.record_ack(1);
            pending
                .record_window(64)
                .expect("test credit remains bounded");
        }

        let new_key = CarrierKey::new(2, "candidate");
        let (new_tx, mut new_receiver) = mpsc::channel(1);
        let new_carrier = Carrier {
            key: new_key,
            local_addr: None,
            tx: new_tx,
            pending_controls: BTreeMap::new(),
            reader_cancel: CancellationToken::new(),
            reader: None,
            writer: None,
        };
        let old = std::mem::replace(&mut actor.active, new_carrier);
        assert_eq!(old.key, old_key);
        actor.retiring = Some(old);

        actor
            .reissue_active_receive_controls()
            .expect("partial active queue remains a bounded retry");
        let CarrierCommand::Frame(first) = new_receiver
            .try_recv()
            .expect("first stream ACK is accepted")
        else {
            panic!("expected first cumulative ACK");
        };
        assert_eq!(
            Frame::decode(&first.bytes)
                .expect("first ACK decodes")
                .stream_id,
            1
        );
        let retiring = actor.retiring.as_ref().expect("retiring carrier retained");
        let stream_one = retiring
            .pending_controls
            .get(&1)
            .expect("stream one window remains until accepted");
        assert!(stream_one.acknowledged.is_none());
        assert!(stream_one.released_window_bytes > 0);
        assert!(
            retiring
                .pending_controls
                .get(&2)
                .is_some_and(|control| control.acknowledged.is_some())
        );

        actor
            .reissue_active_receive_controls()
            .expect("stream one window retries independently");
        let CarrierCommand::Frame(second) = new_receiver
            .try_recv()
            .expect("stream one window is accepted")
        else {
            panic!("expected stream one window update");
        };
        assert_eq!(
            Frame::decode(&second.bytes)
                .expect("stream one window decodes")
                .stream_id,
            1
        );
        assert!(
            !actor
                .retiring
                .as_ref()
                .expect("retiring carrier retained")
                .pending_controls
                .contains_key(&1)
        );
        assert!(
            actor
                .retiring
                .as_ref()
                .expect("retiring carrier retained")
                .pending_controls
                .contains_key(&2)
        );
    }

    #[tokio::test]
    async fn rotate_commit_hands_off_after_closed_old_writer() {
        let (mut actor, old_key, old_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        drop(old_receiver);
        actor.streams.insert(1, test_stream());
        actor
            .active
            .pending_controls
            .entry(1)
            .or_default()
            .record_ack(1);

        let candidate_key = CarrierKey::new(2, "candidate");
        let (candidate_tx, mut candidate_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        actor.candidate = Some(Carrier {
            key: candidate_key.clone(),
            local_addr: None,
            tx: candidate_tx,
            pending_controls: BTreeMap::new(),
            reader_cancel: CancellationToken::new(),
            reader: None,
            writer: None,
        });

        let attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "rotation",
            old_key.generation,
            candidate_key.generation,
            old_key.connection_id.clone(),
            candidate_key.connection_id.clone(),
        );
        let now = actor.now_ms();
        actor
            .rotation
            .prepare(attempt.clone(), now)
            .expect("rotation prepares");
        actor
            .rotation
            .candidate_ready(&attempt, now)
            .expect("candidate is ready");
        actor
            .rotation
            .quiesce(
                &attempt,
                tunnel_protocol::rotation_control::StreamRoster::new("snapshot", vec![1]),
                now,
            )
            .expect("rotation quiesces");
        let local_fence = FenceSnapshot::new(
            "snapshot",
            vec![tunnel_protocol::rotation_control::StreamFence::new(
                1,
                Direction::ConnectorToRelay,
                0,
            )],
        );
        let peer_fence = FenceSnapshot::new(
            "snapshot",
            vec![tunnel_protocol::rotation_control::StreamFence::new(
                1,
                Direction::RelayToConnector,
                0,
            )],
        );
        actor
            .rotation
            .frozen(
                &attempt,
                local_fence.clone(),
                Direction::ConnectorToRelay,
                now,
            )
            .expect("local fence is accepted");
        actor
            .rotation
            .frozen(
                &attempt,
                peer_fence.clone(),
                Direction::RelayToConnector,
                now,
            )
            .expect("peer fence is accepted");
        actor
            .rotation
            .drained(
                &attempt,
                tunnel_protocol::rotation_control::DrainProof::new(
                    "snapshot",
                    peer_fence.digest().expect("peer fence digest"),
                    Direction::RelayToConnector,
                    vec![tunnel_protocol::rotation_control::StreamAck::new(1, 0)],
                ),
                now,
            )
            .expect("peer drain proof is accepted");
        actor
            .rotation
            .drained(
                &attempt,
                tunnel_protocol::rotation_control::DrainProof::new(
                    "snapshot",
                    local_fence.digest().expect("local fence digest"),
                    Direction::ConnectorToRelay,
                    vec![tunnel_protocol::rotation_control::StreamAck::new(1, 0)],
                ),
                now,
            )
            .expect("local drain proof is accepted");
        actor.local_fence = Some(local_fence.clone());
        actor.phase_ids.local_drained = Some("drained".to_owned());

        let commit = RotateCommit {
            message_id: "commit".to_owned(),
            reply_to: "drained".to_owned(),
            attempt,
            snapshot_id: "snapshot".to_owned(),
            drain_proofs: vec![
                tunnel_protocol::rotation_control::DrainProofRef {
                    snapshot_id: "snapshot".to_owned(),
                    fence_digest: local_fence.digest().expect("local fence digest"),
                    direction: Direction::ConnectorToRelay,
                },
                tunnel_protocol::rotation_control::DrainProofRef {
                    snapshot_id: "snapshot".to_owned(),
                    fence_digest: peer_fence.digest().expect("peer fence digest"),
                    direction: Direction::RelayToConnector,
                },
            ],
        };
        let scope = actor
            .rotation_journal_scope(&ControlMessage::RotateCommit(commit.clone()))
            .expect("commit belongs to active rotation");
        actor
            .observe_rotation_message(&ControlMessage::RotateCommit(commit.clone()), scope)
            .expect("commit is journaled");
        actor
            .handle_rotate_commit(commit)
            .await
            .expect("closed old writer is handed off to candidate");

        assert_eq!(actor.active.key, candidate_key);
        assert_eq!(
            actor
                .retiring
                .as_ref()
                .expect("old carrier remains owned for joined retirement")
                .key,
            old_key
        );
        assert!(
            actor
                .retiring
                .as_ref()
                .expect("old carrier remains owned for joined retirement")
                .pending_controls
                .is_empty()
        );
        assert!(matches!(
            candidate_receiver
                .try_recv()
                .expect("absolute credit reissued"),
            CarrierCommand::Frame(_)
        ));
    }

    #[test]
    fn retired_physical_writer_events_remain_fenced() {
        let active = CarrierKey::new(3, "active");
        let retired = CarrierKey::new(2, "retired");
        let unknown = CarrierKey::new(9, "unknown");
        let attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "rotation",
            retired.generation,
            active.generation,
            retired.connection_id.clone(),
            active.connection_id.clone(),
        );
        assert!(physical_key_is_tracked(
            &retired,
            Some(&active),
            None,
            Some(&retired),
        ));
        assert!(attempt_key_is_tracked(&retired, &attempt));
        assert!(attempt_key_is_tracked(&active, &attempt));
        assert!(!physical_key_is_tracked(
            &unknown,
            Some(&active),
            None,
            Some(&retired),
        ));
        assert!(!attempt_key_is_tracked(&unknown, &attempt));
    }

    #[test]
    fn recovery_candidate_deadline_is_bounded_by_episode() {
        assert_eq!(
            bounded_candidate_deadline(100, 50, 120).expect("shorter wire cap"),
            120
        );
        assert_eq!(
            bounded_candidate_deadline(100, 5_000, 250).expect("episode cap"),
            250
        );
        assert!(bounded_candidate_deadline(100, 0, 250).is_err());
        assert!(bounded_candidate_deadline(u64::MAX, 1, u64::MAX).is_err());
    }

    #[test]
    fn first_recovery_trigger_is_specific_and_stable() {
        let (mut actor, active_key, _receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        actor.remember_recovery_trigger(RecoveryTriggerClass::WriterFailed, &active_key);
        actor.remember_recovery_trigger(RecoveryTriggerClass::ReaderClosed, &active_key);
        assert_eq!(
            actor.first_recovery_trigger,
            Some(RecoveryTrigger {
                class: RecoveryTriggerClass::WriterFailed,
                role: CarrierRole::Active,
                generation: active_key.generation,
            })
        );
        let detail = actor.retained_recovery_detail("recovery episode deadline expired");
        assert_eq!(
            detail,
            format!(
                "recovery episode deadline expired; recovery_trigger=data_writer_failed; recovery_role=active; recovery_generation={}",
                active_key.generation,
            )
        );
        assert_eq!(
            ClientError::Transport {
                scope: "retained recovery",
                detail,
            }
            .to_string(),
            format!(
                "retained recovery failed: recovery episode deadline expired; recovery_trigger=data_writer_failed; recovery_role=active; recovery_generation={}",
                active_key.generation,
            )
        );
    }

    /// Build a minimal retained-recovery context for attempt `attempt_no`
    /// whose first candidate `closed_candidate` has already been released.
    fn installed_recovery_context(
        actor: &mut M2Actor,
        active_key: &CarrierKey,
        attempt_no: u64,
        closed_candidate: &str,
    ) {
        let attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            format!("control-lost-{attempt_no}"),
            active_key.generation,
            active_key.generation + attempt_no,
            active_key.connection_id.clone(),
            format!("candidate-{attempt_no}"),
        );
        let roster =
            tunnel_protocol::rotation_control::StreamRoster::new("control-lost-snapshot", vec![]);
        let now = actor.now_ms();
        let begin = RecoveryBegin {
            message_id: format!("control-lost-begin-{attempt_no}"),
            reply_to: String::new(),
            attempt: attempt.clone(),
            episode_id: "control-lost-episode".to_owned(),
            attempt_no,
            roster: roster.clone(),
            remaining_ms: 1_000,
        };
        let local_closed = RecoveryClosed {
            message_id: format!("control-lost-closed-{attempt_no}"),
            reply_to: begin.message_id.clone(),
            attempt,
            episode_id: begin.episode_id.clone(),
            attempt_no,
            closed_connection_ids: vec![closed_candidate.to_owned()],
            closure_digest: "control-lost-digest".to_owned(),
        };
        actor.recovery = Some(RecoveryRuntime {
            begin,
            local_closed,
            progress: RecoveryProgress::begun(),
            deadline_ms: now.checked_add(1_000).expect("deadline"),
            attempt_deadline_ms: None,
            authenticated_closed_connection_ids: BTreeSet::new(),
            local_snapshots: [BTreeMap::new(), BTreeMap::new()],
            remote_snapshots: [BTreeMap::new(), BTreeMap::new()],
            remote_ready_snapshots: [BTreeMap::new(), BTreeMap::new()],
            local_plans: BTreeMap::new(),
            peer_snapshots: BTreeMap::new(),
        });
        actor.closed_for_recovery.insert(
            closed_candidate.to_owned(),
            ClosureEvidence::closed(closed_candidate),
        );
    }

    /// EC-058: a retry's RECOVERY_BEGIN carries the coordinator's own
    /// remaining-duration sample, taken on the coordinator's monotonic clock.
    /// Attempt one is processed slowest here, because this actor is still
    /// releasing the lost carrier's reader/writer tasks while it arrives, so a
    /// later attempt's sample can legitimately exceed this endpoint's own
    /// remaining budget by that latency difference.  The retained absolute
    /// episode deadline must win by clamping rather than by failing the
    /// session; an already-expired episode still fails closed.
    /// Fixed gap between the first episode sample and a retry's larger
    /// sample, so the clamp is exercised without depending on elapsed time.
    const CLAMP_SAMPLE_GAP_MS: u64 = 500;

    #[tokio::test]
    async fn recovery_retry_clamps_a_larger_remaining_sample_to_the_retained_deadline() {
        let (mut actor, active_key, active_receiver, mut control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        drop(active_receiver);
        let (active_tx, mut active_commands) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        let reader_cancel = actor.active.reader_cancel.clone();
        actor.active.tx = active_tx;
        actor.active.reader = Some(tokio::spawn(async move {
            reader_cancel.cancelled().await;
        }));
        actor.active.writer = Some(tokio::spawn(async move {
            while let Some(command) = active_commands.recv().await {
                if let CarrierCommand::Close(reply) = command {
                    let _ = reply.send(());
                    break;
                }
            }
        }));
        actor.remember_recovery_trigger(RecoveryTriggerClass::ReaderClosed, &active_key);

        let roster = tunnel_protocol::rotation_control::StreamRoster::new("clamp-snapshot", vec![]);
        let episode_id = "clamp-episode".to_owned();
        let budget = actor.rotation.config().recovery_timeout_ms;
        // Attempt one establishes the retained deadline from a sample that is
        // deliberately shorter than the coordinator's full budget, so the retry
        // below presents a larger sample by construction.  Deriving the gap
        // from elapsed wall-clock time instead makes the precondition vanish on
        // a fast machine, which is how this test failed in the workspace run.
        let first_sample = budget - CLAMP_SAMPLE_GAP_MS;
        let first_attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "clamp-one",
            active_key.generation,
            active_key.generation + 1,
            active_key.connection_id.clone(),
            "clamp-candidate-one",
        );
        actor
            .handle_recovery_begin(RecoveryBegin {
                message_id: "clamp-begin-one".to_owned(),
                reply_to: String::new(),
                attempt: first_attempt.clone(),
                episode_id: episode_id.clone(),
                attempt_no: 1,
                roster: roster.clone(),
                remaining_ms: first_sample,
            })
            .await
            .expect("attempt one establishes the retained episode deadline");
        let retained_deadline = actor
            .recovery
            .as_ref()
            .expect("attempt one recovery context")
            .deadline_ms;
        let _ = drain_control_messages(&mut control_receiver);

        let first_peer_closed = {
            let recovery = actor.recovery.as_ref().expect("recovery context");
            let mut closed = RecoveryClosed {
                message_id: "clamp-closed-one".to_owned(),
                reply_to: recovery.begin.message_id.clone(),
                attempt: recovery.begin.attempt.clone(),
                episode_id: recovery.begin.episode_id.clone(),
                attempt_no: recovery.begin.attempt_no,
                closed_connection_ids: recovery.local_closed.closed_connection_ids.clone(),
                closure_digest: String::new(),
            };
            closed.closure_digest = closed
                .closure_digest_for(RecoverySide::Relay)
                .expect("relay closure digest");
            closed
        };
        actor
            .handle_recovery_closed(first_peer_closed)
            .expect("owner closure proof authenticates the first pair");
        let reserve_now = actor.now_ms();
        actor
            .rotation
            .reserve_recovery_socket(reserve_now)
            .expect("attempt one reserves the recovery socket");
        actor
            .finish_recovery_candidate_loss(
                first_attempt,
                ClosureEvidence::closed("clamp-candidate-one"),
            )
            .await
            .expect("attempt one candidate loss records local closure");

        // The coordinator's attempt-two sample is its full remaining budget,
        // which exceeds this endpoint's remaining budget by the time attempt
        // one spent being processed here.
        let second_attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "clamp-two",
            active_key.generation,
            active_key.generation + 2,
            active_key.connection_id.clone(),
            "clamp-candidate-two",
        );
        assert!(
            budget > retained_deadline.saturating_sub(actor.now_ms()),
            "the retry sample must exceed the retained remaining budget for this test to bite"
        );
        assert_eq!(
            budget - first_sample,
            CLAMP_SAMPLE_GAP_MS,
            "the gap between the two samples is fixed, not a function of elapsed time"
        );
        actor
            .handle_recovery_begin(RecoveryBegin {
                message_id: "clamp-begin-two".to_owned(),
                reply_to: String::new(),
                attempt: second_attempt,
                episode_id,
                attempt_no: 2,
                roster,
                remaining_ms: budget,
            })
            .await
            .expect("a larger retry sample is clamped, not rejected");
        assert_eq!(
            actor
                .recovery
                .as_ref()
                .expect("attempt two recovery context")
                .deadline_ms,
            retained_deadline,
            "the retained absolute episode deadline is never extended"
        );
    }

    /// EC-057/IN-09: the coordinator ends an exhausted episode by closing
    /// control.  The connector must keep the data-carrier trigger and the
    /// attempt number in its typed terminal diagnostic instead of reporting
    /// an anonymous control failure; outside recovery the generic control
    /// diagnostic is unchanged.
    #[test]
    fn control_loss_during_retained_recovery_keeps_trigger_and_attempt() {
        let (mut actor, active_key, _receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        assert_eq!(
            actor
                .control_lost_error("control socket closed".to_owned())
                .to_string(),
            "control read failed"
        );
        actor.remember_recovery_trigger(RecoveryTriggerClass::ReaderClosed, &active_key);
        installed_recovery_context(&mut actor, &active_key, 3, "candidate-2");
        let error = actor.control_lost_error("control socket closed".to_owned());
        assert_eq!(error.code(), "TRANSPORT_ERROR");
        assert_eq!(
            error.to_string(),
            format!(
                "retained recovery failed: control socket closed during retained recovery; recovery_trigger=data_reader_closed; recovery_role=active; recovery_generation={}; recovery_attempt=3",
                active_key.generation,
            )
        );
        // E1-33, hosted Linux: the owner's RECOVERY_BEGIN can arrive before
        // this connector has seen its data carrier fail, so no carrier event
        // was recorded.  The episode names the owner's announcement, and its
        // end keeps both the cause and the attempt.  Before this the detail
        // carried an attempt with no trigger, which the closed diagnostic set
        // did not know, and the whole exit read "retained recovery failed:
        // bounded rotation state failure".
        let (mut owner_first, owner_first_key, _receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        owner_first.remember_owner_began_recovery(owner_first_key.generation);
        installed_recovery_context(&mut owner_first, &owner_first_key, 3, "candidate-2");
        assert_eq!(
            owner_first
                .control_lost_error("control socket closed".to_owned())
                .to_string(),
            format!(
                "retained recovery failed: control socket closed during retained recovery; recovery_trigger=owner_recovery_begin; recovery_role=active; recovery_generation={}; recovery_attempt=3",
                owner_first_key.generation,
            )
        );
        // A carrier event this connector saw first is still the one named.
        let (mut carrier_first, carrier_first_key, _receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        carrier_first
            .remember_recovery_trigger(RecoveryTriggerClass::WriterFailed, &carrier_first_key);
        carrier_first.remember_owner_began_recovery(carrier_first_key.generation);
        assert_eq!(
            carrier_first
                .first_recovery_trigger
                .map(|trigger| trigger.class),
            Some(RecoveryTriggerClass::WriterFailed)
        );
        // And an attempt with no trigger at all keeps its cause and attempt.
        assert_eq!(
            ClientError::Transport {
                scope: "retained recovery",
                detail: "control socket closed during retained recovery; recovery_attempt=3"
                    .to_owned(),
            }
            .to_string(),
            "retained recovery failed: control socket closed during retained recovery; recovery_attempt=3"
        );
        assert_eq!(
            ClientError::Transport {
                scope: "retained recovery",
                detail: "control socket closed during retained recovery; recovery_attempt=4"
                    .to_owned(),
            }
            .to_string(),
            "retained recovery failed: control socket closed during retained recovery"
        );
        // An out-of-range attempt in a detail string cannot leak through the
        // closed diagnostic set.
        assert_eq!(
            ClientError::Transport {
                scope: "retained recovery",
                detail: "control socket closed during retained recovery; recovery_trigger=data_reader_closed; recovery_role=active; recovery_generation=1; recovery_attempt=4".to_owned(),
            }
            .to_string(),
            "retained recovery failed: control socket closed during retained recovery"
        );
    }

    /// A DATA_READY for a recovery candidate this connector already released
    /// (the relay attached it before the handshake response was lost) is late
    /// rather than foreign and must not end the session; readiness for any
    /// unknown carrier without a pending candidate remains a violation.
    #[tokio::test]
    async fn late_data_ready_for_released_recovery_candidate_is_ignored() {
        let (mut actor, active_key, _receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        installed_recovery_context(&mut actor, &active_key, 2, "candidate-1");
        assert!(actor.pending_candidate.is_none());
        let released = DataReady {
            message_id: "late-ready".to_owned(),
            reply_to: "late-prepare".to_owned(),
            session_id: "session".to_owned(),
            epoch: 1,
            generation: active_key.generation + 1,
            connection_id: "candidate-1".to_owned(),
        };
        actor
            .handle_candidate_ready(released.clone())
            .await
            .expect("late readiness for a released candidate is ignored");
        assert!(actor.candidate.is_none() && actor.pending_candidate.is_none());
        let foreign = DataReady {
            connection_id: "candidate-9".to_owned(),
            ..released.clone()
        };
        assert!(matches!(
            actor.handle_candidate_ready(foreign).await,
            Err(ClientError::Protocol(message)) if message == "unexpected DATA_READY"
        ));
        let other_session = DataReady {
            session_id: "other-session".to_owned(),
            ..released.clone()
        };
        assert!(matches!(
            actor.handle_candidate_ready(other_session).await,
            Err(ClientError::Protocol(message)) if message == "unexpected DATA_READY"
        ));
        actor.recovery = None;
        assert!(matches!(
            actor.handle_candidate_ready(released).await,
            Err(ClientError::Protocol(message)) if message == "unexpected DATA_READY"
        ));
    }

    /// Task row M7-C99: the late DATA_READY above must also survive the
    /// actor's real dispatch, not only the handler.  `handle_control` routes
    /// a DATA_READY that binds no pending recovery candidate into the
    /// ordinary rotation journal, which refused it with "DATA_READY does not
    /// bind a known rotation candidate" before `handle_candidate_ready`
    /// could recognise the released candidate, so the CLI exited
    /// `PROTOCOL_ERROR` in `verify-m7-i08-recovery-attempts` whenever the
    /// fixture's candidate close overtook the owner's DATA_READY.
    #[tokio::test]
    async fn late_data_ready_for_released_recovery_candidate_survives_dispatch() {
        let (mut actor, active_key, _receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        installed_recovery_context(&mut actor, &active_key, 2, "candidate-1");
        assert!(actor.pending_candidate.is_none());
        let released = DataReady {
            message_id: "late-ready".to_owned(),
            reply_to: "late-prepare".to_owned(),
            session_id: "session".to_owned(),
            epoch: 1,
            generation: active_key.generation + 1,
            connection_id: "candidate-1".to_owned(),
        };
        actor
            .handle_control(ControlMessage::DataReady(released.clone()))
            .await
            .expect("late readiness for a released candidate is ignored on dispatch");
        assert!(actor.candidate.is_none() && actor.pending_candidate.is_none());
        assert!(
            actor.rotation_journal.is_none(),
            "an ignored late DATA_READY must not open an ordinary rotation journal"
        );
        // Only the exact released candidate is exempt: a foreign carrier, a
        // foreign session and a released one outside recovery still fail.
        let foreign = DataReady {
            message_id: "foreign-ready".to_owned(),
            connection_id: "candidate-9".to_owned(),
            ..released.clone()
        };
        assert!(matches!(
            actor
                .handle_control(ControlMessage::DataReady(foreign))
                .await,
            Err(ClientError::Protocol(_))
        ));
        let other_session = DataReady {
            message_id: "other-session-ready".to_owned(),
            session_id: "other-session".to_owned(),
            ..released.clone()
        };
        assert!(matches!(
            actor
                .handle_control(ControlMessage::DataReady(other_session))
                .await,
            Err(ClientError::Protocol(_))
        ));
        actor.recovery = None;
        let outside_recovery = DataReady {
            message_id: "outside-recovery-ready".to_owned(),
            ..released
        };
        assert!(matches!(
            actor
                .handle_control(ControlMessage::DataReady(outside_recovery))
                .await,
            Err(ClientError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn resume_context_mismatch_reports_wire_bound_category_and_first_trigger() {
        let (mut actor, active_key, _receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let candidate_key = CarrierKey::new(active_key.generation + 1, "candidate");
        let (candidate_tx, _candidate_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        actor.candidate = Some(Carrier {
            key: candidate_key.clone(),
            local_addr: None,
            tx: candidate_tx,
            pending_controls: BTreeMap::new(),
            reader_cancel: CancellationToken::new(),
            reader: None,
            writer: None,
        });
        actor.remember_recovery_trigger(RecoveryTriggerClass::WriterFailed, &active_key);

        let attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "resume-context-red",
            active_key.generation,
            candidate_key.generation,
            active_key.connection_id.clone(),
            candidate_key.connection_id.clone(),
        );
        let roster =
            tunnel_protocol::rotation_control::StreamRoster::new("resume-context-snapshot", vec![]);
        let now = actor.now_ms();
        let recovery_deadline = now
            .checked_add(1_000)
            .expect("test recovery deadline does not overflow");
        let begin = RecoveryBegin {
            message_id: "resume-context-begin".to_owned(),
            reply_to: String::new(),
            attempt: attempt.clone(),
            episode_id: "resume-context-episode".to_owned(),
            attempt_no: 1,
            roster: roster.clone(),
            remaining_ms: 1_000,
        };
        let local_closed = RecoveryClosed {
            message_id: "resume-context-closed".to_owned(),
            reply_to: begin.message_id.clone(),
            attempt: attempt.clone(),
            episode_id: begin.episode_id.clone(),
            attempt_no: begin.attempt_no,
            closed_connection_ids: vec![active_key.connection_id.clone()],
            closure_digest: "resume-context-digest".to_owned(),
        };
        actor.recovery = Some(RecoveryRuntime {
            begin,
            local_closed,
            progress: RecoveryProgress::prepared_for_test("resume-context-prepare"),
            deadline_ms: recovery_deadline,
            attempt_deadline_ms: None,
            authenticated_closed_connection_ids: BTreeSet::new(),
            local_snapshots: [BTreeMap::new(), BTreeMap::new()],
            remote_snapshots: [BTreeMap::new(), BTreeMap::new()],
            remote_ready_snapshots: [BTreeMap::new(), BTreeMap::new()],
            local_plans: BTreeMap::new(),
            peer_snapshots: BTreeMap::new(),
        });

        let error = actor
            .handle_resume(Resume {
                message_id: "resume-context-request".to_owned(),
                reply_to: "resume-context-prepare".to_owned(),
                attempt,
                snapshot_id: roster.snapshot_id,
                stage: ResumeStage::Snapshot,
                direction: Direction::RelayToConnector,
                reconnect_credential: None,
                entries: Vec::new(),
                remaining_ms: MAX_ROTATION_RECOVERY_TIMEOUT_MS + 1,
            })
            .await
            .expect_err("the Resume budget must exceed the wire recovery bound");
        assert_eq!(
            error.to_string(),
            format!(
                "RESUME recovery remaining budget exceeds protocol bound; recovery_trigger=data_writer_failed; recovery_role=active; recovery_generation={}",
                active_key.generation,
            )
        );
        let rendered = error.to_string();
        assert!(!rendered.contains("resume-context"));
        assert!(!rendered.contains("candidate"));
    }

    #[tokio::test]
    async fn resume_accepts_bounded_queue_staleness_without_extending_deadline() {
        let (mut actor, active_key, _receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let (candidate_tx, _candidate_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        actor.candidate = Some(Carrier {
            key: CarrierKey::new(active_key.generation + 1, "candidate"),
            local_addr: None,
            tx: candidate_tx,
            pending_controls: BTreeMap::new(),
            reader_cancel: CancellationToken::new(),
            reader: None,
            writer: None,
        });
        actor.remember_recovery_trigger(RecoveryTriggerClass::WriterFailed, &active_key);

        let attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "resume-stale-valid",
            active_key.generation,
            active_key.generation + 1,
            active_key.connection_id.clone(),
            "candidate",
        );
        let roster =
            tunnel_protocol::rotation_control::StreamRoster::new("resume-stale-snapshot", vec![]);
        let now = actor.now_ms();
        let local_deadline = now
            .checked_add(1_000)
            .expect("test recovery deadline does not overflow");
        let begin = RecoveryBegin {
            message_id: "resume-stale-begin".to_owned(),
            reply_to: String::new(),
            attempt: attempt.clone(),
            episode_id: "resume-stale-episode".to_owned(),
            attempt_no: 1,
            roster: roster.clone(),
            remaining_ms: 1_000,
        };
        let local_closed = RecoveryClosed {
            message_id: "resume-stale-closed".to_owned(),
            reply_to: begin.message_id.clone(),
            attempt: attempt.clone(),
            episode_id: begin.episode_id.clone(),
            attempt_no: begin.attempt_no,
            closed_connection_ids: vec![active_key.connection_id.clone()],
            closure_digest: "resume-stale-digest".to_owned(),
        };
        let closed_evidence = ClosureEvidence::closed(active_key.connection_id.clone());
        actor
            .rotation
            .transport_lost(&attempt, now, RecoveryReason::OldTransportLost)
            .expect("valid fixture enters recovery from the active carrier");
        actor
            .rotation
            .close_for_recovery(
                active_key.connection_id.clone(),
                closed_evidence.clone(),
                now,
            )
            .expect("valid fixture records old-carrier closure");
        actor
            .rotation
            .begin_recovery(
                attempt.clone(),
                roster.clone(),
                now,
                RecoveryReason::OldTransportLost,
                local_deadline,
            )
            .expect("valid fixture starts the retained recovery episode");
        actor
            .rotation
            .reserve_recovery_socket(now)
            .expect("valid fixture reserves the candidate carrier");
        actor
            .closed_for_recovery
            .insert(active_key.connection_id.clone(), closed_evidence);
        actor.recovery = Some(RecoveryRuntime {
            begin,
            local_closed,
            progress: RecoveryProgress::prepared_for_test("resume-stale-prepare"),
            deadline_ms: local_deadline,
            attempt_deadline_ms: None,
            authenticated_closed_connection_ids: BTreeSet::new(),
            local_snapshots: [BTreeMap::new(), BTreeMap::new()],
            remote_snapshots: [BTreeMap::new(), BTreeMap::new()],
            remote_ready_snapshots: [BTreeMap::new(), BTreeMap::new()],
            local_plans: BTreeMap::new(),
            peer_snapshots: BTreeMap::new(),
        });

        // The relay sampled 1,001 ms before its bounded control queue delay;
        // the connector still has a live 1,000 ms local deadline.  Accepting
        // this exact identity/roster message must not move that local cap.
        actor
            .handle_resume(Resume {
                message_id: "resume-stale-request".to_owned(),
                reply_to: "resume-stale-prepare".to_owned(),
                attempt,
                snapshot_id: roster.snapshot_id,
                stage: ResumeStage::Snapshot,
                direction: Direction::RelayToConnector,
                reconnect_credential: None,
                entries: Vec::new(),
                remaining_ms: 1_001,
            })
            .await
            .expect("bounded sender queue staleness must not extend or fail the local deadline");
        assert_eq!(
            actor
                .recovery
                .as_ref()
                .expect("recovery remains active")
                .deadline_ms,
            local_deadline
        );
        assert!(
            actor
                .recovery
                .as_ref()
                .expect("recovery remains active")
                .progress
                .snapshot_replied(0)
        );
    }

    #[tokio::test]
    async fn resume_rejects_expired_candidate_before_deadline_tick() {
        let (mut actor, active_key, _receiver, mut control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let candidate_key = CarrierKey::new(active_key.generation + 1, "candidate-expired");
        let (candidate_tx, _candidate_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        actor.candidate = Some(Carrier {
            key: candidate_key.clone(),
            local_addr: None,
            tx: candidate_tx,
            pending_controls: BTreeMap::new(),
            reader_cancel: CancellationToken::new(),
            reader: None,
            writer: None,
        });
        actor.remember_recovery_trigger(RecoveryTriggerClass::WriterFailed, &active_key);

        let attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "resume-expired-candidate",
            active_key.generation,
            candidate_key.generation,
            active_key.connection_id.clone(),
            candidate_key.connection_id.clone(),
        );
        let roster = tunnel_protocol::rotation_control::StreamRoster::new(
            "expired-candidate-snapshot",
            vec![],
        );
        let now = actor.now_ms();
        let episode_deadline = now
            .checked_add(1_000)
            .expect("test recovery deadline does not overflow");
        let begin = RecoveryBegin {
            message_id: "expired-candidate-begin".to_owned(),
            reply_to: String::new(),
            attempt: attempt.clone(),
            episode_id: "expired-candidate-episode".to_owned(),
            attempt_no: 1,
            roster: roster.clone(),
            remaining_ms: 1_000,
        };
        let local_closed = RecoveryClosed {
            message_id: "expired-candidate-closed".to_owned(),
            reply_to: begin.message_id.clone(),
            attempt: attempt.clone(),
            episode_id: begin.episode_id.clone(),
            attempt_no: begin.attempt_no,
            closed_connection_ids: vec![active_key.connection_id.clone()],
            closure_digest: "expired-candidate-digest".to_owned(),
        };
        let closed_evidence = ClosureEvidence::closed(active_key.connection_id.clone());
        actor
            .rotation
            .transport_lost(&attempt, now, RecoveryReason::OldTransportLost)
            .expect("fixture enters recovery from the active carrier");
        actor
            .rotation
            .close_for_recovery(
                active_key.connection_id.clone(),
                closed_evidence.clone(),
                now,
            )
            .expect("fixture records old-carrier closure");
        actor
            .rotation
            .begin_recovery(
                attempt.clone(),
                roster.clone(),
                now,
                RecoveryReason::OldTransportLost,
                episode_deadline,
            )
            .expect("fixture starts the retained recovery episode");
        actor
            .rotation
            .reserve_recovery_socket(now)
            .expect("fixture reserves the matching candidate carrier");
        actor
            .closed_for_recovery
            .insert(active_key.connection_id.clone(), closed_evidence);
        let immutable_episode_deadline = actor
            .rotation
            .status()
            .deadline_ms
            .expect("recovery episode retains its absolute deadline");
        assert_eq!(immutable_episode_deadline, episode_deadline);
        actor.recovery = Some(RecoveryRuntime {
            begin,
            local_closed,
            progress: RecoveryProgress::prepared_for_test("expired-candidate-prepare"),
            deadline_ms: episode_deadline,
            attempt_deadline_ms: Some(now.saturating_sub(1)),
            authenticated_closed_connection_ids: BTreeSet::new(),
            local_snapshots: [BTreeMap::new(), BTreeMap::new()],
            remote_snapshots: [BTreeMap::new(), BTreeMap::new()],
            remote_ready_snapshots: [BTreeMap::new(), BTreeMap::new()],
            local_plans: BTreeMap::new(),
            peer_snapshots: BTreeMap::new(),
        });

        let error = actor
            .handle_resume(Resume {
                message_id: "expired-candidate-request".to_owned(),
                reply_to: "expired-candidate-prepare".to_owned(),
                attempt,
                snapshot_id: roster.snapshot_id,
                stage: ResumeStage::Snapshot,
                direction: Direction::RelayToConnector,
                reconnect_credential: None,
                entries: Vec::new(),
                remaining_ms: 900,
            })
            .await
            .expect_err("an expired candidate must fail before the next deadline tick");
        match error {
            ClientError::Transport { scope, detail } => {
                assert_eq!(scope, "retained recovery");
                assert!(detail.contains("recovery candidate phase deadline expired"));
            }
            other => panic!("expired candidate returned the wrong error category: {other:?}"),
        }
        assert_eq!(
            actor
                .recovery
                .as_ref()
                .expect("recovery remains active")
                .deadline_ms,
            episode_deadline
        );
        assert_eq!(
            actor.rotation.status().deadline_ms,
            Some(immutable_episode_deadline)
        );
        let recovery = actor.recovery.as_ref().expect("recovery remains active");
        for index in [0, 1] {
            assert!(recovery.progress.snapshot_request_id(index).is_none());
            assert!(!recovery.progress.snapshot_replied(index));
            assert!(recovery.progress.snapshot_reply(index).is_none());
        }
        assert!(recovery.local_plans.is_empty());
        assert!(actor.control_journal.is_none());
        assert!(actor.pending_candidate.is_none());
        assert_eq!(
            actor.candidate.as_ref().map(|candidate| &candidate.key),
            Some(&candidate_key)
        );
        assert!(matches!(
            control_receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test]
    async fn resume_rejects_stale_budget_after_local_deadline_expires() {
        let (mut actor, active_key, _receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "resume-expired-local",
            active_key.generation,
            active_key.generation + 1,
            active_key.connection_id.clone(),
            "candidate",
        );
        let roster =
            tunnel_protocol::rotation_control::StreamRoster::new("resume-expired-snapshot", vec![]);
        let now = actor.now_ms();
        let begin = RecoveryBegin {
            message_id: "resume-expired-begin".to_owned(),
            reply_to: String::new(),
            attempt: attempt.clone(),
            episode_id: "resume-expired-episode".to_owned(),
            attempt_no: 1,
            roster: roster.clone(),
            remaining_ms: 1,
        };
        let local_closed = RecoveryClosed {
            message_id: "resume-expired-closed".to_owned(),
            reply_to: begin.message_id.clone(),
            attempt: attempt.clone(),
            episode_id: begin.episode_id.clone(),
            attempt_no: begin.attempt_no,
            closed_connection_ids: vec![active_key.connection_id.clone()],
            closure_digest: "resume-expired-digest".to_owned(),
        };
        actor.recovery = Some(RecoveryRuntime {
            begin,
            local_closed,
            progress: RecoveryProgress::prepared_for_test("resume-expired-prepare"),
            deadline_ms: now.saturating_sub(1),
            attempt_deadline_ms: None,
            authenticated_closed_connection_ids: BTreeSet::new(),
            local_snapshots: [BTreeMap::new(), BTreeMap::new()],
            remote_snapshots: [BTreeMap::new(), BTreeMap::new()],
            remote_ready_snapshots: [BTreeMap::new(), BTreeMap::new()],
            local_plans: BTreeMap::new(),
            peer_snapshots: BTreeMap::new(),
        });

        let error = actor
            .handle_resume(Resume {
                message_id: "resume-expired-request".to_owned(),
                reply_to: "resume-expired-prepare".to_owned(),
                attempt,
                snapshot_id: roster.snapshot_id,
                stage: ResumeStage::Snapshot,
                direction: Direction::RelayToConnector,
                reconnect_credential: None,
                entries: Vec::new(),
                remaining_ms: 1,
            })
            .await
            .expect_err("expired local deadline must fail closed");
        assert!(
            error
                .to_string()
                .contains("RESUME recovery local deadline expired")
        );
    }

    #[tokio::test]
    async fn recovery_candidate_loss_releases_each_retry_before_next_begin() {
        let (mut actor, active_key, active_receiver, mut control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        // The production close path emits local closure evidence only for a
        // carrier with owned reader/writer tasks.  The generic unit fixture has
        // an intentionally task-free carrier, so install real joinable tasks
        // rather than treating a dropped synthetic queue receiver as a close
        // proof.
        drop(active_receiver);
        let (active_tx, mut active_commands) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        let reader_cancel = actor.active.reader_cancel.clone();
        actor.active.tx = active_tx;
        actor.active.reader = Some(tokio::spawn(async move {
            reader_cancel.cancelled().await;
        }));
        actor.active.writer = Some(tokio::spawn(async move {
            while let Some(command) = active_commands.recv().await {
                if let CarrierCommand::Close(reply) = command {
                    let _ = reply.send(());
                    break;
                }
            }
        }));
        actor.remember_recovery_trigger(RecoveryTriggerClass::WriterFailed, &active_key);

        let roster =
            tunnel_protocol::rotation_control::StreamRoster::new("retry-release-snapshot", vec![]);
        let episode_id = "retry-release-episode".to_owned();
        let first_attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "retry-release-one",
            active_key.generation,
            active_key.generation + 1,
            active_key.connection_id.clone(),
            "candidate-one",
        );
        let recovery_timeout_ms = actor.rotation.config().recovery_timeout_ms;
        let first_begin = RecoveryBegin {
            message_id: "retry-release-begin-one".to_owned(),
            reply_to: String::new(),
            attempt: first_attempt.clone(),
            episode_id: episode_id.clone(),
            attempt_no: 1,
            roster: roster.clone(),
            remaining_ms: recovery_timeout_ms,
        };
        actor
            .handle_recovery_begin(first_begin)
            .await
            .expect("first recovery begin closes the active carrier");
        assert_eq!(
            actor
                .recovery
                .as_ref()
                .expect("first recovery remains active")
                .local_closed
                .closed_connection_ids,
            vec![active_key.connection_id.clone()]
        );
        let _ = drain_control_messages(&mut control_receiver);

        // Authenticate the owner's matching closure record before the first
        // candidate is lost.  The next wire roster must then contain only the
        // newly failed candidate, while the old ID remains fenced locally.
        let relay_closed = |actor: &M2Actor, message_id: &str| {
            let recovery = actor.recovery.as_ref().expect("recovery context");
            let mut closed = RecoveryClosed {
                message_id: message_id.to_owned(),
                reply_to: recovery.begin.message_id.clone(),
                attempt: recovery.begin.attempt.clone(),
                episode_id: recovery.begin.episode_id.clone(),
                attempt_no: recovery.begin.attempt_no,
                closed_connection_ids: recovery.local_closed.closed_connection_ids.clone(),
                closure_digest: String::new(),
            };
            closed.closure_digest = closed
                .closure_digest_for(RecoverySide::Relay)
                .expect("relay closure digest");
            closed
        };
        let first_peer_closed = relay_closed(&actor, "retry-release-closed-one");
        actor
            .handle_recovery_closed(first_peer_closed)
            .expect("owner closure proof authenticates the first pair");

        let first_candidate = first_attempt.new_connection_id.clone();
        let first_reserve_now = actor.now_ms();
        actor
            .rotation
            .reserve_recovery_socket(first_reserve_now)
            .expect("first candidate reserves the recovery socket");
        actor
            .finish_recovery_candidate_loss(
                first_attempt.clone(),
                ClosureEvidence::closed(first_candidate.clone()),
            )
            .await
            .expect("first candidate loss records local closure");
        assert!(
            actor
                .rotation
                .status()
                .attempt
                .as_ref()
                .is_some_and(|attempt| attempt.new_connection_id == first_candidate)
        );

        let second_candidate = "candidate-two".to_owned();
        let second_attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "retry-release-two",
            active_key.generation,
            active_key.generation + 2,
            active_key.connection_id.clone(),
            second_candidate.clone(),
        );
        let second_begin = RecoveryBegin {
            message_id: "retry-release-begin-two".to_owned(),
            reply_to: String::new(),
            attempt: second_attempt.clone(),
            episode_id: episode_id.clone(),
            attempt_no: 2,
            roster: roster.clone(),
            remaining_ms: actor
                .recovery
                .as_ref()
                .expect("first recovery deadline")
                .deadline_ms
                .saturating_sub(actor.now_ms())
                .max(1),
        };
        actor
            .handle_recovery_begin(second_begin)
            .await
            .expect("attempt two releases the failed candidate before allocation");
        assert_eq!(
            actor
                .recovery
                .as_ref()
                .expect("second recovery remains active")
                .local_closed
                .closed_connection_ids,
            vec![first_candidate.clone()]
        );
        assert!(
            actor
                .released_recovery_connections
                .contains(&first_candidate),
            "attempt two must mark the first candidate released only after close_for_recovery"
        );
        let _ = drain_control_messages(&mut control_receiver);
        let second_peer_closed = relay_closed(&actor, "retry-release-closed-two");
        actor
            .handle_recovery_closed(second_peer_closed)
            .expect("owner closure proof authenticates attempt two");

        let second_reserve_now = actor.now_ms();
        actor
            .rotation
            .reserve_recovery_socket(second_reserve_now)
            .expect("second candidate reserves the recovery socket");
        actor
            .finish_recovery_candidate_loss(
                second_attempt.clone(),
                ClosureEvidence::closed(second_candidate.clone()),
            )
            .await
            .expect("second candidate loss records local closure");

        let third_candidate = "candidate-three".to_owned();
        let third_attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "retry-release-three",
            active_key.generation,
            active_key.generation + 3,
            active_key.connection_id.clone(),
            third_candidate,
        );
        let third_begin = RecoveryBegin {
            message_id: "retry-release-begin-three".to_owned(),
            reply_to: String::new(),
            attempt: third_attempt,
            episode_id,
            attempt_no: 3,
            roster,
            remaining_ms: actor
                .recovery
                .as_ref()
                .expect("second recovery deadline")
                .deadline_ms
                .saturating_sub(actor.now_ms())
                .max(1),
        };
        actor
            .handle_recovery_begin(third_begin)
            .await
            .expect("attempt three releases the second failed candidate before allocation");
        assert_eq!(
            actor
                .recovery
                .as_ref()
                .expect("third recovery remains active")
                .begin
                .attempt_no,
            3
        );
        assert_eq!(
            actor
                .recovery
                .as_ref()
                .expect("third recovery closure roster")
                .local_closed
                .closed_connection_ids,
            vec![second_candidate]
        );
    }

    /// E1-33: a recovery candidate that is lost before its phase deadline
    /// leaves the episode waiting for the coordinator's next attempt.  The
    /// candidate's phase deadline used to stay armed after the candidate was
    /// released, so the next maintenance tick past it ended the whole episode
    /// (`recovery candidate phase deadline expired`) with the episode budget
    /// unused.  The episode must outlive the lost candidate's deadline,
    /// accept the next `RECOVERY_BEGIN`, and still end at the immutable
    /// episode deadline.
    #[tokio::test]
    async fn a_lost_recovery_candidates_phase_deadline_does_not_end_the_episode() {
        let (mut actor, active_key, active_receiver, mut control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        drop(active_receiver);
        let (active_tx, mut active_commands) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        let reader_cancel = actor.active.reader_cancel.clone();
        actor.active.tx = active_tx;
        actor.active.reader = Some(tokio::spawn(async move {
            reader_cancel.cancelled().await;
        }));
        actor.active.writer = Some(tokio::spawn(async move {
            while let Some(command) = active_commands.recv().await {
                if let CarrierCommand::Close(reply) = command {
                    let _ = reply.send(());
                    break;
                }
            }
        }));
        actor.remember_recovery_trigger(RecoveryTriggerClass::ReaderClosed, &active_key);

        let roster =
            tunnel_protocol::rotation_control::StreamRoster::new("lost-candidate-snapshot", vec![]);
        let episode_id = "lost-candidate-episode".to_owned();
        let first_attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "lost-candidate-one",
            active_key.generation,
            active_key.generation + 1,
            active_key.connection_id.clone(),
            "lost-candidate-first",
        );
        let recovery_timeout_ms = actor.rotation.config().recovery_timeout_ms;
        actor
            .handle_recovery_begin(RecoveryBegin {
                message_id: "lost-candidate-begin-one".to_owned(),
                reply_to: String::new(),
                attempt: first_attempt.clone(),
                episode_id: episode_id.clone(),
                attempt_no: 1,
                roster: roster.clone(),
                remaining_ms: recovery_timeout_ms,
            })
            .await
            .expect("first recovery begin closes the active carrier");
        let _ = drain_control_messages(&mut control_receiver);
        let mut peer_closed = {
            let recovery = actor.recovery.as_ref().expect("recovery context");
            RecoveryClosed {
                message_id: "lost-candidate-closed-one".to_owned(),
                reply_to: recovery.begin.message_id.clone(),
                attempt: recovery.begin.attempt.clone(),
                episode_id: recovery.begin.episode_id.clone(),
                attempt_no: recovery.begin.attempt_no,
                closed_connection_ids: recovery.local_closed.closed_connection_ids.clone(),
                closure_digest: String::new(),
            }
        };
        peer_closed.closure_digest = peer_closed
            .closure_digest_for(RecoverySide::Relay)
            .expect("relay closure digest");
        actor
            .handle_recovery_closed(peer_closed)
            .expect("owner closure proof authenticates the first pair");

        // The owner's ROTATE_PREPARE reserves the socket, arms the
        // candidate's phase deadline and starts the dial.  Nothing is driven
        // by hand: the deadline below is the one the handler armed.
        let (reply_to, closure_digest) = {
            let recovery = actor.recovery.as_ref().expect("recovery context");
            (
                recovery.local_closed.message_id.clone(),
                recovery
                    .progress
                    .combined_digest()
                    .expect("both closure proofs are combined")
                    .to_owned(),
            )
        };
        const CANDIDATE_PHASE_MS: u64 = 50;
        actor
            .handle_rotate_prepare(RotatePrepare {
                message_id: "lost-candidate-prepare-one".to_owned(),
                reply_to,
                attempt: first_attempt.clone(),
                attachment_purpose: DataAttachmentPurpose::Recovery {
                    episode_id: episode_id.clone(),
                    attempt_no: 1,
                    closure_digest,
                },
                attachment_ticket: "lost-candidate-ticket".to_owned(),
                reconnect_credential: None,
                remaining_ms: CANDIDATE_PHASE_MS,
            })
            .await
            .expect("the first recovery candidate is prepared");
        let (episode_deadline_ms, candidate_deadline_ms) = {
            let recovery = actor.recovery.as_ref().expect("recovery context");
            (
                recovery.deadline_ms,
                recovery
                    .attempt_deadline_ms
                    .expect("ROTATE_PREPARE arms the candidate's phase deadline"),
            )
        };
        assert!(
            candidate_deadline_ms < episode_deadline_ms,
            "the candidate's phase deadline is inside the episode"
        );

        // The dial failed: the carrier event closes the candidate and
        // records it as lost.
        let first_candidate = first_attempt.new_connection_id.clone();
        actor
            .handle_carrier_event(CarrierEvent::CandidateFailed {
                attempt: first_attempt.clone(),
                refused_before_upgrade: true,
            })
            .await
            .expect("first candidate loss records local closure");
        assert!(
            actor.pending_candidate.is_none(),
            "the candidate is released"
        );

        // The condition: the lost candidate's phase deadline has passed and
        // the episode still has budget.
        tokio::time::timeout(Duration::from_secs(5), async {
            while actor.now_ms() <= candidate_deadline_ms {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the candidate's phase deadline passes");
        assert!(
            actor.now_ms() < episode_deadline_ms,
            "the episode still has budget"
        );

        actor
            .handle_rotation_deadline()
            .await
            .expect("a released candidate's phase deadline must not end an episode with budget");
        assert!(
            actor.recovery.is_some() && actor.rotation.phase() == RotationPhase::Recovering,
            "the episode waits for the coordinator's next attempt"
        );

        // The coordinator's next attempt is accepted and attests exactly the
        // lost candidate.
        actor
            .handle_recovery_begin(RecoveryBegin {
                message_id: "lost-candidate-begin-two".to_owned(),
                reply_to: String::new(),
                attempt: RotationAttemptIdentity::new(
                    "session",
                    1,
                    "owner",
                    "lost-candidate-two",
                    active_key.generation,
                    active_key.generation + 2,
                    active_key.connection_id.clone(),
                    "lost-candidate-second",
                ),
                episode_id,
                attempt_no: 2,
                roster,
                remaining_ms: episode_deadline_ms.saturating_sub(actor.now_ms()).max(1),
            })
            .await
            .expect("attempt two starts after the lost candidate's deadline");
        let expired_at = actor.now_ms();
        let recovery = actor.recovery.as_mut().expect("second attempt context");
        assert_eq!(recovery.begin.attempt_no, 2);
        assert_eq!(
            recovery.local_closed.closed_connection_ids,
            vec![first_candidate]
        );
        assert_eq!(
            recovery.deadline_ms, episode_deadline_ms,
            "a retry never moves the episode deadline"
        );

        // The bound that remains is the episode deadline, and it still ends
        // the episode with its own published detail.
        recovery.deadline_ms = expired_at;
        let error = actor
            .handle_rotation_deadline()
            .await
            .expect_err("the episode deadline still ends the episode");
        match error {
            ClientError::Transport { scope, detail } => {
                assert_eq!(scope, "retained recovery");
                assert!(
                    detail.starts_with("recovery episode deadline expired"),
                    "unexpected detail: {detail}"
                );
            }
            other => panic!("episode deadline returned the wrong error category: {other:?}"),
        }
    }

    /// M7-C123: recovery activation moves the attempt into
    /// `completed_recovery` and then flushes queued output, which publishes a
    /// status snapshot, before it records the verified reset marker and the
    /// attempt number.  Every snapshot published on the way must describe
    /// either the attempt or its verified completion, never a torn mix such
    /// as the completed attempt's closure roster with no attempt number
    /// (hosted CI run 36128683568: "attempt timing without an attempt").
    #[tokio::test]
    async fn recovery_activation_never_publishes_a_torn_attempt_status() {
        let (mut actor, old_key, _old_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let candidate_key = CarrierKey::new(2, "candidate");
        let (candidate_tx, _candidate_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        actor.candidate = Some(Carrier {
            key: candidate_key.clone(),
            local_addr: None,
            tx: candidate_tx,
            pending_controls: BTreeMap::new(),
            reader_cancel: CancellationToken::new(),
            reader: None,
            writer: None,
        });
        actor.remember_recovery_trigger(RecoveryTriggerClass::WriterFailed, &old_key);
        let attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "recovery-torn",
            old_key.generation,
            candidate_key.generation,
            old_key.connection_id.clone(),
            candidate_key.connection_id.clone(),
        );
        let roster =
            tunnel_protocol::rotation_control::StreamRoster::new("recovery-torn-snapshot", vec![]);
        let now = actor.now_ms();
        let recovery_timeout_ms = actor.rotation.config().recovery_timeout_ms;
        let deadline = now
            .checked_add(recovery_timeout_ms)
            .expect("test recovery deadline does not overflow");
        actor
            .rotation
            .transport_lost(&attempt, now, RecoveryReason::OldTransportLost)
            .expect("carrier loss enters recovery");
        let closed_evidence = ClosureEvidence::closed(old_key.connection_id.clone());
        actor
            .rotation
            .close_for_recovery(old_key.connection_id.clone(), closed_evidence.clone(), now)
            .expect("carrier closure releases its rotation allocation");
        actor
            .rotation
            .begin_recovery(
                attempt.clone(),
                roster.clone(),
                now,
                RecoveryReason::OldTransportLost,
                deadline,
            )
            .expect("recovery attempt starts");
        actor
            .rotation
            .reserve_recovery_socket(now)
            .expect("replacement is reserved");
        let begin = RecoveryBegin {
            message_id: "recovery-torn-begin".to_owned(),
            reply_to: String::new(),
            attempt,
            episode_id: "recovery-torn-episode".to_owned(),
            attempt_no: 1,
            roster,
            remaining_ms: recovery_timeout_ms,
        };
        let local_closed = RecoveryClosed {
            message_id: "recovery-torn-closed".to_owned(),
            reply_to: begin.message_id.clone(),
            attempt: begin.attempt.clone(),
            episode_id: begin.episode_id.clone(),
            attempt_no: begin.attempt_no,
            closed_connection_ids: vec![old_key.connection_id.clone()],
            closure_digest: "recovery-torn-digest".to_owned(),
        };
        actor
            .closed_for_recovery
            .insert(old_key.connection_id.clone(), closed_evidence);
        actor.recovery = Some(RecoveryRuntime {
            begin,
            local_closed,
            progress: RecoveryProgress::finished_for_test("recovery-torn-combined"),
            deadline_ms: deadline,
            attempt_deadline_ms: None,
            authenticated_closed_connection_ids: BTreeSet::new(),
            local_snapshots: [BTreeMap::new(), BTreeMap::new()],
            remote_snapshots: [BTreeMap::new(), BTreeMap::new()],
            remote_ready_snapshots: [BTreeMap::new(), BTreeMap::new()],
            local_plans: BTreeMap::new(),
            peer_snapshots: BTreeMap::new(),
        });
        published_statuses(&mut actor).clear();

        actor
            .maybe_finish_recovery()
            .await
            .expect("recovery activates its replacement");

        let statuses = published_statuses(&mut actor).clone();
        assert!(
            !statuses.is_empty(),
            "activation must publish at least one status snapshot"
        );
        for (index, status) in statuses.iter().enumerate() {
            let identity_present = status.recovery_old_generation.is_some()
                || status.recovery_old_connection_id.is_some()
                || status.recovery_successor_generation.is_some()
                || status.recovery_successor_connection_id.is_some();
            if status.recovery_attempt.is_some() {
                assert!(
                    status.recovery_attempt_started_at_ms.is_some()
                        && status.recovery_attempt_deadline_ms.is_some()
                        && status.recovery_episode_deadline_ms.is_some()
                        && identity_present,
                    "snapshot {index} named an attempt without its timing/identity: {status:?}"
                );
            } else {
                assert!(
                    status.recovery_attempt_started_at_ms.is_none()
                        && status.recovery_attempt_deadline_ms.is_none()
                        && status.recovery_episode_deadline_ms.is_none()
                        && status.recovery_closed_connection_ids.is_empty(),
                    "snapshot {index} reported attempt timing, an episode deadline or closures \
                     without an attempt: {status:?}"
                );
                assert!(
                    status.recovery_reset_reason.is_some() || !identity_present,
                    "snapshot {index} carried identity without a reset reason: {status:?}"
                );
            }
        }
        let last = statuses.last().expect("checked non-empty above");
        assert_eq!(last.recovery_attempt, Some(1));
        assert_eq!(
            last.recovery_reset_reason,
            Some(M2_RECOVERY_RESET_FENCED_SUCCESSOR)
        );
        assert_eq!(
            last.recovery_closed_connection_ids,
            vec![old_key.connection_id.clone()]
        );
        assert_eq!(last.recovery_episode_deadline_ms, Some(deadline));
    }

    #[tokio::test]
    async fn successive_recovery_does_not_reuse_completed_episode_closures() {
        let (mut actor, old_key, _old_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let candidate_key = CarrierKey::new(2, "candidate");
        let (candidate_tx, candidate_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        actor.candidate = Some(Carrier {
            key: candidate_key.clone(),
            local_addr: None,
            tx: candidate_tx,
            pending_controls: BTreeMap::new(),
            reader_cancel: CancellationToken::new(),
            reader: None,
            writer: None,
        });
        actor.remember_recovery_trigger(RecoveryTriggerClass::WriterFailed, &old_key);

        let first_attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "recovery-one",
            old_key.generation,
            candidate_key.generation,
            old_key.connection_id.clone(),
            candidate_key.connection_id.clone(),
        );
        let first_roster =
            tunnel_protocol::rotation_control::StreamRoster::new("recovery-one-snapshot", vec![]);
        let now = actor.now_ms();
        let recovery_timeout_ms = actor.rotation.config().recovery_timeout_ms;
        let first_deadline = now
            .checked_add(recovery_timeout_ms)
            .expect("test recovery deadline does not overflow");
        actor
            .rotation
            .transport_lost(&first_attempt, now, RecoveryReason::OldTransportLost)
            .expect("first carrier loss enters recovery");
        let first_closed_evidence = ClosureEvidence::closed(old_key.connection_id.clone());
        actor
            .rotation
            .close_for_recovery(
                old_key.connection_id.clone(),
                first_closed_evidence.clone(),
                now,
            )
            .expect("first carrier closure releases its rotation allocation");
        actor
            .rotation
            .begin_recovery(
                first_attempt.clone(),
                first_roster.clone(),
                now,
                RecoveryReason::OldTransportLost,
                first_deadline,
            )
            .expect("first recovery attempt starts");
        actor
            .rotation
            .reserve_recovery_socket(now)
            .expect("first replacement is reserved");

        let first_begin = RecoveryBegin {
            message_id: "recovery-one-begin".to_owned(),
            reply_to: String::new(),
            attempt: first_attempt,
            episode_id: "recovery-one-episode".to_owned(),
            attempt_no: 1,
            roster: first_roster,
            remaining_ms: recovery_timeout_ms,
        };
        let first_closed = RecoveryClosed {
            message_id: "recovery-one-closed".to_owned(),
            reply_to: first_begin.message_id.clone(),
            attempt: first_begin.attempt.clone(),
            episode_id: first_begin.episode_id.clone(),
            attempt_no: first_begin.attempt_no,
            closed_connection_ids: vec![old_key.connection_id.clone()],
            closure_digest: "recovery-one-digest".to_owned(),
        };
        actor
            .closed_for_recovery
            .insert(old_key.connection_id.clone(), first_closed_evidence);
        actor.recovery = Some(RecoveryRuntime {
            begin: first_begin,
            local_closed: first_closed.clone(),
            progress: RecoveryProgress::finished_for_test("recovery-one-combined"),
            deadline_ms: first_deadline,
            attempt_deadline_ms: None,
            authenticated_closed_connection_ids: BTreeSet::new(),
            local_snapshots: [BTreeMap::new(), BTreeMap::new()],
            remote_snapshots: [BTreeMap::new(), BTreeMap::new()],
            remote_ready_snapshots: [BTreeMap::new(), BTreeMap::new()],
            local_plans: BTreeMap::new(),
            peer_snapshots: BTreeMap::new(),
        });

        actor
            .maybe_finish_recovery()
            .await
            .expect("first recovery activates its replacement");
        let completed = actor
            .completed_recovery
            .as_ref()
            .expect("first recovery attestation is retained after activation");
        assert_eq!(completed.local_closed, first_closed);
        assert!(
            actor.closed_for_recovery.is_empty(),
            "closure evidence from the completed episode must not enter the next episode"
        );
        assert!(
            actor.first_recovery_trigger.is_none(),
            "the next recovery must observe a new physical trigger"
        );

        // There is no carrier writer task in this unit fixture.  Drop the
        // command receiver before the second close so `close_carrier` records
        // immediate local teardown instead of waiting for an absent close ACK.
        drop(candidate_receiver);
        let second_old_key = actor.active.key.clone();
        actor
            .mark_carrier_closed(&second_old_key, false, false)
            .await
            .expect("second active carrier records local closure");
        let second_candidate_key = CarrierKey::new(3, "second-candidate");
        let second_attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "recovery-two",
            second_old_key.generation,
            second_candidate_key.generation,
            second_old_key.connection_id.clone(),
            second_candidate_key.connection_id.clone(),
        );
        let second_begin = RecoveryBegin {
            message_id: "recovery-two-begin".to_owned(),
            reply_to: String::new(),
            attempt: second_attempt,
            episode_id: "recovery-two-episode".to_owned(),
            attempt_no: 1,
            roster: tunnel_protocol::rotation_control::StreamRoster::new(
                "recovery-two-snapshot",
                vec![],
            ),
            remaining_ms: recovery_timeout_ms,
        };
        actor
            .handle_recovery_begin(second_begin.clone())
            .await
            .expect("second recovery starts from only the current closure");
        let second_recovery = actor
            .recovery
            .as_ref()
            .expect("second recovery remains in flight");
        assert_eq!(second_recovery.begin, second_begin);
        assert_eq!(
            second_recovery.local_closed.closed_connection_ids,
            vec![second_old_key.connection_id]
        );
    }

    #[tokio::test]
    async fn full_event_queue_send_cancels_without_detaching() {
        let (events, _receiver) = mpsc::channel(1);
        events
            .try_send(ActorEvent::Data(CarrierEvent::WriterClosed {
                key: CarrierKey::new(1, "filled"),
            }))
            .expect("fill event queue");
        let cancellation = CancellationToken::new();
        let send_cancellation = cancellation.clone();
        let send = tokio::spawn(async move {
            send_carrier_event(
                &events,
                ActorEvent::Data(CarrierEvent::WriterClosed {
                    key: CarrierKey::new(2, "blocked"),
                }),
                &send_cancellation,
            )
            .await
        });
        tokio::task::yield_now().await;
        cancellation.cancel();
        assert!(!send.await.expect("event sender joined"));
    }

    #[tokio::test]
    async fn timed_out_carrier_task_is_aborted_and_joined() {
        let (dropped, dropped_rx) = oneshot::channel::<()>();
        let mut task = tokio::spawn(async move {
            let _dropped = dropped;
            std::future::pending::<()>().await;
        });
        assert!(join_carrier_task_with_timeout(&mut task, Duration::from_millis(1)).await);
        assert!(dropped_rx.await.is_err());
        assert!(task.is_finished());
    }

    #[tokio::test]
    async fn critical_control_spill_waits_for_pending_open_pair() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        fill_control_queue_before_open(&mut actor)
            .await
            .expect("initial OPEN burst should be admitted");
        actor
            .handle_control(ControlMessage::Open(test_open(9)))
            .await
            .expect("queue pressure should defer one bounded OPEN");
        actor
            .handle_control(ControlMessage::Ping(Ping::new(
                "ping-spill",
                "session",
                1,
                1,
            )))
            .await
            .expect("critical PING should spill while the OPEN pair waits");
        assert!(actor.pending_open.is_some());
        assert_eq!(actor.pending_critical_controls.len(), 1);
        let critical_deadline = actor
            .pending_critical_controls
            .front()
            .expect("spilled PONG should have a retained deadline")
            .deadline;
        assert!(!critical_deadline.expired());
        assert!(critical_deadline.remaining(Instant::now()) <= M2_CRITICAL_CONTROL_TIMEOUT);
        assert_eq!(control_receiver.len(), 15);

        control_receiver
            .try_recv()
            .expect("first queued response should drain");
        control_receiver
            .try_recv()
            .expect("second queued response should drain");
        actor
            .flush_pending_open()
            .expect("drained queue should admit the deferred OPEN");
        actor
            .flush_pending_critical_controls()
            .expect("critical response should drain after the OPEN pair");
        assert!(actor.pending_open.is_none());
        assert!(actor.pending_critical_controls.is_empty());

        let mut queued_messages = Vec::new();
        while let Ok(item) = control_receiver.try_recv() {
            let Message::Text(text) = &item.message else {
                continue;
            };
            queued_messages
                .push(decode_control(text.as_bytes()).expect("queued control should decode"));
        }
        assert!(matches!(
            queued_messages.get(queued_messages.len().saturating_sub(3)),
            Some(ControlMessage::Opened(opened)) if opened.stream_id == 9
        ));
        assert!(matches!(
            queued_messages.get(queued_messages.len().saturating_sub(2)),
            Some(ControlMessage::AuthorizationChallenge(challenge)) if challenge.stream_id == 9
        ));
        assert!(matches!(
            queued_messages.last(),
            Some(ControlMessage::Pong(pong)) if pong.reply_to == "ping-spill"
        ));
    }

    #[test]
    fn critical_control_spill_accepts_one_maximum_protocol_frame() {
        let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let deadline = actor
            .critical_control_deadline()
            .expect("critical deadline should be representable");
        let frame = Message::Text("x".repeat(MAX_CONTROL_MESSAGE_BYTES).into());
        actor
            .defer_critical_control(frame.clone(), deadline)
            .expect("a maximum-size protocol control frame must fit the spill");
        assert_eq!(
            actor.pending_critical_control_bytes,
            MAX_CONTROL_MESSAGE_BYTES
        );
        assert_eq!(actor.pending_critical_controls.len(), 1);
        // The spill stays bounded in bytes (M6-C120 sized it for OPEN
        // refusals, not for arbitrarily many maximum frames), and the actor
        // stops reading control before a further maximum frame could miss.
        let fitting = actor.pending_critical_control_byte_limit() / MAX_CONTROL_MESSAGE_BYTES;
        for _ in 1..fitting {
            actor
                .defer_critical_control(frame.clone(), deadline)
                .expect("frames within the byte bound fit the spill");
        }
        assert!(!actor.control_read_ready());
        assert!(matches!(
            actor.defer_critical_control(frame, deadline),
            Err(ClientError::QueueLimit)
        ));
    }

    /// M6-C120: while one OPEN's response pair waits for writer room, every
    /// later OPEN the connector refuses is a REJECTED that waits behind it
    /// in the critical spill.  The spill held four frames, so the fifth
    /// refusal returned `QueueLimit` from `handle_control`, which ends the
    /// session: one consumer flood took the device from every user of it.
    /// Here the connector's live limit is reached with a deferred OPEN at the
    /// head, then the owner's remaining outstanding OPENs (up to its
    /// retained-table bound) arrive: each must be refused with a retryable
    /// REJECTED `RESOURCE_EXHAUSTED`, the admitted streams and the deferred
    /// OPEN must survive, and the refusals must reach the writer in order
    /// once it drains.
    #[tokio::test]
    async fn m6c120_open_refusals_behind_a_deferred_open_never_end_the_session() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        fill_control_queue_before_open(&mut actor)
            .await
            .expect("initial OPEN burst should be admitted");
        actor
            .handle_control(ControlMessage::Open(test_open(9)))
            .await
            .expect("queue pressure should defer one bounded OPEN");
        assert!(actor.pending_open.is_some());
        let admitted: Vec<u64> = actor.streams.keys().copied().collect();
        let limit = actor.config.limits.max_streams;

        // Fill the connector's bounded OPEN queue up to its live limit.
        let mut next_stream_id = 10_u64;
        while actor.active_stream_count() + actor.pending_open_queue.len() + 1 < limit {
            actor
                .handle_control(ControlMessage::Open(test_open(next_stream_id)))
                .await
                .expect("an OPEN below the live limit is queued");
            next_stream_id += 1;
        }
        let queued = actor.pending_open_queue.len();

        // Every further OPEN is over the limit and must be refused, never
        // end the session.  The owner can have at most its retained-table
        // bound of OPENs outstanding at once.
        let outstanding = retained_stream_limit(limit);
        let refused_from = next_stream_id;
        let refusals = outstanding - admitted.len() - 1 - queued;
        assert!(refusals > M2_PENDING_CRITICAL_CONTROL_FRAMES);
        for _ in 0..refusals {
            actor
                .handle_control(ControlMessage::Open(test_open(next_stream_id)))
                .await
                .unwrap_or_else(|error| {
                    panic!(
                        "OPEN {next_stream_id} over the limit must be refused, not end the \
                         session: {}",
                        error.safe_message()
                    )
                });
            next_stream_id += 1;
        }
        assert_eq!(actor.pending_critical_controls.len(), refusals);
        for stream_id in &admitted {
            assert!(actor.streams.contains_key(stream_id));
        }
        assert!(actor.pending_open.is_some());
        assert_eq!(actor.pending_open_queue.len(), queued);

        // Drain the writer: the deferred OPEN is admitted first, then the
        // spilled refusals follow it in order.
        let mut messages = Vec::new();
        for _ in 0..(outstanding * 4) {
            messages.extend(drain_control_messages(&mut control_receiver));
            actor
                .flush_pending_open()
                .expect("a drained queue resolves the deferred OPEN");
            actor
                .flush_pending_critical_controls()
                .expect("refusals drain once the OPEN pair is queued");
            if actor.pending_open.is_none() && actor.pending_critical_controls.is_empty() {
                break;
            }
        }
        messages.extend(drain_control_messages(&mut control_receiver));
        assert!(actor.pending_critical_controls.is_empty());
        let refused: Vec<u64> = messages
            .iter()
            .filter_map(|message| match message {
                ControlMessage::Rejected(rejected) => {
                    assert_eq!(rejected.code, "RESOURCE_EXHAUSTED");
                    Some(rejected.stream_id)
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            refused,
            (refused_from..refused_from + refusals as u64).collect::<Vec<_>>()
        );
        assert!(messages.iter().any(|message| matches!(
            message,
            ControlMessage::Opened(opened) if opened.stream_id == 9
        )));
    }

    /// Task row M6-C142: an actor whose control writer (16 slots) is full,
    /// with OPEN 9 deferred at the head and OPENs `10..=last` queued behind
    /// it in receive order.
    async fn m6c142_queued_opens(
        last: u64,
        max_streams: Option<usize>,
    ) -> (
        M2Actor,
        mpsc::Receiver<CarrierCommand>,
        mpsc::Receiver<crate::QueuedMessage>,
    ) {
        let (mut actor, _active_key, carrier_receiver, control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        if let Some(max_streams) = max_streams {
            actor.config.limits.max_streams = max_streams;
        }
        fill_control_queue_before_open(&mut actor)
            .await
            .expect("initial OPEN burst should be admitted");
        for stream_id in 9..=last {
            actor
                .handle_control(ControlMessage::Open(test_open(stream_id)))
                .await
                .expect("an OPEN below the live limit is deferred or queued");
        }
        assert_eq!(
            actor.pending_open.as_ref().map(|open| open.open.stream_id),
            Some(9)
        );
        assert_eq!(
            actor
                .pending_open_queue
                .iter()
                .map(|open| open.open.stream_id)
                .collect::<Vec<_>>(),
            (10..=last).collect::<Vec<_>>()
        );
        assert!(actor.pending_critical_controls.is_empty());
        assert_eq!(control_receiver.len(), 15);
        (actor, carrier_receiver, control_receiver)
    }

    fn m6c142_opened(messages: &[ControlMessage]) -> Vec<u64> {
        messages
            .iter()
            .filter_map(|message| match message {
                ControlMessage::Opened(opened) => Some(opened.stream_id),
                _ => None,
            })
            .collect()
    }

    /// Task row M6-C142: one flush admits every queued OPEN the writer has
    /// room for, in receive order.  Before the fix it admitted the head only,
    /// and the rest waited one inbound control message or one 100 ms tick
    /// each.
    #[tokio::test]
    async fn m6c142_one_flush_admits_every_queued_open_the_writer_has_room_for() {
        let (mut actor, _carrier, mut control_receiver) = m6c142_queued_opens(14, None).await;
        drain_control_messages(&mut control_receiver);
        actor
            .flush_pending_open()
            .expect("a drained writer admits the queued OPENs");
        assert!(actor.pending_open.is_none());
        assert_eq!(
            actor.pending_open_queue.len(),
            0,
            "one flush must admit every queued OPEN the writer has room for"
        );
        for stream_id in 9..=14 {
            assert!(actor.streams.contains_key(&stream_id));
        }
        let messages = drain_control_messages(&mut control_receiver);
        assert_eq!(messages.len(), 12, "one OPENED and one challenge each");
        assert_eq!(m6c142_opened(&messages), (9..=14).collect::<Vec<_>>());
        for (index, pair) in messages.chunks(2).enumerate() {
            let stream_id = 9 + index as u64;
            assert!(matches!(
                pair,
                [
                    ControlMessage::Opened(opened),
                    ControlMessage::AuthorizationChallenge(challenge),
                ] if opened.stream_id == stream_id && challenge.stream_id == stream_id
            ));
        }
    }

    /// Task row M6-C142: the drain stops at the first OPEN the control
    /// writer cannot take a response pair for.  That OPEN stays the head,
    /// those behind it stay queued in order, the writer never holds more
    /// than its bound, and the next flush continues from the same OPEN.
    #[tokio::test]
    async fn m6c142_a_head_the_writer_refuses_blocks_the_opens_behind_it() {
        let (mut actor, _carrier, mut control_receiver) = m6c142_queued_opens(19, None).await;
        drain_control_messages(&mut control_receiver);
        actor
            .flush_pending_open()
            .expect("a drained writer admits the OPENs it has room for");
        // Sixteen slots take eight response pairs: OPENs 9..=16.
        assert_eq!(control_receiver.len(), 16, "the writer holds its bound");
        assert_eq!(
            actor.pending_open.as_ref().map(|open| open.open.stream_id),
            Some(17),
            "the first OPEN the writer refused stays the head"
        );
        assert_eq!(
            actor
                .pending_open_queue
                .iter()
                .map(|open| open.open.stream_id)
                .collect::<Vec<_>>(),
            vec![18, 19],
            "the OPENs behind a refused head are neither admitted nor reordered"
        );
        for stream_id in 17..=19 {
            assert!(!actor.streams.contains_key(&stream_id));
        }
        // A flush against the still-full writer changes nothing.
        actor
            .flush_pending_open()
            .expect("a full writer is back-pressure");
        assert_eq!(control_receiver.len(), 16);
        assert_eq!(actor.pending_open_queue.len(), 2);
        let mut messages = drain_control_messages(&mut control_receiver);
        actor
            .flush_pending_open()
            .expect("the rest is admitted once the writer drains");
        messages.extend(drain_control_messages(&mut control_receiver));
        assert!(actor.pending_open.is_none() && actor.pending_open_queue.is_empty());
        assert_eq!(m6c142_opened(&messages), (9..=19).collect::<Vec<_>>());
    }

    /// Task row M6-C142: draining the queue keeps the live stream limit.  The
    /// limit is reached part way through the drain, so the OPENs past it are
    /// refused, not admitted, in the same flush.
    #[tokio::test]
    async fn m6c142_a_drain_never_admits_past_the_live_stream_limit() {
        let (mut actor, _carrier, mut control_receiver) = m6c142_queued_opens(12, Some(12)).await;
        // Two more streams became live while the OPENs waited.
        actor.streams.insert(100, test_stream());
        actor.streams.insert(101, test_stream());
        assert_eq!(actor.active_stream_count(), 10);
        drain_control_messages(&mut control_receiver);
        actor
            .flush_pending_open()
            .expect("the drain answers every queued OPEN");
        assert!(actor.pending_open.is_none() && actor.pending_open_queue.is_empty());
        assert_eq!(
            actor.active_stream_count(),
            12,
            "the drain stops admitting at the live limit"
        );
        assert!(actor.streams.contains_key(&9) && actor.streams.contains_key(&10));
        assert!(!actor.streams.contains_key(&11) && !actor.streams.contains_key(&12));
        let messages = drain_control_messages(&mut control_receiver);
        assert_eq!(m6c142_opened(&messages), vec![9, 10]);
        let refused: Vec<u64> = messages
            .iter()
            .filter_map(|message| match message {
                ControlMessage::Rejected(rejected) => {
                    assert_eq!(rejected.code, "RESOURCE_EXHAUSTED");
                    Some(rejected.stream_id)
                }
                _ => None,
            })
            .collect();
        assert_eq!(refused, vec![11, 12]);
    }

    /// Task row M6-C142: a refusal the drain has to spill ends the drain.
    /// The OPENs behind it are answered only after the spilled response, so
    /// one flush adds at most one frame to the critical spill however many
    /// OPENs are queued.
    #[tokio::test]
    async fn m6c142_a_spilled_refusal_ends_the_drain() {
        let (mut actor, _carrier, mut control_receiver) = m6c142_queued_opens(12, Some(12)).await;
        actor.streams.insert(100, test_stream());
        actor.streams.insert(101, test_stream());
        // Room for exactly the two response pairs of OPENs 9 and 10.
        let mut messages = Vec::new();
        for _ in 0..3 {
            let item = control_receiver.try_recv().expect("a queued response");
            if let Message::Text(text) = &item.message {
                messages.push(decode_control(text.as_bytes()).expect("control decodes"));
            }
        }
        actor
            .flush_pending_open()
            .expect("a refusal with no writer room is spilled, not fatal");
        assert_eq!(control_receiver.len(), 16);
        assert_eq!(actor.active_stream_count(), 12);
        assert_eq!(
            actor.pending_critical_controls.len(),
            1,
            "the refusal of OPEN 11 waits in the spill"
        );
        assert!(actor.pending_open.is_none());
        assert_eq!(
            actor
                .pending_open_queue
                .iter()
                .map(|open| open.open.stream_id)
                .collect::<Vec<_>>(),
            vec![12],
            "the OPEN behind a spilled refusal waits for it"
        );
        // Once the writer drains, the spilled refusal leaves first.
        for _ in 0..4 {
            messages.extend(drain_control_messages(&mut control_receiver));
            actor.flush_pending_open().expect("flush");
            actor.flush_pending_critical_controls().expect("spill");
        }
        messages.extend(drain_control_messages(&mut control_receiver));
        assert!(actor.pending_open_queue.is_empty());
        assert!(actor.pending_critical_controls.is_empty());
        let refused: Vec<u64> = messages
            .iter()
            .filter_map(|message| match message {
                ControlMessage::Rejected(rejected) => Some(rejected.stream_id),
                _ => None,
            })
            .collect();
        assert_eq!(refused, vec![11, 12]);
    }

    /// M6-C75 and E1-28: a relay WebSocket Ping on the control socket takes
    /// nothing from the actor.  The WebSocket layer answers it, so it has no
    /// slot in the control queue, no place in the critical spill and no
    /// deadline: a Ping that arrives while an OPEN waits for its atomic pair
    /// can neither take the pair's slot nor end the session.
    #[tokio::test]
    async fn a_control_websocket_ping_takes_no_queue_slot_and_no_spill() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        fill_control_queue_before_open(&mut actor)
            .await
            .expect("initial OPEN burst should be admitted");
        actor
            .handle_control(ControlMessage::Open(test_open(9)))
            .await
            .expect("queue pressure should defer one bounded OPEN");
        assert!(actor.pending_open.is_some());
        let queued = control_receiver.len();
        for payload in [vec![1], vec![2]] {
            actor
                .handle_control_message(Message::Ping(payload.into()))
                .await
                .expect("a WebSocket Ping behind a pending OPEN is accepted");
        }
        assert_eq!(control_receiver.len(), queued, "no Pong was queued");
        assert!(actor.pending_critical_controls.is_empty());
        assert!(actor.pending_open.is_some());

        let mut pongs = 0;
        while let Ok(item) = control_receiver.try_recv() {
            pongs += usize::from(matches!(item.message, Message::Pong(_)));
        }
        actor
            .flush_pending_open()
            .expect("a drained queue resolves the deferred OPEN");
        assert!(actor.pending_open.is_none());
        while let Ok(item) = control_receiver.try_recv() {
            pongs += usize::from(matches!(item.message, Message::Pong(_)));
        }
        assert_eq!(pongs, 0, "the actor sends no WebSocket Pong of its own");
    }

    #[tokio::test]
    async fn critical_control_expiry_is_observed_while_open_pair_waits() {
        let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        fill_control_queue_before_open(&mut actor)
            .await
            .expect("initial OPEN burst should be admitted");
        actor
            .handle_control(ControlMessage::Open(test_open(9)))
            .await
            .expect("OPEN should wait for its atomic pair");
        actor
            .handle_control(ControlMessage::Ping(Ping::new(
                "ping-expired",
                "session",
                1,
                1,
            )))
            .await
            .expect("PONG should enter bounded spill");
        let expired_started = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("test instant should support a bounded subtraction");
        let expired_wall = SystemTime::now()
            .checked_sub(Duration::from_secs(1))
            .expect("test wall clock should support a bounded subtraction");
        actor
            .pending_critical_controls
            .front_mut()
            .expect("PONG should remain in spill")
            .deadline = DualDeadline::new(expired_started, expired_wall, Duration::from_millis(1))
            .expect("expired test deadline should be representable");

        assert!(matches!(
            actor.flush_pending_critical_controls(),
            Err(ClientError::Transport {
                scope: "control response",
                ..
            })
        ));
        assert!(actor.pending_open.is_some());
        assert!(actor.pending_critical_controls.is_empty());
        assert_eq!(actor.pending_critical_control_bytes, 0);
    }

    #[tokio::test]
    async fn multiple_pending_opens_preserve_head_deadline_and_fifo_order() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        fill_control_queue_before_open(&mut actor)
            .await
            .expect("initial OPEN burst should be admitted");
        actor
            .handle_control(ControlMessage::Open(test_open(9)))
            .await
            .expect("first OPEN should be retained under queue pressure");

        let (first_message_id, first_operation_deadline, first_auth_deadline) = {
            let pending = actor
                .pending_open
                .as_ref()
                .expect("first OPEN should be the pending head");
            (
                pending.open.message_id.clone(),
                pending.operation_deadline.monotonic,
                pending
                    .authorization
                    .as_ref()
                    .expect("deferred OPEN should retain its authorization deadline")
                    .auth_deadline
                    .monotonic,
            )
        };

        tokio::task::yield_now().await;
        actor
            .handle_control(ControlMessage::Open(test_open(10)))
            .await
            .expect("second OPEN should join the bounded pending FIFO");
        tokio::task::yield_now().await;
        actor
            .handle_control(ControlMessage::Open(test_open(11)))
            .await
            .expect("third OPEN should join the bounded pending FIFO");

        let head = actor
            .pending_open
            .as_ref()
            .expect("later OPENs must not replace the pending head");
        assert_eq!(head.open.message_id, first_message_id);
        assert_eq!(head.operation_deadline.monotonic, first_operation_deadline);
        assert_eq!(
            head.authorization
                .as_ref()
                .expect("pending head authorization must be retained")
                .auth_deadline
                .monotonic,
            first_auth_deadline
        );
        assert_eq!(actor.pending_open_queue.len(), 2);
        assert_eq!(actor.pending_open_queue[0].open.stream_id, 10);
        assert_eq!(actor.pending_open_queue[1].open.stream_id, 11);
        assert!(
            actor.pending_open_queue[0].operation_deadline.monotonic
                <= actor.pending_open_queue[1].operation_deadline.monotonic,
            "queued OPEN deadlines must retain receive order"
        );
        assert_eq!(actor.streams.len(), 8);

        control_receiver
            .try_recv()
            .expect("first queued response should drain");
        control_receiver
            .try_recv()
            .expect("second queued response should drain");
        actor
            .flush_pending_open()
            .expect("the retained head should admit after its pair has room");
        // The same flush goes on to the next queued OPEN (M6-C142); the
        // writer has one slot left, so it becomes the head and waits.
        assert_eq!(
            actor.pending_open.as_ref().map(|open| open.open.stream_id),
            Some(10)
        );
        assert_eq!(actor.pending_open_queue.len(), 1);
        assert_eq!(actor.pending_open_queue[0].open.stream_id, 11);
        assert!(actor.streams.contains_key(&9));
        assert!(!actor.streams.contains_key(&10));
    }

    #[tokio::test]
    async fn expired_pending_open_does_not_block_spilled_critical_response() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        fill_control_queue_before_open(&mut actor)
            .await
            .expect("initial OPEN burst should be admitted");
        actor
            .handle_control(ControlMessage::Open(test_open(9)))
            .await
            .expect("queue pressure should retain the OPEN");
        actor
            .handle_control(ControlMessage::Ping(Ping::new(
                "expired-ping",
                "session",
                1,
                1,
            )))
            .await
            .expect("critical PING should spill behind the pending OPEN");

        let expired_started = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("test instant should support bounded subtraction");
        let expired_wall = SystemTime::now()
            .checked_sub(Duration::from_secs(1))
            .expect("test wall clock should support bounded subtraction");
        let expired = DualDeadline::new(expired_started, expired_wall, Duration::from_millis(1))
            .expect("expired test deadline should be representable");
        let pending = actor
            .pending_open
            .as_mut()
            .expect("queue pressure should retain the OPEN");
        pending.operation_deadline = expired;
        pending
            .authorization
            .as_mut()
            .expect("deferred OPEN should retain authorization state")
            .auth_deadline = expired;

        control_receiver
            .try_recv()
            .expect("first queued response should drain");
        control_receiver
            .try_recv()
            .expect("second queued response should drain");
        actor
            .flush_pending_open()
            .expect("expired OPEN should produce a bounded refusal");
        actor
            .flush_pending_critical_controls()
            .expect("the spilled critical response should still make progress");
        assert!(actor.pending_open.is_none());
        assert!(actor.pending_critical_controls.is_empty());

        let mut queued = Vec::new();
        while let Ok(item) = control_receiver.try_recv() {
            let Message::Text(text) = &item.message else {
                continue;
            };
            queued.push(decode_control(text.as_bytes()).expect("queued control should decode"));
        }
        let pong_index = queued.iter().position(|message| {
            matches!(message, ControlMessage::Pong(pong) if pong.reply_to == "expired-ping")
        });
        let rejection_index = queued.iter().position(|message| {
            matches!(
                message,
                ControlMessage::Rejected(rejected)
                    if rejected.stream_id == 9 && rejected.code == "AUTHORIZATION_EXPIRED"
            )
        });
        assert!(
            pong_index.is_some(),
            "spilled critical PING should be delivered"
        );
        assert!(
            rejection_index.is_some(),
            "expired pending OPEN should receive a typed refusal"
        );
        assert!(
            pong_index.expect("spilled PING should have an index")
                < rejection_index.expect("expired OPEN should have an index"),
            "critical responses must retain their receive order"
        );
    }

    #[tokio::test]
    async fn cancel_removes_pending_open_head_and_queued_entry() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        fill_control_queue_before_open(&mut actor)
            .await
            .expect("initial OPEN burst should be admitted");
        let head_open = test_open(9);
        let queued_open = test_open(10);
        actor
            .handle_control(ControlMessage::Open(head_open.clone()))
            .await
            .expect("first OPEN should be retained under queue pressure");
        actor
            .handle_control(ControlMessage::Open(queued_open.clone()))
            .await
            .expect("second OPEN should enter the bounded pending FIFO");
        let retained_before_cancel = actor.pending_open_budget.current();
        assert!(
            retained_before_cancel > 0,
            "the pending head and FIFO entry must hold parsed OPEN budget"
        );
        assert_eq!(
            actor
                .pending_open
                .as_ref()
                .expect("first OPEN should remain the pending head")
                .open
                .stream_id,
            head_open.stream_id
        );
        assert_eq!(actor.pending_open_queue.len(), 1);

        actor
            .handle_control(ControlMessage::Cancel(Cancel::new(
                "cancel-queued-open-wrong-operation",
                "session",
                1,
                queued_open.stream_id,
                "different-operation",
            )))
            .await
            .expect("mismatched CANCEL should remain best effort");
        assert_eq!(actor.pending_open_queue.len(), 1);

        actor
            .handle_control(ControlMessage::Cancel(Cancel::new(
                "cancel-queued-open",
                "session",
                1,
                queued_open.stream_id,
                queued_open.operation_id.clone(),
            )))
            .await
            .expect("CANCEL for a queued OPEN should be handled");
        assert!(
            actor
                .pending_open_queue
                .iter()
                .all(|pending| pending.open.stream_id != queued_open.stream_id),
            "CANCEL must remove a queued pending OPEN"
        );
        assert!(
            actor.pending_open_budget.current() < retained_before_cancel,
            "removing one queued OPEN must release only its parsed reservation"
        );
        assert!(actor.pending_open.is_some());

        actor
            .handle_control(ControlMessage::Cancel(Cancel::new(
                "cancel-head-open",
                "session",
                1,
                head_open.stream_id,
                head_open.operation_id,
            )))
            .await
            .expect("CANCEL for the pending head should be handled");
        assert!(
            actor.pending_open.is_none(),
            "CANCEL must remove the deferred OPEN head"
        );
        assert!(actor.pending_open_queue.is_empty());
        assert_eq!(
            actor.pending_open_budget.current(),
            0,
            "removing the pending head must release the final parsed reservation"
        );

        actor
            .flush_pending_open()
            .expect("canceled OPENs must not fail or become admitted on retry");
        assert_eq!(actor.streams.len(), 8);
        assert!(!actor.streams.contains_key(&head_open.stream_id));
        assert!(!actor.streams.contains_key(&queued_open.stream_id));
        while let Ok(item) = control_receiver.try_recv() {
            let Message::Text(text) = &item.message else {
                continue;
            };
            let message = decode_control(text.as_bytes()).expect("queued control should decode");
            assert!(!matches!(
                &message,
                ControlMessage::Opened(opened)
                    if opened.stream_id == head_open.stream_id
                        || opened.stream_id == queued_open.stream_id
            ));
            assert!(!matches!(
                &message,
                ControlMessage::AuthorizationChallenge(challenge)
                    if challenge.stream_id == head_open.stream_id
                        || challenge.stream_id == queued_open.stream_id
            ));
        }
    }

    #[tokio::test]
    async fn duplicate_open_replays_original_responses_without_refreshing_admission() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let open = test_open(1);
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("initial OPEN should be admitted");
        let initial = drain_control_messages(&mut control_receiver);
        assert_eq!(
            initial.len(),
            2,
            "OPEN admission must emit OPENED plus challenge"
        );
        assert!(matches!(
            initial.first(),
            Some(ControlMessage::Opened(opened))
                if opened.reply_to == open.message_id && opened.stream_id == open.stream_id
        ));
        assert!(matches!(
            initial.get(1),
            Some(ControlMessage::AuthorizationChallenge(challenge))
                if challenge.stream_id == open.stream_id
        ));
        let before = {
            let stream = actor
                .streams
                .get(&open.stream_id)
                .expect("initial OPEN should create one stream");
            (
                stream.auth.challenge_id.clone(),
                stream.auth.nonce.clone(),
                stream.auth.deadline.monotonic,
                stream.auth.deadline.wall,
                stream.auth.operation_deadline.monotonic,
                stream.auth.operation_deadline.wall,
            )
        };

        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("an identical OPEN retry should replay its bounded responses");
        let replay = drain_control_messages(&mut control_receiver);
        assert_eq!(
            replay,
            vec![initial[0].clone()],
            "identical OPEN must replay only the immutable OPENED response"
        );
        assert_eq!(
            actor.streams.len(),
            1,
            "a retry must not admit a second stream"
        );
        let after = {
            let stream = actor
                .streams
                .get(&open.stream_id)
                .expect("the original stream must remain admitted");
            (
                stream.auth.challenge_id.clone(),
                stream.auth.nonce.clone(),
                stream.auth.deadline.monotonic,
                stream.auth.deadline.wall,
                stream.auth.operation_deadline.monotonic,
                stream.auth.operation_deadline.wall,
            )
        };
        assert_eq!(
            after, before,
            "replay must not refresh challenge or operation deadlines"
        );
    }

    #[tokio::test]
    async fn confirmed_open_retry_does_not_replay_authorization_refresh() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        // Use a short, valid grant window so the test observes the real
        // initial-confirmation -> refresh-confirmation transition without a
        // multi-second sleep.
        actor.config.limits.grant_timeout_ms = 250;
        let open = test_open(1);
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("initial OPEN should be admitted");
        let initial = drain_control_messages(&mut control_receiver);
        assert_eq!(initial.len(), 2);
        let initial_challenge = match initial.get(1) {
            Some(ControlMessage::AuthorizationChallenge(challenge)) => challenge.clone(),
            other => panic!("initial OPEN should emit its challenge, got {other:?}"),
        };
        let initial_challenge_deadline = actor
            .streams
            .get(&open.stream_id)
            .expect("initial OPEN should create one stream")
            .auth
            .deadline;
        actor
            .handle_authorization_confirmed(AuthorizationConfirmed::new(
                "initial-confirmation",
                initial_challenge.message_id.clone(),
                "session",
                1,
                open.stream_id,
                initial_challenge.challenge_id.clone(),
                initial_challenge.nonce.clone(),
                initial_challenge.permission_digest.clone(),
                initial_challenge.grant_revision,
                250,
            ))
            .await
            .expect("the initial challenge should confirm");

        tokio::time::sleep(Duration::from_millis(20)).await;
        // Keep the original 250 ms challenge deadline as the historical
        // boundary, but give the actual refreshed grant a full five seconds
        // so scheduler load cannot make this assertion race its expiry.
        actor.config.limits.grant_timeout_ms = 5_000;
        actor
            .refresh_authorizations()
            .await
            .expect("the confirmed stream should receive a real refresh challenge");
        let refresh_messages = drain_control_messages(&mut control_receiver);
        let refresh_challenge = refresh_messages.iter().find_map(|message| match message {
            ControlMessage::AuthorizationChallenge(challenge) => Some(challenge.clone()),
            _ => None,
        });
        let refresh_challenge = refresh_challenge.expect("refresh should emit one challenge");
        actor
            .handle_authorization_confirmed(AuthorizationConfirmed::new(
                "refresh-confirmation",
                refresh_challenge.message_id.clone(),
                "session",
                1,
                open.stream_id,
                refresh_challenge.challenge_id.clone(),
                refresh_challenge.nonce.clone(),
                refresh_challenge.permission_digest.clone(),
                refresh_challenge.grant_revision,
                5_000,
            ))
            .await
            .expect("the refresh challenge should confirm");

        // Let the original challenge window expire while retaining the newer
        // confirmed grant. This is the state in which replaying the old
        // challenge would incorrectly refresh authorization.
        let wait = initial_challenge_deadline
            .monotonic
            .saturating_duration_since(Instant::now())
            + Duration::from_millis(2);
        tokio::time::sleep(wait).await;
        assert!(initial_challenge_deadline.expired());
        assert!(
            !actor
                .streams
                .get(&open.stream_id)
                .expect("the refreshed stream should remain active")
                .auth
                .deadline
                .expired()
        );
        let before = {
            let stream = actor
                .streams
                .get(&open.stream_id)
                .expect("the refreshed stream should remain active");
            (
                stream.auth.challenge_id.clone(),
                stream.auth.nonce.clone(),
                stream.auth.permission_digest.clone(),
                stream.auth.grant_revision,
                stream.auth.deadline.monotonic,
                stream.auth.deadline.wall,
                stream.auth.operation_deadline.monotonic,
                stream.auth.operation_deadline.wall,
            )
        };

        actor
            .handle_control(ControlMessage::Open(open))
            .await
            .expect("a confirmed OPEN retry should replay OPENED");
        let replay = drain_control_messages(&mut control_receiver);
        assert_eq!(
            replay,
            vec![initial[0].clone()],
            "a confirmed retry must not replay the independent auth challenge"
        );
        assert!(
            !replay
                .iter()
                .any(|message| matches!(message, ControlMessage::AuthorizationChallenge(_)))
        );
        let after = {
            let stream = actor
                .streams
                .get(&1)
                .expect("the refreshed stream should remain active");
            (
                stream.auth.challenge_id.clone(),
                stream.auth.nonce.clone(),
                stream.auth.permission_digest.clone(),
                stream.auth.grant_revision,
                stream.auth.deadline.monotonic,
                stream.auth.deadline.wall,
                stream.auth.operation_deadline.monotonic,
                stream.auth.operation_deadline.wall,
            )
        };
        assert_eq!(after, before, "a retry must not refresh any auth state");
    }

    #[tokio::test]
    async fn duplicate_pending_open_coalesces_without_refreshing_deadlines() {
        let (mut actor, _active_key, _carrier_receiver, control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        fill_control_queue_before_open(&mut actor)
            .await
            .expect("initial OPEN burst should fill the bounded response queue");
        let open = test_open(9);
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("the first OPEN should wait for its atomic response pair");
        let retained_bytes = pending_open_retained_bytes(&open).expect("bounded OPEN estimate");
        assert_eq!(
            actor.pending_open_budget.current(),
            retained_bytes,
            "a deferred OPEN must reserve its parsed representation"
        );
        let before = {
            let pending = actor
                .pending_open
                .as_ref()
                .expect("the first OPEN should be the pending head");
            (
                pending.open.message_id.clone(),
                pending.operation_deadline.monotonic,
                pending.operation_deadline.wall,
                pending
                    .authorization
                    .as_ref()
                    .expect("the pending OPEN should retain its challenge")
                    .challenge_id
                    .clone(),
                pending
                    .authorization
                    .as_ref()
                    .expect("the pending OPEN should retain its challenge")
                    .nonce
                    .clone(),
                pending
                    .authorization
                    .as_ref()
                    .expect("the pending OPEN should retain its challenge")
                    .auth_deadline
                    .monotonic,
                pending
                    .authorization
                    .as_ref()
                    .expect("the pending OPEN should retain its challenge")
                    .auth_deadline
                    .wall,
            )
        };
        assert!(actor.pending_open_queue.is_empty());
        assert_eq!(control_receiver.len(), 15);

        actor
            .handle_control(ControlMessage::Open(open))
            .await
            .expect("an identical pending OPEN should be coalesced");
        assert_eq!(
            actor.pending_open_budget.current(),
            retained_bytes,
            "an idempotent pending retry must not double-charge parsed state"
        );
        assert!(
            actor.pending_open_queue.is_empty(),
            "a duplicate pending OPEN must not consume another FIFO slot"
        );
        let after = {
            let pending = actor
                .pending_open
                .as_ref()
                .expect("the original pending OPEN must remain the head");
            (
                pending.open.message_id.clone(),
                pending.operation_deadline.monotonic,
                pending.operation_deadline.wall,
                pending
                    .authorization
                    .as_ref()
                    .expect("the pending OPEN should retain its challenge")
                    .challenge_id
                    .clone(),
                pending
                    .authorization
                    .as_ref()
                    .expect("the pending OPEN should retain its challenge")
                    .nonce
                    .clone(),
                pending
                    .authorization
                    .as_ref()
                    .expect("the pending OPEN should retain its challenge")
                    .auth_deadline
                    .monotonic,
                pending
                    .authorization
                    .as_ref()
                    .expect("the pending OPEN should retain its challenge")
                    .auth_deadline
                    .wall,
            )
        };
        assert_eq!(
            after, before,
            "coalescing must preserve all original deadlines and IDs"
        );
        assert_eq!(
            control_receiver.len(),
            15,
            "coalescing must not emit a duplicate response"
        );
    }

    #[tokio::test]
    async fn pending_open_budget_releases_after_deferred_pair_admission() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        fill_control_queue_before_open(&mut actor)
            .await
            .expect("initial OPEN burst should fill the bounded response queue");
        let open = test_open(9);
        actor
            .handle_control(ControlMessage::Open(open))
            .await
            .expect("the OPEN should be retained until both response slots fit");
        assert!(actor.pending_open_budget.current() > 0);

        for _ in 0..15 {
            control_receiver
                .try_recv()
                .expect("the existing bounded responses should drain");
        }
        actor
            .flush_pending_open()
            .expect("the deferred atomic pair should admit after the drain");
        assert!(actor.pending_open.is_none());
        assert!(actor.pending_open_queue.is_empty());
        assert_eq!(
            actor.pending_open_budget.current(),
            0,
            "admission must release the parsed OPEN reservation exactly once"
        );
    }

    #[tokio::test]
    async fn pending_open_budget_exhaustion_is_a_typed_rejection() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        fill_control_queue_before_open(&mut actor)
            .await
            .expect("initial OPEN burst should fill the bounded response queue");
        let open = test_open(9);
        let estimate = pending_open_retained_bytes(&open).expect("bounded OPEN estimate");
        Arc::get_mut(&mut actor.pending_open_budget)
            .expect("test actor should own the parsed OPEN budget")
            .maximum = estimate.saturating_sub(1);

        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("parsed-OPEN exhaustion should return a bounded refusal");
        let response = drain_control_messages(&mut control_receiver);
        assert!(matches!(
            response.last(),
            Some(ControlMessage::Rejected(rejected))
                if rejected.reply_to == open.message_id
                    && rejected.code == "RESOURCE_EXHAUSTED"
                    && rejected.reason.contains("parsed OPEN retention")
        ));
        assert!(actor.pending_open.is_none());
        assert!(actor.pending_open_queue.is_empty());
        assert_eq!(
            actor.pending_open_budget.current(),
            0,
            "a typed parsed-OPEN refusal must not leave a reservation behind"
        );
    }

    #[tokio::test]
    async fn changed_open_body_with_reused_message_id_is_a_protocol_error() {
        let (mut actor, _active_key, _carrier_receiver, _control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let first = test_open(1);
        actor
            .handle_control(ControlMessage::Open(first.clone()))
            .await
            .expect("initial OPEN should be admitted");
        let mut changed = test_open(2);
        changed.message_id = first.message_id;
        let error = actor
            .handle_control(ControlMessage::Open(changed))
            .await
            .expect_err("reusing an OPEN message ID with a changed body must fail closed");
        assert!(
            matches!(error, ClientError::Protocol(_)),
            "conflicting OPEN IDs must be typed as protocol errors: {error:?}"
        );
        assert_eq!(
            actor.streams.len(),
            1,
            "conflicting content must not admit another stream"
        );
        assert!(!actor.streams.contains_key(&2));
    }

    #[tokio::test]
    async fn new_open_message_id_reusing_stream_id_is_typed_stream_exists() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let first = test_open(1);
        actor
            .handle_control(ControlMessage::Open(first))
            .await
            .expect("initial OPEN should be admitted");
        let mut duplicate_stream = test_open(2);
        duplicate_stream.message_id = "open-message-new-stream-id-conflict".to_owned();
        duplicate_stream.operation_id = "operation-new-stream-id-conflict".to_owned();
        duplicate_stream.stream_id = 1;
        actor
            .handle_control(ControlMessage::Open(duplicate_stream.clone()))
            .await
            .expect("a new message ID may receive a typed stream conflict");
        let messages = drain_control_messages(&mut control_receiver);
        assert!(matches!(
            messages.last(),
            Some(ControlMessage::Rejected(rejected))
                if rejected.reply_to == duplicate_stream.message_id
                    && rejected.stream_id == duplicate_stream.stream_id
                    && rejected.code == "STREAM_EXISTS"
        ));
        assert_eq!(
            actor.streams.len(),
            1,
            "STREAM_EXISTS must not replace the original stream"
        );
    }

    #[tokio::test]
    async fn stream_forget_purges_matching_pending_open_before_journal_compaction() {
        let (mut actor, active_key, mut carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);

        // Leave one response slot available: the first OPEN needs an atomic
        // two-message pair and therefore becomes the pending head. An
        // independent OPEN and then a second message ID for the first
        // stream/operation are retained behind it.
        for nonce in 0..15 {
            actor
                .handle_control(ControlMessage::Ping(Ping::new(
                    format!("pending-forget-ping-{nonce}"),
                    "session",
                    1,
                    nonce,
                )))
                .await
                .expect("bounded PONG burst should fit the control queue");
        }
        assert_eq!(control_receiver.len(), 15);

        let first = test_open(1);
        actor
            .handle_control(ControlMessage::Open(first.clone()))
            .await
            .expect("the first OPEN should wait for its atomic pair");
        assert!(actor.pending_open.is_some());

        let other = test_open(2);
        actor
            .handle_control(ControlMessage::Open(other.clone()))
            .await
            .expect("an independent OPEN should queue behind the head");
        let mut queued = first.clone();
        queued.message_id = "pending-forget-queued".to_owned();
        actor
            .handle_control(ControlMessage::Open(queued))
            .await
            .expect("the correlated second OPEN should retain FIFO order");
        let tail = test_open(3);
        actor
            .handle_control(ControlMessage::Open(tail.clone()))
            .await
            .expect("a later independent OPEN should retain its FIFO position");
        assert_eq!(actor.pending_open_queue.len(), 3);

        let other_deadline = actor.pending_open_queue[0].operation_deadline;
        // Room for exactly the first OPEN's pair.  One flush answers every
        // queued OPEN the writer has room for (M6-C142), so the independent
        // OPEN becomes the head and waits, with the correlated one behind it.
        control_receiver
            .try_recv()
            .expect("one queued PONG should drain");
        actor
            .flush_pending_open()
            .expect("the first OPEN should admit after the writer makes room");
        assert!(actor.streams.contains_key(&first.stream_id));
        assert_eq!(
            actor
                .pending_open
                .as_ref()
                .map(|open| open.open.message_id.clone()),
            Some(other.message_id.clone())
        );
        assert_eq!(actor.pending_open_queue.len(), 2);

        let (sequence, final_state) = test_owner_forget_sequence(first.stream_id);
        {
            let stream = actor
                .streams
                .get_mut(&first.stream_id)
                .expect("the first OPEN should own the stream");
            stream.sequence = sequence;
            stream.input.transition(InputEvent::Fin);
            stream
                .output
                .transition(OutputEvent::FinSequenced)
                .expect("an open response direction accepts its FIN");
        }
        actor
            .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
                message_id: "pending-forget".to_owned(),
                reply_to: String::new(),
                session_id: "session".to_owned(),
                epoch: 1,
                stream_id: first.stream_id,
                operation_id: first.operation_id.clone(),
                direction: Direction::RelayToConnector,
                final_state,
            })
            .expect("correlated FORGET should queue its carrier barrier");
        assert!(matches!(
            carrier_receiver
                .try_recv()
                .expect("FORGET should queue a carrier barrier"),
            CarrierCommand::Barrier
        ));
        actor
            .handle_barrier_complete(&active_key)
            .expect("the carrier barrier should complete FORGET");
        assert!(!actor.streams.contains_key(&first.stream_id));

        let head = actor
            .pending_open
            .as_ref()
            .expect("the independent OPEN is still the head");
        assert_eq!(head.open.message_id, other.message_id);
        assert_eq!(
            head.operation_deadline.monotonic, other_deadline.monotonic,
            "purging the matching OPEN must not extend the next operation deadline"
        );
        assert_eq!(actor.pending_open_queue.len(), 1);
        assert_eq!(actor.pending_open_queue[0].open.message_id, tail.message_id);

        for _ in 0..2 {
            control_receiver
                .try_recv()
                .expect("a queued response should drain");
        }
        actor
            .flush_pending_open()
            .expect("the next independent OPEN should retain FIFO order");
        assert!(actor.streams.contains_key(&other.stream_id));
        assert_eq!(
            actor
                .pending_open
                .as_ref()
                .map(|open| open.open.message_id.clone()),
            Some(tail.message_id.clone())
        );
        assert!(actor.pending_open_queue.is_empty());
        assert!(!actor.streams.contains_key(&tail.stream_id));
    }

    #[tokio::test]
    async fn stream_forget_releases_pending_open_budget_once() {
        let (mut actor, active_key, mut carrier_receiver, _control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        for nonce in 0..15 {
            actor
                .handle_control(ControlMessage::Ping(Ping::new(
                    format!("pending-budget-forget-ping-{nonce}"),
                    "session",
                    1,
                    nonce,
                )))
                .await
                .expect("bounded PONG burst should fit the control queue");
        }
        let open = test_open(1);
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("the OPEN should retain its parsed state while its pair waits");
        assert!(actor.pending_open_budget.current() > 0);

        let forget = tunnel_protocol::rotation_control::StreamForget {
            message_id: "pending-budget-forget".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id: open.stream_id,
            operation_id: open.operation_id,
            direction: Direction::RelayToConnector,
            final_state: no_stream_forget_state(open.stream_id),
        };
        actor
            .handle_stream_forget(forget.clone())
            .expect("FORGET should authenticate the retained pending OPEN");
        assert!(matches!(
            carrier_receiver
                .try_recv()
                .expect("FORGET should queue a carrier barrier"),
            CarrierCommand::Barrier
        ));
        actor
            .handle_barrier_complete(&active_key)
            .expect("the carrier barrier should complete pending cleanup");
        assert!(actor.pending_open.is_none());
        assert!(actor.pending_open_queue.is_empty());
        assert_eq!(
            actor.pending_open_budget.current(),
            0,
            "pending-only FORGET must release the parsed reservation"
        );

        actor
            .handle_stream_forget(forget)
            .expect("repeated FORGET should remain idempotent");
        assert_eq!(
            actor.pending_open_budget.current(),
            0,
            "repeated FORGET must not release parsed budget twice"
        );
    }

    #[tokio::test]
    async fn rejected_open_reserves_stream_id_for_new_message_ids() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let mut rejected_open = test_open(1);
        rejected_open.service_id = "not-exported".to_owned();
        actor
            .handle_control(ControlMessage::Open(rejected_open.clone()))
            .await
            .expect("the first OPEN should receive a typed rejection");
        let first_response = drain_control_messages(&mut control_receiver);
        assert!(matches!(
            first_response.last(),
            Some(ControlMessage::Rejected(rejected))
                if rejected.code == "EXPORT_DENIED"
                    && rejected.stream_id == rejected_open.stream_id
        ));
        assert!(actor.streams.is_empty());
        assert_eq!(
            actor.pending_open_budget.current(),
            0,
            "an immediate OPEN rejection must release parsed admission state"
        );

        let mut reused = test_open(2);
        reused.stream_id = rejected_open.stream_id;
        reused.message_id = "reused-rejected-stream".to_owned();
        actor
            .handle_control(ControlMessage::Open(reused.clone()))
            .await
            .expect("a reused stream ID should receive a typed conflict");
        let second_response = drain_control_messages(&mut control_receiver);
        assert!(matches!(
            second_response.last(),
            Some(ControlMessage::Rejected(rejected))
                if rejected.code == "STREAM_EXISTS"
                    && rejected.stream_id == reused.stream_id
                    && rejected.reply_to == reused.message_id
        ));
        assert!(
            !actor.streams.contains_key(&reused.stream_id),
            "a rejected OPEN must reserve its stream ID for the session"
        );
    }

    #[tokio::test]
    async fn stream_reservation_uses_first_receive_order_for_pending_opens() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        fill_control_queue_before_open(&mut actor)
            .await
            .expect("the control queue should be full before the OPEN pair");
        let first = test_open(9);
        actor
            .handle_control(ControlMessage::Open(first.clone()))
            .await
            .expect("the first OPEN should retain the pending head");
        let mut second = first.clone();
        second.message_id = "later-same-stream".to_owned();
        actor
            .handle_control(ControlMessage::Open(second.clone()))
            .await
            .expect("the later same-stream OPEN should retain FIFO order");
        assert_eq!(actor.pending_open_queue.len(), 1);

        for _ in 0..15 {
            control_receiver
                .try_recv()
                .expect("the existing control responses should drain");
        }
        actor
            .flush_pending_open()
            .expect("the first received OPEN must be admitted");
        assert!(actor.streams.contains_key(&first.stream_id));

        actor
            .flush_pending_open()
            .expect("the later same-stream OPEN should receive a conflict");
        assert!(actor.streams.contains_key(&first.stream_id));
        let responses = drain_control_messages(&mut control_receiver);
        assert!(matches!(
            responses.last(),
            Some(ControlMessage::Rejected(rejected))
                if rejected.code == "STREAM_EXISTS"
                    && rejected.reply_to == second.message_id
        ));
    }

    #[tokio::test]
    async fn cancelled_pending_open_reserves_stream_id_for_new_message_ids() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        fill_control_queue_before_open(&mut actor)
            .await
            .expect("the control queue should be full before the OPEN pair");
        let cancelled = test_open(9);
        actor
            .handle_control(ControlMessage::Open(cancelled.clone()))
            .await
            .expect("the OPEN should retain a pending journal entry");
        actor
            .handle_control(ControlMessage::Cancel(Cancel::new(
                "cancel-stream-reservation",
                "session",
                1,
                cancelled.stream_id,
                cancelled.operation_id.clone(),
            )))
            .await
            .expect("CANCEL should compact the pending OPEN");
        assert!(actor.pending_open.is_none());

        let mut reused = test_open(10);
        reused.stream_id = cancelled.stream_id;
        reused.message_id = "reused-cancelled-stream".to_owned();
        actor
            .handle_control(ControlMessage::Open(reused.clone()))
            .await
            .expect("the reused stream should retain a bounded pending response");
        for _ in 0..15 {
            control_receiver
                .try_recv()
                .expect("the existing control responses should drain");
        }
        actor
            .flush_pending_open()
            .expect("the cancelled reservation should produce a typed conflict");
        assert!(!actor.streams.contains_key(&reused.stream_id));
        let responses = drain_control_messages(&mut control_receiver);
        assert!(matches!(
            responses.last(),
            Some(ControlMessage::Rejected(rejected))
                if rejected.code == "STREAM_EXISTS"
                    && rejected.reply_to == reused.message_id
        ));
    }

    #[tokio::test]
    async fn stream_forget_prioritizes_active_operation_over_rejected_entries() {
        let (mut actor, active_key, mut carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let first = test_open(1);
        actor
            .handle_control(ControlMessage::Open(first.clone()))
            .await
            .expect("initial OPEN should be admitted");
        let mut rejected = test_open(2);
        rejected.message_id = "open-message-0-rejected".to_owned();
        rejected.operation_id = "operation-rejected".to_owned();
        rejected.stream_id = first.stream_id;
        actor
            .handle_control(ControlMessage::Open(rejected.clone()))
            .await
            .expect("a reused stream ID should receive a journaled rejection");
        let responses = drain_control_messages(&mut control_receiver);
        assert!(responses.iter().any(|message| matches!(
            message,
            ControlMessage::Rejected(rejected_response)
                if rejected_response.reply_to == rejected.message_id
                    && rejected_response.code == "STREAM_EXISTS"
        )));
        let used_before_forget = actor.open_journal.used_bytes();

        let (sequence, final_state) = test_owner_forget_sequence(first.stream_id);
        {
            let stream = actor
                .streams
                .get_mut(&first.stream_id)
                .expect("the original stream should remain active");
            stream.sequence = sequence;
            stream.input.transition(InputEvent::Fin);
            stream
                .output
                .transition(OutputEvent::FinSequenced)
                .expect("an open response direction accepts its FIN");
        }
        let original_forget = tunnel_protocol::rotation_control::StreamForget {
            message_id: "forget-original-operation".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id: first.stream_id,
            operation_id: first.operation_id.clone(),
            direction: Direction::RelayToConnector,
            final_state,
        };
        actor
            .handle_stream_forget(original_forget)
            .expect("the active stream operation must win over an earlier rejection");
        assert!(matches!(
            carrier_receiver
                .try_recv()
                .expect("active FORGET barrier should queue"),
            CarrierCommand::Barrier
        ));
        actor
            .handle_barrier_complete(&active_key)
            .expect("active stream FORGET barrier should complete");
        let used_after_original = actor.open_journal.used_bytes();
        assert!(used_after_original < used_before_forget);
        assert!(actor.streams.is_empty());

        // The rejected entry has no M2Stream, but its exact operation remains
        // independently forgettable even after the stream-ID watermark moves.
        let rejected_forget = tunnel_protocol::rotation_control::StreamForget {
            message_id: "forget-rejected-operation".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id: rejected.stream_id,
            operation_id: rejected.operation_id,
            direction: Direction::RelayToConnector,
            final_state: no_stream_forget_state(rejected.stream_id),
        };
        actor
            .handle_stream_forget(rejected_forget)
            .expect("the rejected operation should retain its own cleanup identity");
        assert!(matches!(
            carrier_receiver
                .try_recv()
                .expect("rejected FORGET barrier should queue after watermark"),
            CarrierCommand::Barrier
        ));
        actor
            .handle_barrier_complete(&active_key)
            .expect("rejected FORGET barrier should compact its own journal entry");
        assert!(
            actor.open_journal.used_bytes() < used_after_original,
            "compacting the rejected entry must release only its own response charge"
        );
        assert!(
            actor
                .open_journal
                .retained_operation_matches(first.stream_id, "operation-rejected")
                .is_none()
        );
    }

    /// Drive one admitted stream through its owner-ordered reclamation and
    /// return the responses the connector queued for it.
    async fn open_forget_cycle(
        actor: &mut M2Actor,
        active_key: &CarrierKey,
        carrier_receiver: &mut mpsc::Receiver<CarrierCommand>,
        control_receiver: &mut mpsc::Receiver<crate::QueuedMessage>,
        stream_id: u64,
    ) -> (Vec<ControlMessage>, usize) {
        let open = test_open(stream_id);
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("a sequential OPEN should be handled");
        let responses = drain_control_messages(control_receiver);
        let entries_while_live = actor.open_journal.entry_count();
        if !actor.streams.contains_key(&stream_id) {
            return (responses, entries_while_live);
        }
        let (sequence, final_state) = test_owner_forget_sequence(stream_id);
        {
            let stream = actor
                .streams
                .get_mut(&stream_id)
                .expect("admitted OPEN should have a stream");
            stream.sequence = sequence;
            stream.input.transition(InputEvent::Fin);
            stream
                .output
                .transition(OutputEvent::FinSequenced)
                .expect("an open response direction accepts its FIN");
        }
        actor
            .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
                message_id: format!("forget-{stream_id}"),
                reply_to: String::new(),
                session_id: "session".to_owned(),
                epoch: 1,
                stream_id,
                operation_id: open.operation_id.clone(),
                direction: Direction::RelayToConnector,
                final_state,
            })
            .expect("authenticated FORGET should queue its carrier barrier");
        while carrier_receiver.try_recv().is_ok() {}
        actor
            .handle_barrier_complete(active_key)
            .expect("carrier barrier should complete FORGET");
        (responses, entries_while_live)
    }

    /// The relay's unary echo window: `wire::MAX_ECHO_WINDOW_BYTES`, the
    /// 64 KiB body bound plus the 256-byte canary.  Restated because the
    /// relay crate is not a dependency of the connector.
    const UNARY_ECHO_WINDOW: u64 = 64 * 1024 + 256;

    /// The owner evidence the relay (task row M7-C92) derives for a completed
    /// unary echo: its fixed DATA(1)+FIN(2) exchange, fully acknowledged.
    fn unary_echo_owner_forget_state(stream_id: u64, body_len: u64) -> ResumeDirectionState {
        let snapshot = DirectionSnapshot {
            last_emitted: 2,
            peer_acked: 2,
            recv_contiguous: 0,
            delivered_contiguous: 0,
            send_credit: UNARY_ECHO_WINDOW,
            sent_bytes: body_len,
            receive_credit: UNARY_ECHO_WINDOW,
            received_bytes: 0,
            send_terminal: Some(tunnel_protocol::sequence::Terminal::Fin),
            send_terminal_sequence: Some(2),
            receive_terminal: None,
            receive_terminal_sequence: None,
            replay_floor: None,
            replay_bytes: 0,
            reorder_frames: 0,
            reorder_bytes: 0,
        };
        ResumeDirectionState::from_sequence_snapshot(stream_id, &snapshot)
            .expect("unary echo owner evidence is a valid resume state")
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

    /// M7-C92: the owner's STREAM_FORGET for a completed unary echo is what
    /// releases its OPEN journal entry, and the idempotency guarantee the
    /// journal exists for still holds on both sides of it.  Before the
    /// FORGET a replayed OPEN is deduplicated without a second dispatch;
    /// after it the replay is past the OPEN retry horizon and is refused
    /// `STREAM_EXISTS`, again without a second dispatch, whatever carrier or
    /// rotation it arrives after.  The FORGET carries exactly the evidence
    /// the relay derives, so this also proves the connector accepts it.
    #[tokio::test]
    async fn forgotten_unary_echo_open_replay_is_refused_without_second_dispatch() {
        let (mut actor, active_key, mut carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let stream_id = 1;
        let body = b"unary-echo-body".to_vec();
        let open = Open::new(
            "unary-open-message",
            "session",
            1,
            stream_id,
            "unary-operation",
            "echo",
            "echo",
            UNARY_ECHO_WINDOW,
            UNARY_ECHO_WINDOW,
        );
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("the unary echo OPEN is admitted");
        let challenge = drain_control_messages(&mut control_receiver)
            .into_iter()
            .find_map(|message| match message {
                ControlMessage::AuthorizationChallenge(challenge) => Some(challenge),
                _ => None,
            })
            .expect("the OPEN is challenged");
        actor
            .handle_authorization_confirmed(AuthorizationConfirmed::new(
                "unary-confirmation",
                challenge.message_id.clone(),
                "session",
                1,
                stream_id,
                challenge.challenge_id.clone(),
                challenge.nonce.clone(),
                challenge.permission_digest.clone(),
                challenge.grant_revision,
                5_000,
            ))
            .await
            .expect("the challenge confirms");
        actor
            .handle_frame(
                active_key.clone(),
                Frame::data(1, 1, stream_id, 1, 0, body.clone()),
            )
            .await
            .expect("the relay's DATA is accepted");
        actor
            .handle_frame(active_key.clone(), Frame::fin(1, 1, stream_id, 2, 0))
            .await
            .expect("the relay's FIN is accepted");
        actor
            .flush_pending_outputs()
            .await
            .expect("the echo response flushes");
        actor
            .flush_pending_carrier_controls()
            .expect("the ACK feedback flushes");
        let frames = drain_carrier_frames(&mut carrier_receiver);
        let dispatches = |frames: &[Frame]| {
            frames
                .iter()
                .filter(|frame| frame.kind == FrameKind::Data && frame.stream_id == stream_id)
                .count()
        };
        assert!(dispatches(&frames) > 0, "the echo is dispatched once");
        let response_fin = frames
            .iter()
            .find(|frame| frame.kind == FrameKind::Fin && frame.stream_id == stream_id)
            .map(|frame| frame.sequence)
            .expect("the connector finishes its response");
        assert!(
            frames
                .iter()
                .filter(|frame| frame.stream_id == stream_id)
                .any(|frame| frame.ack == 2),
            "the connector acknowledges the relay's FIN, which the owner's proof requires"
        );
        actor
            .handle_frame(
                active_key.clone(),
                Frame::ack(1, 1, stream_id, response_fin),
            )
            .await
            .expect("the relay acknowledges the connector's FIN");

        // Inside the retention window a replay is deduplicated: the retained
        // OPENED is replayed and nothing is dispatched again.
        drain_control_messages(&mut control_receiver);
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("a retained replay is answered from the journal");
        let replayed = drain_control_messages(&mut control_receiver);
        assert!(
            replayed.iter().any(|message| matches!(
                message,
                ControlMessage::Opened(opened) if opened.reply_to == open.message_id
            )),
            "the retained reply is replayed: {replayed:?}"
        );
        assert_eq!(dispatches(&drain_carrier_frames(&mut carrier_receiver)), 0);

        actor
            .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
                message_id: "unary-forget".to_owned(),
                reply_to: String::new(),
                session_id: "session".to_owned(),
                epoch: 1,
                stream_id,
                operation_id: open.operation_id.clone(),
                direction: Direction::RelayToConnector,
                final_state: unary_echo_owner_forget_state(stream_id, body.len() as u64),
            })
            .expect("the connector accepts the relay's unary evidence");
        while carrier_receiver.try_recv().is_ok() {}
        actor
            .handle_barrier_complete(&active_key)
            .expect("the FORGET barrier completes");
        assert!(!actor.streams.contains_key(&stream_id));
        assert_eq!(
            actor.open_journal.entry_count(),
            0,
            "the FORGET releases the unary echo's journal entry"
        );

        // Past the horizon the same OPEN is refused, not dispatched again.
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("a post-horizon replay is a typed refusal");
        assert!(matches!(
            drain_control_messages(&mut control_receiver).last(),
            Some(ControlMessage::Rejected(rejected))
                if rejected.code == "STREAM_EXISTS" && rejected.reply_to == open.message_id
        ));
        assert!(!actor.streams.contains_key(&stream_id));
        assert_eq!(dispatches(&drain_carrier_frames(&mut carrier_receiver)), 0);
        assert_eq!(
            actor.open_journal.entry_count(),
            0,
            "the refusal is not journaled"
        );
    }

    /// M7-C82: a long-lived session serves an unbounded number of sequential
    /// streams.  Before the OPEN retry horizon this died at the 128th stream:
    /// the journal refused admission and the owner's next STREAM_FORGET for
    /// that unjournaled stream failed the session.
    #[tokio::test]
    async fn sequential_open_forget_cycles_keep_the_open_journal_bounded() {
        let (mut actor, active_key, mut carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let cycles = 4 * M2_OPEN_JOURNAL_MAX_ENTRIES as u64;
        let mut peak_entries = 0;
        for stream_id in 1..=cycles {
            let (responses, entries_while_live) = open_forget_cycle(
                &mut actor,
                &active_key,
                &mut carrier_receiver,
                &mut control_receiver,
                stream_id,
            )
            .await;
            assert!(
                responses.iter().all(|message| !matches!(
                    message,
                    ControlMessage::Rejected(rejected) if rejected.stream_id == stream_id
                )),
                "stream {stream_id} must be admitted, not refused"
            );
            peak_entries = peak_entries.max(entries_while_live);
            assert!(actor.streams.is_empty());
        }
        assert_eq!(
            peak_entries, 1,
            "a sequential session retains one entry at a time"
        );
        assert_eq!(actor.open_journal.entry_count(), 0);
        assert_eq!(actor.open_journal.used_bytes(), 0);
        assert_eq!(actor.retired_streams.retired_count(), cycles);
        assert_eq!(
            actor.retired_streams.len(),
            1,
            "contiguous reclamation coalesces into one retained range"
        );
        assert_eq!(actor.retired_streams.coalesced_gaps, 0);
    }

    /// The refusal path keeps its meaning for genuinely concurrent work, and
    /// the owner's later STREAM_FORGET for a stream refused before it could
    /// be journaled is benign rather than session-fatal.
    #[tokio::test]
    async fn concurrent_live_entries_still_exhaust_and_their_forget_is_benign() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        for stream_id in 1..=(M2_OPEN_JOURNAL_MAX_ENTRIES as u64) {
            let open = test_open(stream_id);
            let canonical = encode_control(&ControlMessage::Open(open.clone()))
                .expect("test OPEN should encode");
            assert!(matches!(
                actor.open_journal.observe(
                    &open.message_id,
                    &canonical,
                    open.stream_id,
                    &open.operation_id,
                ),
                Ok(OpenJournalObservation::New)
            ));
        }
        let refused = test_open(M2_OPEN_JOURNAL_MAX_ENTRIES as u64 + 1);
        actor
            .handle_control(ControlMessage::Open(refused.clone()))
            .await
            .expect("real exhaustion is a typed refusal, not a session failure");
        assert!(matches!(
            drain_control_messages(&mut control_receiver).last(),
            Some(ControlMessage::Rejected(rejected))
                if rejected.code == "RESOURCE_EXHAUSTED"
                    && rejected.stream_id == refused.stream_id
        ));
        assert!(!actor.streams.contains_key(&refused.stream_id));

        actor
            .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
                message_id: "forget-refused".to_owned(),
                reply_to: String::new(),
                session_id: "session".to_owned(),
                epoch: 1,
                stream_id: refused.stream_id,
                operation_id: refused.operation_id.clone(),
                direction: Direction::RelayToConnector,
                final_state: no_stream_forget_state(refused.stream_id),
            })
            .expect("forgetting a stream refused before journaling must be benign");
        assert!(actor.pending_forgets.is_empty());
    }

    #[test]
    fn retired_stream_ids_track_membership_exactly_and_stay_bounded() {
        let mut retired = RetiredStreamIds::default();
        let mut reference = BTreeSet::new();
        // Reclamation order follows completion, not allocation, so IDs arrive
        // out of order inside a bounded window of concurrently live streams.
        // Insert a deterministic permutation of each 64-ID window, repeating
        // some IDs, and check exact membership throughout.
        let mut state = 0x2545_F491_4F6C_DD1D_u64;
        let mut ids = Vec::new();
        for window in 0..64_u64 {
            let mut block = (1..=64_u64).map(|id| window * 64 + id).collect::<Vec<_>>();
            for index in (1..block.len()).rev() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                block.swap(index, (state % (index as u64 + 1)) as usize);
            }
            ids.extend(block.iter().copied());
            ids.extend(block.iter().take(3).copied());
        }
        for id in ids {
            retired.insert(id);
            reference.insert(id);
            assert!(retired.contains(id));
            assert!(retired.len() <= M2_RETIRED_STREAM_RANGES);
        }
        assert_eq!(retired.coalesced_gaps, 0);
        assert_eq!(retired.retired_count(), reference.len() as u64);
        for candidate in 1..9_000_u64 {
            assert_eq!(
                retired.contains(candidate),
                reference.contains(&candidate),
                "retired membership must be exact for {candidate}"
            );
        }
    }

    #[test]
    fn retired_stream_ids_coalesce_the_lowest_gap_instead_of_growing() {
        let mut retired = RetiredStreamIds::default();
        for index in 0..=(M2_RETIRED_STREAM_RANGES as u64) {
            // Every other ID, so each insert opens a fresh range.
            retired.insert(index * 2 + 1);
        }
        assert_eq!(retired.len(), M2_RETIRED_STREAM_RANGES);
        assert_eq!(retired.coalesced_gaps, 1);
        // Coalescing can only make the record more permissive about an ID it
        // never saw; it never admits one.
        assert!(retired.contains(2));
        assert!(retired.contains(1));
        assert!(retired.contains(3));
        assert!(!retired.contains(M2_RETIRED_STREAM_RANGES as u64 * 2 + 4));
    }

    #[tokio::test]
    async fn stream_forget_releases_open_journal_and_refuses_retries_past_the_horizon() {
        let (mut actor, active_key, mut carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let open = test_open(1);
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("initial OPEN should be admitted");
        let initial = drain_control_messages(&mut control_receiver);
        // Before the horizon a retry is still deduplicated: the retained
        // reply is replayed exactly and no second stream is admitted.
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("a retry for a live entry should replay its retained reply");
        let replayed = drain_control_messages(&mut control_receiver);
        assert_eq!(replayed.len(), 1);
        assert!(matches!(
            (initial.first(), replayed.first()),
            (Some(ControlMessage::Opened(first)), Some(ControlMessage::Opened(replay)))
                if first == replay
        ));
        assert_eq!(actor.streams.len(), 1);
        let used_before_forget = actor.open_journal.used_bytes();
        let (sequence, final_state) = test_owner_forget_sequence(open.stream_id);
        {
            let stream = actor
                .streams
                .get_mut(&open.stream_id)
                .expect("admitted OPEN should have a stream");
            stream.sequence = sequence;
            stream.input.transition(InputEvent::Fin);
            stream
                .output
                .transition(OutputEvent::FinSequenced)
                .expect("an open response direction accepts its FIN");
        }
        let forget = tunnel_protocol::rotation_control::StreamForget {
            message_id: "open-journal-forget".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id: open.stream_id,
            operation_id: open.operation_id.clone(),
            direction: Direction::RelayToConnector,
            final_state,
        };
        actor
            .handle_stream_forget(forget)
            .expect("authenticated FORGET should queue its carrier barrier");
        assert!(actor.streams.contains_key(&open.stream_id));
        assert!(matches!(
            carrier_receiver
                .try_recv()
                .expect("FORGET should queue a barrier"),
            CarrierCommand::Barrier
        ));
        actor
            .handle_barrier_complete(&active_key)
            .expect("carrier barrier should complete FORGET");
        assert!(!actor.streams.contains_key(&open.stream_id));
        // Past the OPEN retry horizon the whole entry is released, not just
        // its cached response, so a long-lived session's journal is bounded
        // by what it still holds.
        assert_eq!(actor.open_journal.used_bytes(), 0);
        assert!(used_before_forget > 0);
        assert_eq!(actor.open_journal.entry_count(), 0);
        assert!(actor.retired_streams.contains(open.stream_id));

        // The owner can never legitimately retry this message ID again. The
        // retired stream ID, not the released entry, refuses it, so the retry
        // is never dispatched a second time and no result is fabricated.
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("a retry past the horizon should receive a typed refusal");
        let stale = drain_control_messages(&mut control_receiver);
        assert!(matches!(
            stale.last(),
            Some(ControlMessage::Rejected(rejected))
                if rejected.code == "STREAM_EXISTS"
                    && rejected.reply_to == open.message_id
        ));
        assert!(actor.streams.is_empty());
        // The refusal is not journaled.  Journaling it would retain a fresh
        // entry for a stream the owner has already forgotten and will never
        // forget again, so a rule-violating owner could leak one entry per
        // refusal until the session wedged at RESOURCE_EXHAUSTED.
        assert_eq!(actor.open_journal.entry_count(), 0);
        assert_eq!(actor.open_journal.used_bytes(), 0);

        // The connector can no longer tell that retry apart from a reused
        // message ID carrying different contents.  Both are refused before
        // admission rather than dispatched; the owner must not reuse a
        // message ID within a session.
        let mut changed = open.clone();
        changed.message_id = "open-journal-reused-id".to_owned();
        changed.operation_id = "open-journal-changed".to_owned();
        actor
            .handle_control(ControlMessage::Open(changed.clone()))
            .await
            .expect("a forgotten stream ID must be refused, never resurrected");
        let resurrected = drain_control_messages(&mut control_receiver);
        assert!(matches!(
            resurrected.last(),
            Some(ControlMessage::Rejected(rejected))
                if rejected.code == "STREAM_EXISTS"
                    && rejected.reply_to == changed.message_id
        ));
        assert!(actor.streams.is_empty());
        assert_eq!(actor.open_journal.entry_count(), 0);
        assert_eq!(actor.open_journal.used_bytes(), 0);
    }

    /// A refusal past the horizon must not be able to fill the journal, even
    /// from an owner that breaks the rule and retries forever.
    #[tokio::test]
    async fn repeated_post_horizon_retries_cannot_fill_the_open_journal() {
        let (mut actor, active_key, mut carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let (_responses, _entries) = open_forget_cycle(
            &mut actor,
            &active_key,
            &mut carrier_receiver,
            &mut control_receiver,
            1,
        )
        .await;
        for index in 0..(4 * M2_OPEN_JOURNAL_MAX_ENTRIES) {
            let mut retry = test_open(1);
            retry.message_id = format!("post-horizon-{index}");
            actor
                .handle_control(ControlMessage::Open(retry.clone()))
                .await
                .expect("a post-horizon retry is refused, never a session failure");
            assert!(matches!(
                drain_control_messages(&mut control_receiver).last(),
                Some(ControlMessage::Rejected(rejected))
                    if rejected.code == "STREAM_EXISTS" && rejected.reply_to == retry.message_id
            ));
            assert_eq!(actor.open_journal.entry_count(), 0);
        }
        assert_eq!(actor.open_journal.used_bytes(), 0);
        // A fresh stream ID is still admitted afterwards.
        let (responses, _entries) = open_forget_cycle(
            &mut actor,
            &active_key,
            &mut carrier_receiver,
            &mut control_receiver,
            2,
        )
        .await;
        assert!(responses.iter().all(|message| !matches!(
            message,
            ControlMessage::Rejected(rejected) if rejected.stream_id == 2
        )));
    }

    #[test]
    fn stream_forget_for_a_retired_stream_still_authenticates_its_context() {
        let (mut actor, _key, mut carrier_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        actor.forgotten_stream_through = 4;
        actor.retired_streams.insert(4);
        let benign = tunnel_protocol::rotation_control::StreamForget {
            message_id: "retired-forget".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id: 4,
            operation_id: "operation-4".to_owned(),
            direction: Direction::RelayToConnector,
            final_state: no_stream_forget_state(4),
        };
        actor
            .handle_stream_forget(benign.clone())
            .expect("a retired stream ID in this session is benign");
        // An ID the owner allocated but never named in an OPEN sits below the
        // watermark and is benign for the same reason.
        let mut never_seen = benign.clone();
        never_seen.stream_id = 3;
        never_seen.final_state = no_stream_forget_state(3);
        actor
            .handle_stream_forget(never_seen)
            .expect("an ID below the watermark was allocated by this owner");
        // Benignity is decided only after the message authenticates.
        let mut stale_epoch = benign.clone();
        stale_epoch.epoch = 2;
        assert!(matches!(
            actor
                .handle_stream_forget(stale_epoch)
                .expect_err("a stale epoch must not be accepted for a retired ID"),
            ClientError::Protocol(message) if message == "STREAM_FORGET context mismatch"
        ));
        let mut other_session = benign;
        other_session.session_id = "other-session".to_owned();
        assert!(matches!(
            actor
                .handle_stream_forget(other_session)
                .expect_err("another session's message must not be accepted"),
            ClientError::Protocol(message) if message == "STREAM_FORGET context mismatch"
        ));
        assert!(carrier_receiver.try_recv().is_err());
    }

    #[test]
    fn stream_forget_unknown_future_id_is_rejected_without_watermark_advance() {
        let (mut actor, _key, mut carrier_receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let error = actor
            .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
                message_id: "unknown-future-forget".to_owned(),
                reply_to: String::new(),
                session_id: "session".to_owned(),
                epoch: 1,
                stream_id: 1,
                operation_id: "unknown-operation".to_owned(),
                direction: Direction::RelayToConnector,
                final_state: no_stream_forget_state(1),
            })
            .expect_err("unknown future stream IDs must not create tombstones");
        assert!(matches!(error, ClientError::Protocol(_)));
        assert!(actor.pending_forgets.is_empty());
        assert_eq!(actor.forgotten_stream_through, 0);
        assert!(carrier_receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn rejected_open_stream_forget_releases_journal_response_once() {
        let (mut actor, active_key, mut carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let mut rejected_open = test_open(1);
        rejected_open.service_id = "not-exported".to_owned();
        actor
            .handle_control(ControlMessage::Open(rejected_open.clone()))
            .await
            .expect("a locally denied OPEN should emit a typed rejection");
        // Exercise the stale stream-ID fence as well: a retained REJECTED
        // entry still needs its authenticated FORGET to reach reclamation
        // even when the watermark and the retired-stream record would
        // otherwise make a message for this ID benign.
        actor.forgotten_stream_through = rejected_open.stream_id;
        actor.retired_streams.insert(rejected_open.stream_id);
        let rejection = drain_control_messages(&mut control_receiver);
        assert!(matches!(
            rejection.last(),
            Some(ControlMessage::Rejected(rejected))
                if rejected.code == "EXPORT_DENIED"
                    && rejected.stream_id == rejected_open.stream_id
                    && rejected.operation_id == rejected_open.operation_id
        ));
        assert!(actor.streams.is_empty());
        let used_before_forget = actor.open_journal.used_bytes();
        assert!(used_before_forget > 0);

        let forget = tunnel_protocol::rotation_control::StreamForget {
            message_id: "rejected-open-forget".to_owned(),
            reply_to: String::new(),
            session_id: "session".to_owned(),
            epoch: 1,
            stream_id: rejected_open.stream_id,
            operation_id: rejected_open.operation_id.clone(),
            direction: Direction::RelayToConnector,
            final_state: no_stream_forget_state(rejected_open.stream_id),
        };
        let mut wrong_forget = forget.clone();
        wrong_forget.operation_id = "wrong-rejected-operation".to_owned();
        let error = actor
            .handle_stream_forget(wrong_forget)
            .expect_err("wrong operation identity must not release a rejected OPEN");
        assert!(matches!(error, ClientError::Protocol(_)));
        assert!(carrier_receiver.try_recv().is_err());
        assert_eq!(actor.open_journal.used_bytes(), used_before_forget);

        actor
            .handle_stream_forget(forget.clone())
            .expect("STREAM_FORGET should authenticate the retained rejection");
        assert!(matches!(
            carrier_receiver
                .try_recv()
                .expect("forget barrier should be queued"),
            CarrierCommand::Barrier
        ));
        actor
            .handle_barrier_complete(&active_key)
            .expect("forget barrier should compact the rejected journal entry");
        assert!(actor.streams.is_empty());
        let used_after_forget = actor.open_journal.used_bytes();
        assert!(
            used_after_forget < used_before_forget,
            "STREAM_FORGET must release a rejected OPEN response even without an M2Stream"
        );

        actor
            .handle_stream_forget(forget)
            .expect("repeated STREAM_FORGET should be idempotent");
        assert_eq!(
            actor.open_journal.used_bytes(),
            used_after_forget,
            "repeated cleanup must not release the retained journal charge twice"
        );
    }

    #[tokio::test]
    async fn open_journal_response_capacity_is_terminal_not_pending() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let open = test_open(1);
        let canonical =
            encode_control(&ControlMessage::Open(open.clone())).expect("test OPEN should encode");
        let entry_bytes = M2_OPEN_JOURNAL_ENTRY_OVERHEAD
            + open.message_id.len()
            + canonical.len()
            + open.operation_id.len();
        // Let the request fingerprint fit, but leave less than one immutable
        // OPENED response. This must be a typed terminal retention result,
        // rather than an endlessly retried pending OPEN.
        actor.open_journal.max_bytes = entry_bytes + 1;
        let error = actor
            .handle_control(ControlMessage::Open(open))
            .await
            .expect_err("permanent OPEN retention exhaustion must fail closed");
        assert!(matches!(error, ClientError::OpenRetentionFull));
        assert!(actor.pending_open.is_none());
        assert!(actor.pending_open_queue.is_empty());
        assert!(actor.streams.is_empty());
        assert_eq!(actor.open_journal.active_entries, 0);
        assert_eq!(actor.open_journal.tombstones, 1);
        assert!(control_receiver.try_recv().is_err());
    }

    #[tokio::test]
    async fn full_open_tombstone_budget_rejects_new_ids_but_replays_known_open() {
        let (mut actor, _active_key, _carrier_receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let known = test_open(1);
        actor
            .handle_control(ControlMessage::Open(known.clone()))
            .await
            .expect("known OPEN should be admitted");
        let original = drain_control_messages(&mut control_receiver);
        assert_eq!(original.len(), 2);
        for index in 0..(M2_OPEN_JOURNAL_MAX_ENTRIES - 1) {
            let message_id = format!("open-tombstone-{index}");
            let canonical = format!("canonical-{index}");
            assert!(matches!(
                actor.open_journal.observe(
                    &message_id,
                    canonical.as_bytes(),
                    index as u64 + 1,
                    &format!("operation-old-{index}"),
                ),
                Ok(OpenJournalObservation::New)
            ));
            actor
                .open_journal
                .compact(&message_id)
                .expect("bounded tombstone slot should compact");
        }
        let mut unknown = test_open(2);
        unknown.message_id = "open-after-tombstone-cap".to_owned();
        actor
            .handle_control(ControlMessage::Open(unknown))
            .await
            .expect("new IDs should receive bounded RESOURCE_EXHAUSTED refusal");
        let refusal = drain_control_messages(&mut control_receiver);
        assert!(matches!(
            refusal.last(),
            Some(ControlMessage::Rejected(rejected))
                if rejected.code == "RESOURCE_EXHAUSTED"
                    && rejected.reason.contains("fresh session")
        ));

        actor
            .handle_control(ControlMessage::Open(known))
            .await
            .expect("known retry must remain available when new IDs are refused");
        let replay = drain_control_messages(&mut control_receiver);
        assert_eq!(
            replay,
            vec![original[0].clone()],
            "known OPEN must replay its immutable OPENED response without refreshing auth"
        );
        assert_eq!(actor.streams.len(), 1);
    }

    #[test]
    fn open_journal_reserves_slots_for_active_forget_tombstones() {
        let mut journal = OpenJournal::new(16, MAX_JOURNAL_BYTES);
        for index in 0..(M2_OPEN_JOURNAL_MAX_ENTRIES - 16) {
            let message_id = format!("open-old-tombstone-{index}");
            let canonical = format!("old-canonical-{index}");
            assert!(matches!(
                journal.observe(
                    &message_id,
                    canonical.as_bytes(),
                    index as u64 + 1,
                    &format!("operation-old-{index}"),
                ),
                Ok(OpenJournalObservation::New)
            ));
            journal
                .compact(&message_id)
                .expect("reserved tombstone slot should compact");
        }

        let response = ControlMessage::Ping(Ping::new("open-journal-response", "session", 1, 1));
        let response =
            M2Actor::encode_control_message(&response).expect("test response should encode");
        let response_bytes = crate::message_size(&response) + M2_OPEN_JOURNAL_RESPONSE_OVERHEAD;
        let mut active_ids = Vec::new();
        for index in 0..16 {
            let message_id = format!("open-active-{index}");
            let canonical = format!("active-canonical-{index}");
            assert!(matches!(
                journal.observe(
                    &message_id,
                    canonical.as_bytes(),
                    index as u64 + 1,
                    &format!("operation-active-{index}"),
                ),
                Ok(OpenJournalObservation::New)
            ));
            journal
                .complete(
                    &message_id,
                    vec![response.clone()],
                    vec![None],
                    response_bytes,
                )
                .expect("active response should fit its reserved slot");
            active_ids.push(message_id);
        }
        assert_eq!(journal.entries.len(), M2_OPEN_JOURNAL_MAX_ENTRIES);
        assert_eq!(journal.active_entries, 16);
        let before_forget = journal.used_bytes();
        for message_id in &active_ids {
            journal
                .compact(message_id)
                .expect("every active stream must retain a forget tombstone slot");
        }
        let after_forget = journal.used_bytes();
        assert!(after_forget < before_forget);
        assert_eq!(journal.active_entries, 0);
        assert_eq!(journal.tombstones, M2_OPEN_JOURNAL_MAX_ENTRIES);
        for message_id in &active_ids {
            journal
                .compact(message_id)
                .expect("duplicate cleanup must be idempotent");
        }
        assert_eq!(journal.used_bytes(), after_forget);
    }

    const TEST_SETUP_TIMEOUT: Duration = Duration::from_secs(2);
    const TEST_ASSERT_TIMEOUT: Duration = Duration::from_millis(750);
    const TEST_ACTOR_CLEANUP_TIMEOUT: Duration = Duration::from_secs(2);

    async fn test_websocket_pair() -> Result<(ClientWebSocket, WebSocketStream<TcpStream>), String>
    {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|error| format!("test websocket listener should bind: {error}"))?;
        let address = listener
            .local_addr()
            .map_err(|error| format!("test websocket listener should have an address: {error}"))?;
        let result = timeout(TEST_SETUP_TIMEOUT, async {
            let client = async {
                connect_async(format!("ws://{address}"))
                    .await
                    .map_err(|error| format!("test websocket client handshake failed: {error}"))
            };
            let server = async {
                let (socket, _) = listener
                    .accept()
                    .await
                    .map_err(|error| format!("test websocket listener accept failed: {error}"))?;
                accept_async(socket)
                    .await
                    .map_err(|error| format!("test websocket server handshake failed: {error}"))
            };
            tokio::try_join!(client, server)
        })
        .await
        .map_err(|_| "test websocket setup exceeded its bounded deadline".to_owned())??;
        Ok((result.0.0, result.1))
    }

    fn runtime_welcome() -> tunnel_protocol::Welcome {
        let mut welcome = tunnel_protocol::Welcome::new(
            "welcome",
            "hello",
            "session",
            1,
            1,
            "connection",
            "ticket",
            "reconnect",
        );
        welcome.supported_features = vec![M2_FEATURE.to_owned()];
        welcome
    }

    fn websocket_control(message: &ControlMessage) -> Message {
        Message::Text(
            String::from_utf8(encode_control(message).expect("test control should encode"))
                .expect("test control should be UTF-8")
                .into(),
        )
    }

    struct ControlWriterGateGuard(Arc<test_hooks::ControlWriterGate>);

    impl Drop for ControlWriterGateGuard {
        fn drop(&mut self) {
            self.0.release.notify_waiters();
        }
    }

    /// Task row M6-C158.  A carrier writer that exits on the session's
    /// cancellation can leave the Close that `close_carrier` queued stranded
    /// behind its dropped receiver (a send that reserved its slot before the
    /// drop and stored its value after the drain), so the Close is never
    /// answered.  This forces the same state deterministically: the writer
    /// task parks its receiver elsewhere, unread, and finishes.  The close
    /// must end once the writer has finished instead of waiting out the
    /// whole close timeout, and must still report the carrier locally
    /// closed.  Before the fix it waited `M2_CLOSE_TIMEOUT` (5 s), which is
    /// how `m6c120_read_gate_stops_control_reads_under_back_pressure` came
    /// to be aborted by its 2 s cleanup bound on hosted Linux.
    #[tokio::test]
    async fn closing_a_carrier_whose_writer_already_exited_does_not_wait_for_a_reply() {
        let (tx, receiver) = mpsc::channel::<CarrierCommand>(M2_CARRIER_QUEUE_FRAMES);
        let (park, parked) = std::sync::mpsc::channel();
        let exited = Arc::new(Notify::new());
        let writer_exited = exited.clone();
        let writer = tokio::spawn(async move {
            // Keep the receiver alive but unread, as the stranded Close is.
            let _ = park.send(receiver);
            writer_exited.notify_one();
        });
        exited.notified().await;
        let carrier = Carrier {
            key: CarrierKey::new(1, "connection"),
            local_addr: None,
            tx,
            pending_controls: BTreeMap::new(),
            reader_cancel: CancellationToken::new(),
            reader: None,
            writer: Some(writer),
        };
        let started = Instant::now();
        let closed = timeout(M2_CLOSE_TIMEOUT * 2, close_carrier(carrier))
            .await
            .expect("close_carrier is bounded");
        let elapsed = started.elapsed();
        drop(parked);
        assert!(
            elapsed < Duration::from_secs(1),
            "closing a carrier whose writer had exited waited {elapsed:?} for a reply \
             no writer could send"
        );
        assert!(closed.local_closed, "the finished writer counts as joined");
    }

    /// M6-C120, review: the read gate on the real session loop.  With the
    /// control writer held, an OPEN flood fills the writer queue and then the
    /// critical spill with refusals.  Once the spill lacks headroom the actor
    /// must stop reading control: a CANCEL (and, with `with_prepare`, a
    /// ROTATE_PREPARE ahead of it) sent after the flood stays unread -- no
    /// RESET, no rotation -- and the session stays up instead of failing with
    /// `QueueLimit`.  Once the writer is released, reading resumes and the
    /// CANCEL is handled.  Without the gate the spill overflows and the
    /// session ends "bounded connector queue limit reached".
    async fn m6c120_read_gate_on_real_session_loop(with_prepare: bool) -> Result<(), String> {
        let (gate, _read_gate_log) = test_hooks::ControlWriterGate::new(true, None);
        let _gate_guard = ControlWriterGateGuard(gate.clone());
        let (control_client, mut control_peer) = test_websocket_pair().await?;
        let (data_client, mut data_peer) = test_websocket_pair().await?;
        let (control_sink, control_stream) = control_client.split();
        let (data_sink, data_stream) = data_client.split();
        let cancellation = CancellationToken::new();
        let (readiness, _readiness_receiver) = watch::channel(Readiness::Connecting);
        let (status, status_receiver) = watch::channel(ConnectionStatus::default());
        let mut config = RuntimeConfig::default();
        // A small live limit keeps the spill small: 4 critical frames plus
        // `retained_stream_limit(2)` = 4 refusal slots.
        config.limits.max_streams = 2;
        let session = SessionInfo {
            session_id: "session".to_owned(),
            epoch: 1,
            generation: 1,
        };
        let mut actor = tokio::spawn(run_m2_session(
            config,
            session,
            runtime_welcome(),
            "owner".to_owned(),
            None,
            RotationConfig::default(),
            control_sink,
            control_stream,
            data_sink,
            data_stream,
            cancellation.clone(),
            readiness,
            status,
            None,
            None,
            Some(gate.clone()),
            HttpHandlers::default(),
        ));

        let proof = async {
            let entered = gate.entered.notified();
            control_peer
                .send(websocket_control(&ControlMessage::Open(test_open(1))))
                .await
                .map_err(|error| format!("first OPEN should reach the actor: {error}"))?;
            timeout(TEST_SETUP_TIMEOUT, entered)
                .await
                .map_err(|_| "control writer did not enter the deterministic hold".to_owned())?;
            // Far more refusals than the writer queue (16) plus the spill (8).
            for stream_id in 2..=48 {
                control_peer
                    .send(websocket_control(&ControlMessage::Open(test_open(
                        stream_id,
                    ))))
                    .await
                    .map_err(|error| format!("OPEN flood should reach the socket: {error}"))?;
            }
            if with_prepare {
                control_peer
                    .send(websocket_control(&ControlMessage::RotatePrepare(
                        tunnel_protocol::rotation_control::RotatePrepare {
                            message_id: "prepare-under-back-pressure".to_owned(),
                            reply_to: String::new(),
                            attempt: tunnel_protocol::rotation_control::RotationAttemptIdentity {
                                session_id: "session".to_owned(),
                                epoch: 1,
                                owner_id: "owner".to_owned(),
                                rotation_id: "rotation-under-back-pressure".to_owned(),
                                old_generation: 1,
                                new_generation: 2,
                                old_connection_id: "connection".to_owned(),
                                new_connection_id: "candidate".to_owned(),
                            },
                            attachment_purpose: Default::default(),
                            attachment_ticket: "ticket".to_owned(),
                            reconnect_credential: None,
                            remaining_ms: 60_000,
                        },
                    )))
                    .await
                    .map_err(|error| format!("PREPARE should reach the socket: {error}"))?;
            }
            control_peer
                .send(websocket_control(&ControlMessage::Cancel(Cancel::new(
                    "cancel-1",
                    "session",
                    1,
                    1,
                    "operation-1",
                ))))
                .await
                .map_err(|error| format!("CANCEL should reach the socket: {error}"))?;

            // While the writer is held, nothing after the flood is read.
            let early_reset = timeout(TEST_ASSERT_TIMEOUT, async {
                while let Some(message) = data_peer.next().await {
                    let Ok(Message::Binary(bytes)) = message else {
                        continue;
                    };
                    let Ok(frame) = Frame::decode(bytes.as_ref()) else {
                        continue;
                    };
                    if frame.kind == FrameKind::Reset && frame.stream_id == 1 {
                        return true;
                    }
                }
                false
            })
            .await
            .unwrap_or(false);
            if early_reset {
                return Err("CANCEL was read while the spill lacked headroom".to_owned());
            }
            if actor.is_finished() {
                return Err("the session ended under back-pressure".to_owned());
            }
            let held = status_receiver.borrow().clone();
            if held.rotation_id.is_some() {
                return Err("ROTATE_PREPARE was read while the spill lacked headroom".to_owned());
            }
            Ok::<(), String>(())
        }
        .await;

        // Release the writer: the spill drains, reading resumes.
        gate.release.notify_waiters();
        let resumed = if proof.is_ok() && !with_prepare {
            timeout(TEST_SETUP_TIMEOUT, async {
                while let Some(message) = data_peer.next().await {
                    let Ok(Message::Binary(bytes)) = message else {
                        continue;
                    };
                    let Ok(frame) = Frame::decode(bytes.as_ref()) else {
                        continue;
                    };
                    if frame.kind == FrameKind::Reset && frame.stream_id == 1 {
                        return true;
                    }
                }
                false
            })
            .await
            .unwrap_or(false)
        } else {
            true
        };
        let ended_early = actor.is_finished();
        cancellation.cancel();
        let actor_result = match timeout(TEST_ACTOR_CLEANUP_TIMEOUT, &mut actor).await {
            Ok(joined) => joined,
            Err(_) => {
                actor.abort();
                (&mut actor).await
            }
        };
        proof?;
        assert!(
            !matches!(&actor_result, Ok(Err(ClientError::QueueLimit))),
            "the flood must never end the session with QueueLimit: {actor_result:?}"
        );
        if !with_prepare {
            assert!(
                !ended_early,
                "the session survives the release: {actor_result:?}"
            );
            assert!(
                matches!(&actor_result, Ok(Ok(()))),
                "session actor must be joined cleanly after cancellation: {actor_result:?}"
            );
        }
        assert!(
            resumed,
            "after the writer drains, the CANCEL is read and handled"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn m6c120_read_gate_stops_control_reads_under_back_pressure() -> Result<(), String> {
        m6c120_read_gate_on_real_session_loop(false).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn m6c120_rotation_prepare_under_back_pressure_is_held_not_failed() -> Result<(), String>
    {
        m6c120_read_gate_on_real_session_loop(true).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pending_open_does_not_starve_cancel_on_real_session_control_loop() -> Result<(), String>
    {
        let (gate, _read_gate_log) = test_hooks::ControlWriterGate::new(true, None);
        let _gate_guard = ControlWriterGateGuard(gate.clone());

        let (control_client, mut control_peer) = test_websocket_pair().await?;
        let (data_client, mut data_peer) = test_websocket_pair().await?;
        let (control_sink, control_stream) = control_client.split();
        let (data_sink, data_stream) = data_client.split();
        let cancellation = CancellationToken::new();
        let (readiness, _readiness_receiver) = watch::channel(Readiness::Connecting);
        let (status, _status_receiver) = watch::channel(ConnectionStatus::default());
        let session = SessionInfo {
            session_id: "session".to_owned(),
            epoch: 1,
            generation: 1,
        };
        let mut actor = tokio::spawn(run_m2_session(
            RuntimeConfig::default(),
            session,
            runtime_welcome(),
            "owner".to_owned(),
            None,
            RotationConfig::default(),
            control_sink,
            control_stream,
            data_sink,
            data_stream,
            cancellation.clone(),
            readiness,
            status,
            None,
            None,
            Some(gate.clone()),
            HttpHandlers::default(),
        ));

        // The test-only writer gate holds the first control item after the
        // real writer receives it. The actor can therefore admit seven more
        // OPEN pairs, leaving one slot free, while the ninth pair requires
        // two permits and becomes the pending head; the tenth is queued in
        // the bounded OPEN FIFO.
        let proof = async {
            let entered = gate.entered.notified();
            control_peer
                .send(websocket_control(&ControlMessage::Open(test_open(1))))
                .await
                .map_err(|error| format!("first OPEN should reach the actor: {error}"))?;
            timeout(TEST_SETUP_TIMEOUT, entered)
                .await
                .map_err(|_| "control writer did not enter the deterministic hold".to_owned())?;
            for stream_id in 2..=10 {
                control_peer
                    .send(websocket_control(&ControlMessage::Open(test_open(
                        stream_id,
                    ))))
                    .await
                    .map_err(|error| format!("OPEN burst should reach the actor: {error}"))?;
            }

            // This CANCEL is ordered after the ninth and tenth OPENs on the
            // real control socket. The ninth pair is pending and the tenth
            // OPEN must enter the bounded FIFO rather than closing the
            // session. A responsive control path must still cancel stream 1
            // and emit its RESET on the independent data carrier without
            // waiting for the control writer to drain.
            control_peer
                .send(websocket_control(&ControlMessage::Cancel(Cancel::new(
                    "cancel-1",
                    "session",
                    1,
                    1,
                    "operation-1",
                ))))
                .await
                .map_err(|error| format!("CANCEL should reach the actor: {error}"))?;

            let reset_seen = timeout(TEST_ASSERT_TIMEOUT, async {
                while let Some(message) = data_peer.next().await {
                    let Ok(Message::Binary(bytes)) = message else {
                        continue;
                    };
                    let Ok(frame) = Frame::decode(bytes.as_ref()) else {
                        continue;
                    };
                    if frame.kind == FrameKind::Reset && frame.stream_id == 1 {
                        return true;
                    }
                }
                false
            })
            .await
            .map_err(|_| "CANCEL did not produce RESET before the bounded deadline".to_owned())?;
            Ok::<bool, String>(reset_seen)
        }
        .await;

        // Always release the injected hold before joining the actor, including
        // on the current red implementation where the proof above fails.
        gate.release.notify_waiters();
        cancellation.cancel();
        let actor_result = match timeout(TEST_ACTOR_CLEANUP_TIMEOUT, &mut actor).await {
            Ok(joined) => joined,
            Err(_) => {
                actor.abort();
                (&mut actor).await
            }
        };
        assert!(
            matches!(&actor_result, Ok(Ok(()))),
            "session actor must be joined cleanly after cancellation: {actor_result:?}"
        );
        assert!(
            matches!(&proof, Ok(true)),
            "CANCEL must be handled while one OPEN waits for a bounded control pair; result={proof:?}"
        );
        Ok(())
    }

    /// Task row M7-C95, on the real session loop.  An owner that never
    /// forgets fills the connector's OPEN journal: here every OPEN is refused
    /// (the service is not exported) and each journaled refusal waits for a
    /// `STREAM_FORGET` that never comes, until the journal refuses with
    /// `RESOURCE_EXHAUSTED` "start a fresh session".  Before the fix the
    /// session then stayed up forever, refusing everything.  It must instead
    /// end, once the exhaustion has outlasted its bounded grace without any
    /// reclamation, with the typed, retryable `OpenRetentionFull`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_owner_that_never_forgets_makes_the_session_give_up_with_a_typed_cause()
    -> Result<(), String> {
        let (control_client, mut control_peer) = test_websocket_pair().await?;
        let (data_client, mut data_peer) = test_websocket_pair().await?;
        let (control_sink, control_stream) = control_client.split();
        let (data_sink, data_stream) = data_client.split();
        let cancellation = CancellationToken::new();
        let (readiness, readiness_receiver) = watch::channel(Readiness::Connecting);
        let (status, _status_receiver) = watch::channel(ConnectionStatus::default());
        let session = SessionInfo {
            session_id: "session".to_owned(),
            epoch: 1,
            generation: 1,
        };
        // A short rotation bound keeps the grace (bound + 5 s margin) small.
        let rotation_config = RotationConfig::new(300_000, 100, 200)
            .map_err(|error| format!("test rotation config: {error:?}"))?;
        let mut actor = tokio::spawn(run_m2_session(
            RuntimeConfig::default(),
            session,
            runtime_welcome(),
            "owner".to_owned(),
            None,
            rotation_config,
            control_sink,
            control_stream,
            data_sink,
            data_stream,
            cancellation.clone(),
            readiness,
            status,
            None,
            None,
            None,
            HttpHandlers::default(),
        ));
        tokio::spawn(async move { while data_peer.next().await.is_some() {} });

        let started = Instant::now();
        let mut stream_id = 1;
        let mut exhausted_at = None;
        while exhausted_at.is_none() && stream_id <= 200 {
            control_peer
                .send(websocket_control(&ControlMessage::Open(test_open(
                    stream_id,
                ))))
                .await
                .map_err(|error| format!("OPEN {stream_id} should reach the actor: {error}"))?;
            stream_id += 1;
            while let Ok(Some(Ok(Message::Text(text)))) =
                timeout(Duration::from_millis(50), control_peer.next()).await
            {
                if let Ok(ControlMessage::Rejected(rejected)) = decode_control(text.as_bytes())
                    && rejected.code == "RESOURCE_EXHAUSTED"
                    && rejected
                        .reason
                        .contains("OPEN idempotency retention is full")
                {
                    exhausted_at = Some(Instant::now());
                }
            }
        }
        let exhausted_at =
            exhausted_at.ok_or_else(|| "the OPEN journal never reported exhaustion".to_owned())?;
        tokio::spawn(async move { while control_peer.next().await.is_some() {} });

        let joined = timeout(Duration::from_secs(30), &mut actor).await;
        let actor_result = match joined {
            Ok(joined) => joined,
            Err(_) => {
                cancellation.cancel();
                actor.abort();
                return Err(format!(
                    "the session stayed up {:?} after its OPEN retention was exhausted",
                    exhausted_at.elapsed()
                ));
            }
        };
        assert!(
            matches!(&actor_result, Ok(Err(ClientError::OpenRetentionFull))),
            "the session must end with the typed retention cause: {actor_result:?}"
        );
        let grace = Duration::from_millis(300) + OPEN_RETENTION_EXHAUSTION_MARGIN;
        assert!(
            started.elapsed() >= grace,
            "it gave up only after the bounded grace"
        );
        assert!(ClientError::OpenRetentionFull.retryable());
        let closed = readiness_receiver.borrow().clone();
        assert!(
            matches!(&closed, Readiness::Closed { reason }
                if reason == "OPEN idempotency retention is full; start a fresh session"),
            "{closed:?}"
        );
        Ok(())
    }

    /// Task row M6-C196, on the real session loop: the mechanism of the hosted
    /// failure of the test above (run 36270434775), made deterministic.  The
    /// test above paces its OPENs so that live streams end while it fills the
    /// journal, and passes only when the session happens to be below its live
    /// limit at the refusal that exhausts retention.  Here the OPENs arrive
    /// faster than any stream ends, so the session reaches its live limit
    /// around that refusal: either the refusal is made at the limit (the old
    /// code never armed the clock) or deferred OPENs are admitted just after
    /// it (the old busy check disarmed the clock).  No further OPEN arrives
    /// and the owner never forgets.  Once the live streams' own deadlines end
    /// them the session must give up with the typed retention cause; before
    /// the fix it stayed up for good (traced: armed at 49 live streams, then
    /// disarmed once the deferred OPENs took it to 64).
    #[tokio::test]
    async fn m6c196_retention_exhausted_at_the_live_limit_gives_up_after_the_streams_end()
    -> Result<(), String> {
        let (control_client, mut control_peer) = test_websocket_pair().await?;
        let (data_client, mut data_peer) = test_websocket_pair().await?;
        let (control_sink, control_stream) = control_client.split();
        let (data_sink, data_stream) = data_client.split();
        let cancellation = CancellationToken::new();
        let (readiness, readiness_receiver) = watch::channel(Readiness::Connecting);
        let (status, _status_receiver) = watch::channel(ConnectionStatus::default());
        let config = RuntimeConfig::default();
        let max = config.limits.max_streams as u64;
        let session = SessionInfo {
            session_id: "session".to_owned(),
            epoch: 1,
            generation: 1,
        };
        let rotation_config = RotationConfig::new(300_000, 100, 200)
            .map_err(|error| format!("test rotation config: {error:?}"))?;
        let mut actor = tokio::spawn(run_m2_session(
            config,
            session,
            runtime_welcome(),
            "owner".to_owned(),
            None,
            rotation_config,
            control_sink,
            control_stream,
            data_sink,
            data_stream,
            cancellation.clone(),
            readiness,
            status,
            None,
            None,
            None,
            HttpHandlers::default(),
        ));
        tokio::spawn(async move { while data_peer.next().await.is_some() {} });

        // Send the live limit's worth of OPENs, each after the reply to the
        // one before, so none is refused for a full spill.
        for stream_id in 1..=max {
            control_peer
                .send(websocket_control(&ControlMessage::Open(test_open(
                    stream_id,
                ))))
                .await
                .map_err(|error| format!("OPEN {stream_id} should reach the actor: {error}"))?;
            match timeout(Duration::from_secs(5), control_peer.next()).await {
                Ok(Some(Ok(Message::Text(text)))) => match decode_control(text.as_bytes()) {
                    Ok(ControlMessage::Rejected(rejected)) => {
                        return Err(format!(
                            "OPEN {stream_id} was refused {} below the live limit",
                            rejected.code
                        ));
                    }
                    Ok(_) => {}
                    Err(error) => return Err(format!("undecodable control reply: {error}")),
                },
                other => return Err(format!("OPEN {stream_id} got no reply: {other:?}")),
            }
        }
        // Then, without waiting, as many OPENs as fill the journal and one more
        // that the full journal refuses.  No OPEN follows.
        let burst = 2 * max + 1;
        let mut last_sent_at = Instant::now();
        for stream_id in max + 1..=burst {
            last_sent_at = Instant::now();
            control_peer
                .send(websocket_control(&ControlMessage::Open(test_open(
                    stream_id,
                ))))
                .await
                .map_err(|error| format!("OPEN {stream_id} should reach the actor: {error}"))?;
        }
        let exhausted = timeout(Duration::from_secs(10), async {
            while let Some(Ok(message)) = control_peer.next().await {
                if let Message::Text(text) = message
                    && let Ok(ControlMessage::Rejected(rejected)) = decode_control(text.as_bytes())
                    && rejected.code == "RESOURCE_EXHAUSTED"
                    && rejected
                        .reason
                        .contains("OPEN idempotency retention is full")
                {
                    return Some(rejected.stream_id);
                }
            }
            None
        })
        .await
        .map_err(|_| "the OPEN journal never reported exhaustion".to_owned())?
        .ok_or_else(|| "the control socket closed before exhaustion".to_owned())?;
        let exhausted_at = Instant::now();
        if exhausted != burst {
            return Err(format!(
                "retention was exhausted at stream {exhausted}, not by the burst's last OPEN \
                 {burst}"
            ));
        }
        tokio::spawn(async move { while control_peer.next().await.is_some() {} });

        let joined = timeout(Duration::from_secs(30), &mut actor).await;
        let actor_result = match joined {
            Ok(joined) => joined,
            Err(_) => {
                cancellation.cancel();
                actor.abort();
                return Err(format!(
                    "the session stayed up {:?} after its OPEN retention was exhausted at its \
                     live limit",
                    exhausted_at.elapsed()
                ));
            }
        };
        assert!(
            matches!(&actor_result, Ok(Err(ClientError::OpenRetentionFull))),
            "the session must end with the typed retention cause: {actor_result:?}"
        );
        let grace = Duration::from_millis(300) + OPEN_RETENTION_EXHAUSTION_MARGIN;
        assert!(
            last_sent_at.elapsed() >= grace,
            "it gave up only after the bounded grace"
        );
        let closed = readiness_receiver.borrow().clone();
        assert!(
            matches!(&closed, Readiness::Closed { reason }
                if reason == "OPEN idempotency retention is full; start a fresh session"),
            "{closed:?}"
        );
        Ok(())
    }

    /// Task row M7-C95, review of PR #171: a session whose retention is full
    /// because it is at its negotiated live-stream limit is busy, not wedged,
    /// and must never be given up; the clock restarts instead.  Once the
    /// live streams fall below the limit an exhaustion that outlives the
    /// grace still gives up.
    #[tokio::test]
    async fn a_busy_session_at_its_live_limit_is_not_given_up_for_retention() {
        let (mut actor, _key, _receiver, _control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let max = actor.config.limits.max_streams;
        for stream_id in 1..=max as u64 {
            actor.streams.insert(stream_id, test_stream());
        }
        // Time moves forward from the exhaustion's start rather than the start
        // being back-dated: `Instant::now() - 3_600 s` panicked on hosted
        // Windows, whose monotonic clock counts from boot (PR #186).
        let since = Instant::now();
        let past_grace = since + actor.open_retention_exhaustion_grace() + Duration::from_secs(1);
        actor.open_retention_exhausted_since = Some(since);
        assert!(
            actor.check_open_retention_exhaustion_at(past_grace).is_ok(),
            "a session at its live limit is busy"
        );
        // The clock restarts rather than disarms (task row M6-C196): the
        // retention is still exhausted, and no later OPEN need re-arm it.
        assert_eq!(actor.open_retention_exhausted_since, Some(past_grace));
        actor.streams.remove(&1);
        assert!(
            actor
                .check_open_retention_exhaustion_at(past_grace + Duration::from_secs(1))
                .is_ok(),
            "the grace counts from the last busy check"
        );
        assert!(matches!(
            actor.check_open_retention_exhaustion_at(
                past_grace + actor.open_retention_exhaustion_grace()
            ),
            Err(ClientError::OpenRetentionFull)
        ));
    }

    /// Task row M6-C196, review of PR #219: the retained-stream-table refusal
    /// arms the give-up clock when the table is full, even at the live limit.
    /// 64 live and 64 terminal streams fill the 128-entry table with the
    /// journal still empty, so the OPEN that follows is refused for the table
    /// rather than the journal.  The session stays busy past the grace, the
    /// live streams then end unreclaimed with no further OPEN, and it must
    /// give up.  Before the fix that refusal armed nothing at the live limit.
    #[tokio::test]
    async fn m6c196_a_full_stream_table_at_the_live_limit_gives_up_once_the_live_streams_drain() {
        let (mut actor, _key, _receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let max = actor.config.limits.max_streams as u64;
        let table = retained_stream_limit(actor.config.limits.max_streams) as u64;
        for stream_id in 1..=table {
            let mut stream = test_stream();
            // The first `max` stay live; the rest are terminal, unforgotten.
            if stream_id > max {
                stream
                    .output
                    .transition(OutputEvent::FinSequenced)
                    .expect("an open response direction accepts its FIN");
            }
            actor.streams.insert(stream_id, stream);
        }
        assert_eq!(actor.active_stream_count() as u64, max);
        actor
            .handle_control(ControlMessage::Open(test_open(table + 1)))
            .await
            .expect("a full stream table refuses the OPEN");
        assert!(
            drain_control_messages(&mut control_receiver).iter().any(
                |message| matches!(message, ControlMessage::Rejected(rejected)
                    if rejected.stream_id == table + 1)
            ),
            "the OPEN is refused"
        );
        assert!(
            actor.open_retention_exhausted_since.is_some(),
            "a full stream table arms the give-up clock at the live limit"
        );
        let refused_at = Instant::now();
        let grace = actor.open_retention_exhaustion_grace();
        let busy_until = refused_at + grace + Duration::from_secs(1);
        assert!(
            actor.check_open_retention_exhaustion_at(busy_until).is_ok(),
            "a session at its live limit is busy"
        );
        for stream in actor.streams.values_mut() {
            // Streams above `max` already have their FIN.
            let _ = stream.output.transition(OutputEvent::FinSequenced);
        }
        assert!(
            actor
                .check_open_retention_exhaustion_at(busy_until + Duration::from_secs(1))
                .is_ok(),
            "the grace counts from the last busy check"
        );
        assert!(
            matches!(
                actor.check_open_retention_exhaustion_at(busy_until + grace),
                Err(ClientError::OpenRetentionFull)
            ),
            "a full stream table at the live limit must give up once the live streams drain"
        );
    }

    /// Task row M6-C196 (hosted run 36270434775): OPEN retention that fills
    /// while the session is at its live limit must still give the session up
    /// once those live streams finish and the owner never forgets them.  The
    /// clock used to be armed only by a refusal made below the live limit and
    /// cleared by any busy check, so a session exhausted while busy, whose
    /// owner sent no further OPEN, stayed up forever with a journal that
    /// refuses every OPEN "start a fresh session".
    #[tokio::test]
    async fn m6c196_retention_exhausted_while_busy_gives_up_once_the_live_streams_drain() {
        let (mut actor, _key, _receiver, mut control_receiver) =
            test_actor_with_control_capacity(M2_CARRIER_QUEUE_FRAMES, 16);
        let max = actor.config.limits.max_streams as u64;
        for stream_id in 1..=max {
            actor.streams.insert(stream_id, test_stream());
        }
        // Fill the OPEN journal with retention the owner never forgets.
        let mut filler = 0_u64;
        loop {
            match actor.open_journal.observe(
                &format!("filler-{filler}"),
                b"filler",
                10_000 + filler,
                "filler",
            ) {
                Ok(_) => filler += 1,
                Err(OpenJournalError::Capacity) => break,
                Err(error) => panic!("unexpected journal error: {error:?}"),
            }
        }
        actor
            .handle_control(ControlMessage::Open(test_open(max + 1)))
            .await
            .expect("a full journal refuses the OPEN");
        assert!(
            drain_control_messages(&mut control_receiver).iter().any(
                |message| matches!(message, ControlMessage::Rejected(rejected)
                    if rejected.code == "RESOURCE_EXHAUSTED"
                        && rejected.reason.contains("OPEN idempotency retention is full"))
            ),
            "the OPEN is refused for exhausted retention"
        );
        let refused_at = Instant::now();
        let grace = actor.open_retention_exhaustion_grace();
        // Busy for longer than the grace: never given up.
        let busy_until = refused_at + grace + Duration::from_secs(1);
        assert!(
            actor.check_open_retention_exhaustion_at(busy_until).is_ok(),
            "a session at its live limit is busy"
        );
        // Every live stream finishes; the owner never forgets any of them,
        // and sends no further OPEN.
        for stream in actor.streams.values_mut() {
            stream
                .output
                .transition(OutputEvent::FinSequenced)
                .expect("an open response direction accepts its FIN");
        }
        assert!(
            actor
                .check_open_retention_exhaustion_at(busy_until + Duration::from_secs(1))
                .is_ok(),
            "the grace counts from the last busy check"
        );
        assert!(
            matches!(
                actor.check_open_retention_exhaustion_at(busy_until + grace),
                Err(ClientError::OpenRetentionFull)
            ),
            "a session exhausted while busy must give up once its live streams drain"
        );
    }

    /// Task row M6-C148, on the real session loop.  OPEN retention is
    /// exhausted while control is read normally, so the M7-C95 give-up clock
    /// starts.  Part-way through its grace the control writer is held and an
    /// OPEN flood fills the critical spill, so the M6-C120 read gate stops
    /// control reads.  The hold outlasts the rest of the grace (but not the
    /// critical-control deadline).  While reads are stopped the session
    /// cannot read a reclaiming `STREAM_FORGET`, so it must stay up; once
    /// the writer is released and reads resume, retention that is still not
    /// reclaimed must give the session up with `OpenRetentionFull` after the
    /// unpaused remainder of the grace, and not at the moment reads resume.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn paused_control_reads_pause_the_open_retention_give_up_clock() -> Result<(), String> {
        let (gate, mut read_gate_log) = test_hooks::ControlWriterGate::new(false, None);
        let _gate_guard = ControlWriterGateGuard(gate.clone());
        let (control_client, mut control_peer) = test_websocket_pair().await?;
        let (data_client, mut data_peer) = test_websocket_pair().await?;
        let (control_sink, control_stream) = control_client.split();
        let (data_sink, data_stream) = data_client.split();
        let cancellation = CancellationToken::new();
        let (readiness, _readiness_receiver) = watch::channel(Readiness::Connecting);
        let (status, _status_receiver) = watch::channel(ConnectionStatus::default());
        let mut config = RuntimeConfig::default();
        // A small live limit keeps the journal and the spill small.
        config.limits.max_streams = 2;
        let session = SessionInfo {
            session_id: "session".to_owned(),
            epoch: 1,
            generation: 1,
        };
        // Grace = 100 + 200 ms + the 5 s margin = 5.3 s.
        let rotation_config = RotationConfig::new(300_000, 100, 200)
            .map_err(|error| format!("test rotation config: {error:?}"))?;
        let grace = Duration::from_millis(300) + OPEN_RETENTION_EXHAUSTION_MARGIN;
        let mut actor = tokio::spawn(run_m2_session(
            config,
            session,
            runtime_welcome(),
            "owner".to_owned(),
            None,
            rotation_config,
            control_sink,
            control_stream,
            data_sink,
            data_stream,
            cancellation.clone(),
            readiness,
            status,
            None,
            None,
            Some(gate.clone()),
            HttpHandlers::default(),
        ));
        tokio::spawn(async move { while data_peer.next().await.is_some() {} });
        // Every OPEN names a service this connector does not export, so each
        // is refused and journaled, and no stream is live: the retention that
        // fills is terminal work the owner never forgets.
        let unexported_open = |stream_id: u64| {
            let mut open = test_open(stream_id);
            open.service_id = "not_exported".to_owned();
            open
        };

        let proof = async {
            // 1. Exhaust OPEN retention with the writer free.
            let mut stream_id = 1;
            let mut exhausted_at = None;
            while exhausted_at.is_none() && stream_id <= 200 {
                control_peer
                    .send(websocket_control(&ControlMessage::Open(unexported_open(
                        stream_id,
                    ))))
                    .await
                    .map_err(|error| format!("OPEN {stream_id} should reach the actor: {error}"))?;
                stream_id += 1;
                while let Ok(Some(Ok(Message::Text(text)))) =
                    timeout(Duration::from_millis(50), control_peer.next()).await
                {
                    if let Ok(ControlMessage::Rejected(rejected)) = decode_control(text.as_bytes())
                        && rejected.code == "RESOURCE_EXHAUSTED"
                        && rejected
                            .reason
                            .contains("OPEN idempotency retention is full")
                    {
                        exhausted_at = Some(Instant::now());
                    }
                }
            }
            let exhausted_at = exhausted_at
                .ok_or_else(|| "the OPEN journal never reported exhaustion".to_owned())?;
            // 2. Read control, unpaused, for part of the grace.
            tokio::time::sleep_until((exhausted_at + Duration::from_secs(3)).into()).await;
            if actor.is_finished() {
                return Err("the session gave up before the grace elapsed".to_owned());
            }
            // 3. Hold the writer and flood, so the read gate stops reads.
            gate.block_once.store(true, Ordering::Release);
            let entered = gate.entered.notified();
            control_peer
                .send(websocket_control(&ControlMessage::Open(unexported_open(
                    stream_id,
                ))))
                .await
                .map_err(|error| format!("held OPEN should reach the actor: {error}"))?;
            stream_id += 1;
            timeout(TEST_SETUP_TIMEOUT, entered)
                .await
                .map_err(|_| "control writer did not enter the deterministic hold".to_owned())?;
            for _ in 0..47 {
                control_peer
                    .send(websocket_control(&ControlMessage::Open(unexported_open(
                        stream_id,
                    ))))
                    .await
                    .map_err(|error| format!("OPEN flood should reach the socket: {error}"))?;
                stream_id += 1;
            }
            // Time the rest from the instant the session itself stopped
            // reading, as its give-up clock does, not from the test's sends.
            let paused_at = timeout(
                TEST_SETUP_TIMEOUT,
                read_gate_event(&mut read_gate_log, true),
            )
            .await
            .map_err(|_| "the read gate never stopped control reads".to_owned())?;
            let read_before_pause = paused_at.saturating_duration_since(exhausted_at);
            if read_before_pause < Duration::from_secs(2) {
                return Err(format!(
                    "reads stopped only {read_before_pause:?} into the exhaustion; the test \
                     cannot tell a credited clock from a restarted one"
                ));
            }
            // 4. Hold past the rest of the grace, inside the critical deadline
            // of the first spilled refusal (spilled just before the pause).
            tokio::time::sleep_until((paused_at + Duration::from_millis(3_300)).into()).await;
            if exhausted_at.elapsed() < grace {
                return Err("the hold did not outlast the grace".to_owned());
            }
            if actor.is_finished() {
                return Err(format!(
                    "the session was given up {:?} after its retention was exhausted, while \
                     control reads were paused",
                    exhausted_at.elapsed()
                ));
            }
            Ok::<_, String>((control_peer, read_before_pause))
        }
        .await;

        // 5. Release: reads resume; nothing reclaims, so the rest of the grace
        // runs out and the session gives up.
        gate.release.notify_waiters();
        let proof = match proof {
            Ok((mut control_peer, read_before_pause)) => {
                tokio::spawn(async move { while control_peer.next().await.is_some() {} });
                match timeout(
                    TEST_SETUP_TIMEOUT,
                    read_gate_event(&mut read_gate_log, false),
                )
                .await
                {
                    Ok(resumed_at) => Ok((read_before_pause, resumed_at)),
                    Err(_) => Err("control reads never resumed after the release".to_owned()),
                }
            }
            Err(error) => Err(error),
        };
        let joined = if proof.is_ok() {
            timeout(Duration::from_secs(15), &mut actor).await.ok()
        } else {
            None
        };
        let ended_at = Instant::now();
        cancellation.cancel();
        let actor_result = match joined {
            Some(joined) => joined,
            None => match timeout(TEST_ACTOR_CLEANUP_TIMEOUT, &mut actor).await {
                Ok(joined) => joined,
                Err(_) => {
                    actor.abort();
                    (&mut actor).await
                }
            },
        };
        let (read_before_pause, resumed_at) = proof?;
        assert!(
            matches!(&actor_result, Ok(Err(ClientError::OpenRetentionFull))),
            "unreclaimed retention still gives the session up once reads resume: {actor_result:?}"
        );
        // Credited, the clock has `grace - read_before_pause` left when reads
        // resume.  Restarted, it would have the whole grace; not paused, none.
        // `read_before_pause` is at least 2 s, so the window below excludes
        // both: its upper edge is at most `grace - 1 s`.
        let remainder = grace.saturating_sub(read_before_pause);
        let ended_after = ended_at.saturating_duration_since(resumed_at);
        assert!(
            ended_after + Duration::from_millis(500) >= remainder,
            "the paused time is credited back, so the give-up waits for the reading \
             remainder of the grace ({remainder:?}): ended {ended_after:?} after reads resumed"
        );
        assert!(
            ended_after < remainder + Duration::from_secs(1),
            "only the paused time is credited back, not a fresh grace: the remainder was \
             {remainder:?} but the session ended {ended_after:?} after reads resumed"
        );
        Ok(())
    }

    /// The first change of the read gate to `stopped` that the session loop
    /// recorded (task row M6-C148), polled until it appears.
    async fn read_gate_event(log: &mut test_hooks::ReadGateLog, stopped: bool) -> Instant {
        loop {
            if let Some(at) = log.first(stopped) {
                return at;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Task row M7-C84, forced end to end on the real session loop.  A
    /// `STREAM_FORGET` whose carrier barrier could not be queued yet (the
    /// carrier queue was full when it arrived) is retried from the deadline
    /// tick.  The stop lands inside that tick body: the hook pauses the real
    /// loop just before `retry_pending_forget_barriers`, the test cancels the
    /// session's token, waits until the carrier writer has exited on that
    /// token and dropped its queue, and only then lets the tick continue.
    /// The real retry then fails exactly as the hosted cleanup did ("data
    /// writer stopped before barrier completion"), and the session must still
    /// report the orderly stop: `Ok(())` and the closed reason `stopped`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stop_inside_the_forget_barrier_tick_is_reported_as_stopped_by_the_real_loop()
    -> Result<(), String> {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        // The hook hands the seeded carrier's sender to the test exactly once.
        let (seeded_tx, mut carrier_tx) = mpsc::channel::<mpsc::Sender<CarrierCommand>>(1);
        let seed = move |actor: &mut dyn std::any::Any| {
            let actor = actor
                .downcast_mut::<M2Actor>()
                .expect("the tick hook receives the M2 actor");
            let (stream, final_state) = test_stream_with_owner_forget_proof(1);
            actor.streams.insert(1, stream);
            let key = actor.active.key.clone();
            actor.pending_forgets.insert(
                1,
                PendingStreamForget {
                    forget: tunnel_protocol::rotation_control::StreamForget {
                        message_id: "forget".to_owned(),
                        reply_to: String::new(),
                        session_id: "session".to_owned(),
                        epoch: 1,
                        stream_id: 1,
                        operation_id: "operation".to_owned(),
                        direction: Direction::RelayToConnector,
                        final_state,
                    },
                    carriers: vec![key],
                    // Not queued: the carrier queue was full when it arrived.
                    barriers: ForgetBarriers::default(),
                    proof: ForgetProof::Validated,
                    defer_reclamation: false,
                },
            );
            seeded_tx
                .try_send(actor.active.tx.clone())
                .expect("carrier slot");
        };
        let (gate, _read_gate_log) = test_hooks::ControlWriterGate::new(
            false,
            Some(test_hooks::ForgetTickHook {
                seed: Box::new(seed),
                entered: entered.clone(),
                release: release.clone(),
            }),
        );

        let (control_client, _control_peer) = test_websocket_pair().await?;
        let (data_client, _data_peer) = test_websocket_pair().await?;
        let (control_sink, control_stream) = control_client.split();
        let (data_sink, data_stream) = data_client.split();
        let cancellation = CancellationToken::new();
        let (readiness, readiness_receiver) = watch::channel(Readiness::Connecting);
        let (status, _status_receiver) = watch::channel(ConnectionStatus::default());
        let session = SessionInfo {
            session_id: "session".to_owned(),
            epoch: 1,
            generation: 1,
        };
        let mut actor = tokio::spawn(run_m2_session(
            RuntimeConfig::default(),
            session,
            runtime_welcome(),
            "owner".to_owned(),
            None,
            RotationConfig::default(),
            control_sink,
            control_stream,
            data_sink,
            data_stream,
            cancellation.clone(),
            readiness,
            status,
            None,
            None,
            Some(gate.clone()),
            HttpHandlers::default(),
        ));

        let forced = async {
            timeout(TEST_SETUP_TIMEOUT, entered.notified())
                .await
                .map_err(|_| "the deadline tick never reached the forget retry".to_owned())?;
            // The stop: the same token `ConnectionHandle::stop` cancels.
            cancellation.cancel();
            let tx = carrier_tx
                .try_recv()
                .map_err(|_| "the hook did not seed the carrier".to_owned())?;
            timeout(TEST_SETUP_TIMEOUT, tx.closed())
                .await
                .map_err(|_| "the carrier writer did not exit on the stop".to_owned())?;
            Ok::<(), String>(())
        }
        .await;
        release.notify_one();
        let actor_result = match timeout(TEST_ACTOR_CLEANUP_TIMEOUT, &mut actor).await {
            Ok(joined) => joined,
            Err(_) => {
                actor.abort();
                (&mut actor).await
            }
        };
        forced?;
        assert!(
            matches!(&actor_result, Ok(Ok(()))),
            "an orderly stop inside the forget-barrier tick must end the session Ok: {actor_result:?}"
        );
        let closed = readiness_receiver.borrow().clone();
        assert!(
            matches!(&closed, Readiness::Closed { reason } if reason == "stopped"),
            "the closed reason must be `stopped`, not a transport fault: {closed:?}"
        );
        Ok(())
    }

    /// Drive one connector actor to `Retiring` with its old carrier still
    /// owned, exactly as `ROTATE_COMMIT` leaves it.  The returned flag is set
    /// by the old carrier's own task when it observes the close command, so a
    /// forced closure is proven on the carrier channel rather than inferred.
    async fn retiring_connector_actor() -> (
        M2Actor,
        RotationAttemptIdentity,
        CarrierKey,
        Arc<AtomicBool>,
        tokio::task::JoinHandle<()>,
        mpsc::Receiver<CarrierCommand>,
        mpsc::Receiver<crate::QueuedMessage>,
    ) {
        retiring_connector_actor_with(None).await
    }

    /// [`retiring_connector_actor`] with the writer frozen since QUIESCE, as
    /// it is in production, and optionally one adapter output that was held
    /// behind that freeze (task row M7-C98).
    async fn retiring_connector_actor_with(
        held_output: Option<PendingOutput>,
    ) -> (
        M2Actor,
        RotationAttemptIdentity,
        CarrierKey,
        Arc<AtomicBool>,
        tokio::task::JoinHandle<()>,
        mpsc::Receiver<CarrierCommand>,
        mpsc::Receiver<crate::QueuedMessage>,
    ) {
        let (mut actor, old_key, old_receiver, control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        actor.streams.insert(1, test_stream());

        let old_closed = Arc::new(AtomicBool::new(false));
        let observer = old_closed.clone();
        let old_carrier_task = tokio::spawn(async move {
            let mut receiver = old_receiver;
            while let Some(command) = receiver.recv().await {
                if let CarrierCommand::Close(reply) = command {
                    observer.store(true, Ordering::SeqCst);
                    let _ = reply.send(());
                    break;
                }
            }
        });

        let candidate_key = CarrierKey::new(2, "candidate");
        let (candidate_tx, candidate_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        actor.candidate = Some(Carrier {
            key: candidate_key.clone(),
            local_addr: None,
            tx: candidate_tx,
            pending_controls: BTreeMap::new(),
            reader_cancel: CancellationToken::new(),
            reader: None,
            writer: None,
        });

        let attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "rotation",
            old_key.generation,
            candidate_key.generation,
            old_key.connection_id.clone(),
            candidate_key.connection_id.clone(),
        );
        let now = actor.now_ms();
        actor
            .rotation
            .prepare(attempt.clone(), now)
            .expect("rotation prepares");
        actor
            .rotation
            .candidate_ready(&attempt, now)
            .expect("candidate is ready");
        actor
            .rotation
            .quiesce(
                &attempt,
                tunnel_protocol::rotation_control::StreamRoster::new("snapshot", vec![1]),
                now,
            )
            .expect("rotation quiesces");
        let local_fence = FenceSnapshot::new(
            "snapshot",
            vec![tunnel_protocol::rotation_control::StreamFence::new(
                1,
                Direction::ConnectorToRelay,
                0,
            )],
        );
        let peer_fence = FenceSnapshot::new(
            "snapshot",
            vec![tunnel_protocol::rotation_control::StreamFence::new(
                1,
                Direction::RelayToConnector,
                0,
            )],
        );
        actor
            .rotation
            .frozen(
                &attempt,
                local_fence.clone(),
                Direction::ConnectorToRelay,
                now,
            )
            .expect("local fence is accepted");
        actor
            .rotation
            .frozen(
                &attempt,
                peer_fence.clone(),
                Direction::RelayToConnector,
                now,
            )
            .expect("peer fence is accepted");
        actor
            .rotation
            .drained(
                &attempt,
                tunnel_protocol::rotation_control::DrainProof::new(
                    "snapshot",
                    peer_fence.digest().expect("peer fence digest"),
                    Direction::RelayToConnector,
                    vec![tunnel_protocol::rotation_control::StreamAck::new(1, 0)],
                ),
                now,
            )
            .expect("peer drain proof is accepted");
        actor
            .rotation
            .drained(
                &attempt,
                tunnel_protocol::rotation_control::DrainProof::new(
                    "snapshot",
                    local_fence.digest().expect("local fence digest"),
                    Direction::ConnectorToRelay,
                    vec![tunnel_protocol::rotation_control::StreamAck::new(1, 0)],
                ),
                now,
            )
            .expect("local drain proof is accepted");
        actor.local_fence = Some(local_fence.clone());
        actor.phase_ids.local_drained = Some("drained".to_owned());

        let commit = RotateCommit {
            message_id: "commit".to_owned(),
            reply_to: "drained".to_owned(),
            attempt: attempt.clone(),
            snapshot_id: "snapshot".to_owned(),
            drain_proofs: vec![
                tunnel_protocol::rotation_control::DrainProofRef {
                    snapshot_id: "snapshot".to_owned(),
                    fence_digest: local_fence.digest().expect("local fence digest"),
                    direction: Direction::ConnectorToRelay,
                },
                tunnel_protocol::rotation_control::DrainProofRef {
                    snapshot_id: "snapshot".to_owned(),
                    fence_digest: peer_fence.digest().expect("peer fence digest"),
                    direction: Direction::RelayToConnector,
                },
            ],
        };
        let scope = actor
            .rotation_journal_scope(&ControlMessage::RotateCommit(commit.clone()))
            .expect("commit belongs to the active rotation");
        actor
            .observe_rotation_message(&ControlMessage::RotateCommit(commit.clone()), scope)
            .expect("commit is journaled");
        actor.admission.apply(AdmissionEvent::Freeze);
        if let Some(output) = held_output {
            actor.pending_output_bytes = actor
                .pending_output_bytes
                .saturating_add(output.payload.len());
            actor.pending_outputs.push_back(output);
        }
        actor
            .handle_rotate_commit(commit)
            .await
            .expect("candidate is committed");
        assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);
        assert_eq!(actor.active.key, candidate_key);
        assert_eq!(
            actor
                .retiring
                .as_ref()
                .expect("old carrier is still owned after commit")
                .key,
            old_key
        );
        // The stall this row is about: the connector never answered
        // `ROTATE_RETIRE`, so it holds no local retired message identifier to
        // correlate a completion against.
        assert!(actor.phase_ids.local_retired.is_none());
        (
            actor,
            attempt,
            candidate_key,
            old_closed,
            old_carrier_task,
            candidate_receiver,
            control_receiver,
        )
    }

    /// Move the actor clock past the absolute overlap deadline and the owner's
    /// one bounded post-deadline grace without sleeping.  `now_ms` is measured
    /// from `rotation_started`, so moving that start into the past advances the
    /// clock monotonically.
    fn cross_overlap_deadline_and_grace(actor: &mut M2Actor) {
        let elapsed = tunnel_protocol::rotation::DEFAULT_OVERLAP_TIMEOUT_MS
            + tunnel_protocol::rotation::DEFAULT_HANDSHAKE_TIMEOUT_MS
            + 1_000;
        actor.rotation_started = Instant::now() - Duration::from_millis(elapsed);
    }

    /// Task row M7-C97: an OPEN the owner admits after ROTATE_COMMITTED and
    /// before ROTATE_COMPLETE is admitted, not refused `GOAWAY` "connector is
    /// draining".  The owner resumes admission at COMMITTED; before M7-C97
    /// the connector resumed it only at COMPLETE, and the shipped-binary echo
    /// gate failed about one run in seven with `503 DEVICE_REJECTED` when a
    /// request landed in that window.
    #[tokio::test]
    async fn an_open_admitted_by_the_owner_while_retiring_is_not_refused_as_draining() {
        let (
            mut actor,
            _attempt,
            _candidate_key,
            _old_closed,
            _old_carrier_task,
            _candidate_receiver,
            mut control_receiver,
        ) = retiring_connector_actor().await;
        assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);
        drain_control_messages(&mut control_receiver);
        let open = test_open(2);
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("an OPEN while retiring is handled");
        let responses = drain_control_messages(&mut control_receiver);
        assert!(
            responses.iter().all(|message| !matches!(
                message,
                ControlMessage::Rejected(rejected) if rejected.reply_to == open.message_id
            )),
            "an OPEN the owner admitted after COMMITTED must not be refused: {responses:?}"
        );
        assert!(
            responses.iter().any(|message| matches!(
                message,
                ControlMessage::Opened(opened) if opened.reply_to == open.message_id
            )),
            "the OPEN is admitted on the activated carrier: {responses:?}"
        );
        assert!(actor.streams.contains_key(&open.stream_id));
        // Admission and the writer both resumed at COMMIT (M7-C98), on the
        // activated carrier only: the old carrier receives nothing.
        assert!(!actor.admission.writes_frozen());
        let old_frames = actor
            .retiring
            .as_ref()
            .map(|carrier| carrier.tx.max_capacity() - carrier.tx.capacity())
            .unwrap_or(0);
        assert_eq!(old_frames, 0, "nothing is queued on the retiring carrier");
    }

    /// Task row M7-C98.  protocol.md "Scheduled handover" step 5: the
    /// connector "sends `ROTATE_COMMITTED`, then resumes its writer on `n`".
    /// An adapter output held behind the freeze leaves on the activated
    /// carrier right after COMMITTED, not at ROTATE_COMPLETE, and never on
    /// the retiring carrier.  Before the fix the writer stayed frozen through
    /// `Retiring`, so the output waited for the whole retirement -- up to the
    /// overlap deadline plus a handshake grace when RETIRED is lost.
    #[tokio::test]
    async fn the_writer_resumes_on_the_activated_carrier_after_committed() {
        let (
            actor,
            _attempt,
            candidate_key,
            _old_closed,
            _old_carrier_task,
            mut candidate_receiver,
            mut control_receiver,
        ) = retiring_connector_actor_with(Some(PendingOutput {
            stream_id: 1,
            kind: FrameKind::Data,
            payload: b"held-behind-the-freeze".to_vec(),
            reset_reason: None,
        }))
        .await;
        assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);
        assert!(
            !actor.admission.writes_frozen(),
            "the writer must resume at COMMITTED, not wait for ROTATE_COMPLETE"
        );
        assert!(
            actor.pending_outputs.is_empty(),
            "the held output was flushed"
        );
        assert_eq!(actor.active.key, candidate_key);
        let committed = drain_control_messages(&mut control_receiver);
        assert!(
            committed
                .iter()
                .any(|message| matches!(message, ControlMessage::RotateCommitted(_))),
            "ROTATE_COMMITTED is queued first: {committed:?}"
        );
        let mut data = Vec::new();
        while let Ok(command) = candidate_receiver.try_recv() {
            if let CarrierCommand::Frame(frame) = command
                && let Ok(decoded) = Frame::decode(&frame.bytes)
                && decoded.kind == FrameKind::Data
            {
                data.push(decoded);
            }
        }
        assert_eq!(
            data.len(),
            1,
            "the held DATA leaves on the activated carrier"
        );
        assert_eq!(data[0].stream_id, 1);
        assert_eq!(data[0].sequence, 1, "sequences continue after the fence");
        assert_eq!(data[0].generation, candidate_key.generation);
        let old_frames = actor
            .retiring
            .as_ref()
            .map(|carrier| carrier.tx.max_capacity() - carrier.tx.capacity())
            .unwrap_or(0);
        assert_eq!(old_frames, 0, "nothing is queued on the retiring carrier");
    }

    /// Review S2 of M7-C97: once the active (new) carrier is lost while
    /// `Retiring`, it is replaced by a placeholder, so an OPEN must be refused
    /// as draining rather than admitted onto a carrier that cannot serve it.
    #[tokio::test]
    async fn an_open_after_the_active_carrier_dies_while_retiring_is_refused_as_draining() {
        let (
            mut actor,
            _attempt,
            candidate_key,
            _old_closed,
            _old_carrier_task,
            _candidate_receiver,
            mut control_receiver,
        ) = retiring_connector_actor().await;
        assert!(actor.admission.accepting());
        actor
            .mark_carrier_closed(&candidate_key, true, true)
            .await
            .expect("the active carrier's loss is recorded");
        drain_control_messages(&mut control_receiver);
        let open = test_open(2);
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("an OPEN after carrier loss is handled");
        let responses = drain_control_messages(&mut control_receiver);
        assert!(
            responses.iter().any(|message| matches!(
                message,
                ControlMessage::Rejected(rejected)
                    if rejected.reply_to == open.message_id && rejected.code == "GOAWAY"
            )),
            "an OPEN after the active carrier died must be refused: {responses:?}"
        );
        assert!(!actor.streams.contains_key(&open.stream_id));
    }

    /// Task rows M7-C98 and E1-22.  Since M7-C98 the writer runs in
    /// `Retiring`, so losing the active (new) carrier there must freeze it as
    /// it does in `Active`: the carrier is replaced by a placeholder whose
    /// sender is closed from the moment it is made.  A terminal frame is the
    /// one that shows it -- it may use the carrier's reserved slots, so an
    /// unfrozen writer hands it straight to the placeholder and fails the
    /// session as `data writer stopped` instead of retaining it for the
    /// recovered carrier.  (A DATA frame is deferred by the placeholder's
    /// one-slot queue whether or not the writer is frozen, and would prove
    /// nothing.)
    #[tokio::test]
    async fn an_output_after_the_active_carrier_dies_while_retiring_is_retained_not_written() {
        let (
            mut actor,
            _attempt,
            candidate_key,
            _old_closed,
            _old_carrier_task,
            _candidate_receiver,
            _control_receiver,
        ) = retiring_connector_actor().await;
        assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);
        assert!(
            !actor.admission.writes_frozen(),
            "the writer runs while retiring"
        );
        actor
            .mark_carrier_closed(&candidate_key, true, true)
            .await
            .expect("the active carrier's loss is recorded");
        assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);
        assert!(is_recovery_placeholder(&actor.active.key));
        assert!(
            actor.admission.writes_frozen(),
            "losing the active carrier freezes the writer outside `Active` too"
        );

        actor
            .emit_or_defer(PendingOutput {
                stream_id: 1,
                kind: FrameKind::Fin,
                payload: Vec::new(),
                reset_reason: None,
            })
            .await
            .expect("an output with no carrier to take it is retained, not a session failure");
        assert_eq!(
            actor.pending_outputs.len(),
            1,
            "the FIN waits for the recovered carrier"
        );
        assert_eq!(actor.pending_outputs[0].kind, FrameKind::Fin);
        assert_eq!(
            actor.streams[&1]
                .sequence
                .direction(Direction::ConnectorToRelay)
                .last_emitted(),
            0,
            "no sequence was spent on a frame that could not be sent"
        );
    }

    /// protocol.md, reply-target table: "Owner COMPLETE | Connector RETIRED;
    /// empty only for a forced completion whose connector RETIRED never
    /// arrived".  A connector that stalled through the overlap deadline must
    /// absorb that completion and release its own half of the old transport
    /// instead of failing the session on reply correlation.
    #[tokio::test]
    async fn forced_complete_with_no_reply_target_is_absorbed_and_force_closes_the_old_carrier() {
        let (
            mut actor,
            attempt,
            candidate_key,
            old_closed,
            old_carrier_task,
            _candidate_receiver,
            _control_receiver,
        ) = retiring_connector_actor().await;
        cross_overlap_deadline_and_grace(&mut actor);

        let complete = RotateComplete {
            message_id: "complete".to_owned(),
            reply_to: String::new(),
            attempt: attempt.clone(),
            snapshot_id: "snapshot".to_owned(),
            forced: true,
            reason: Some("connector_retirement_missing".to_owned()),
        };
        actor
            .handle_rotate_complete(complete)
            .await
            .expect("a forced ROTATE_COMPLETE with an empty reply target is absorbed");

        assert!(
            old_closed.load(Ordering::SeqCst),
            "the connector must force-close its own half of the old transport"
        );
        assert!(actor.retiring.is_none());
        assert_eq!(actor.rotation.phase(), RotationPhase::Active);
        assert_eq!(actor.active.key, candidate_key);
        assert_eq!(actor.rotations_completed, 1);
        assert!(
            actor.rotation.status().deadline_forced_retirement,
            "the forced retirement stays visible in diagnostics"
        );
        assert!(actor.admission.accepting());
        assert!(!actor.admission.writes_frozen());
        old_carrier_task
            .await
            .expect("old carrier task joins after the forced closure");
    }

    /// The same wire message with a reply target that is neither empty nor this
    /// connector's own `ROTATE_RETIRED` is still refused: relaxing correlation
    /// for the forced shape must not become a way to address one connector's
    /// attempt with another's reply header.
    #[tokio::test]
    async fn forced_complete_with_a_foreign_reply_target_is_refused() {
        let (
            mut actor,
            attempt,
            _candidate_key,
            old_closed,
            old_carrier_task,
            _candidate_receiver,
            _control_receiver,
        ) = retiring_connector_actor().await;
        cross_overlap_deadline_and_grace(&mut actor);

        let complete = RotateComplete {
            message_id: "complete".to_owned(),
            reply_to: "someone-elses-retired".to_owned(),
            attempt,
            snapshot_id: "snapshot".to_owned(),
            forced: true,
            reason: Some("connector_retirement_missing".to_owned()),
        };
        let error = actor
            .handle_rotate_complete(complete)
            .await
            .expect_err("a forced COMPLETE naming a foreign reply target is refused");
        assert!(
            matches!(&error, ClientError::Protocol(detail)
                if detail == "ROTATE_COMPLETE forced reply correlation mismatch"),
            "unexpected error: {error:?}"
        );
        assert!(
            !old_closed.load(Ordering::SeqCst),
            "a refused completion must not release the old transport"
        );
        assert!(actor.retiring.is_some());
        assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);
        drop(actor);
        old_carrier_task
            .await
            .expect("old carrier task joins after the actor is dropped");
    }

    /// protocol.md, absolute overlap deadline: "after commit, forcibly close
    /// any old transport still lingering", and Retire: "a connector that still
    /// holds its half is required by its own deadline to force-close it before
    /// the next attempt".  The deadline alone must do this, with no
    /// `ROTATE_COMPLETE` from the owner at all.
    #[tokio::test]
    async fn overlap_deadline_alone_force_closes_the_connector_old_carrier() {
        let (
            mut actor,
            _attempt,
            candidate_key,
            old_closed,
            old_carrier_task,
            _candidate_receiver,
            _control_receiver,
        ) = retiring_connector_actor().await;
        cross_overlap_deadline_and_grace(&mut actor);

        actor
            .handle_rotation_deadline()
            .await
            .expect("the overlap deadline retires the old carrier in place");

        assert!(
            old_closed.load(Ordering::SeqCst),
            "the connector must force-close its own old carrier at its own deadline"
        );
        assert!(actor.retiring.is_none());
        assert!(
            actor.rotation.status().deadline_forced_retirement,
            "the machine latches the forced retirement at the deadline"
        );
        // The connector's own closure is only one side's evidence: the attempt
        // still waits for the owner's completion, and the candidate is already
        // the active carrier.
        assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);
        assert_eq!(actor.active.key, candidate_key);
        // The arm is idempotent: a second deadline tick releases nothing more.
        actor
            .handle_rotation_deadline()
            .await
            .expect("a repeated deadline tick is a no-op");
        assert!(actor.retiring.is_none());
        old_carrier_task
            .await
            .expect("old carrier task joins after the forced closure");
    }

    /// Task row M2-07: an actor whose candidate closed in `Preparing` and
    /// which then read the owner's crossed `ROTATE_QUIESCE` for that attempt.
    async fn actor_after_a_crossed_quiesce() -> (
        M2Actor,
        RotationAttemptIdentity,
        CarrierKey,
        RotateQuiesce,
        mpsc::Receiver<crate::QueuedMessage>,
    ) {
        let (mut actor, active_key, _active_receiver, control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let candidate_key = CarrierKey::new(2, "candidate");
        // The receiver is dropped: the carrier has no task, so its close is
        // joined at once and the local closure is evidenced.
        let (candidate_tx, _) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        actor.candidate = Some(Carrier {
            key: candidate_key.clone(),
            local_addr: None,
            tx: candidate_tx,
            pending_controls: BTreeMap::new(),
            reader_cancel: CancellationToken::new(),
            reader: None,
            writer: None,
        });
        let attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "rotation",
            active_key.generation,
            candidate_key.generation,
            active_key.connection_id.clone(),
            candidate_key.connection_id.clone(),
        );
        let now = actor.now_ms();
        actor
            .rotation
            .prepare(attempt.clone(), now)
            .expect("rotation prepares");
        actor
            .rotation
            .candidate_ready(&attempt, now)
            .expect("candidate is ready");
        actor.rotation_prepare_message_id = Some("prepare".to_owned());

        // The candidate socket closes before QUIESCE is read.
        actor
            .mark_carrier_closed(&candidate_key, true, true)
            .await
            .expect("a precommit candidate close defers to the owner's ABORT");
        assert!(actor.candidate.is_none());
        assert!(actor.pending_candidate.is_none());
        assert_eq!(actor.rotation.phase(), RotationPhase::Preparing);
        assert_eq!(actor.admission, Admission::Frozen);

        // The owner's QUIESCE for that attempt arrives after the close.
        let quiesce = RotateQuiesce {
            message_id: "quiesce".to_owned(),
            reply_to: "prepare".to_owned(),
            attempt: attempt.clone(),
            roster: tunnel_protocol::rotation_control::StreamRoster::new("snapshot", Vec::new()),
            remaining_ms: 5_000,
        };
        actor
            .handle_control(ControlMessage::RotateQuiesce(quiesce.clone()))
            .await
            .expect("a QUIESCE crossing the candidate close is not a protocol error");
        assert!(actor.quiesce.pending().is_none(), "nothing to barrier");
        assert_eq!(actor.rotation.phase(), RotationPhase::Preparing);
        assert_eq!(actor.admission, Admission::Frozen);

        (actor, attempt, candidate_key, quiesce, control_receiver)
    }

    /// Task row M2-07: the owner sends `ROTATE_QUIESCE` as soon as the
    /// candidate is data-ready, and the candidate can close while that
    /// QUIESCE is on the wire (the M2 candidate-abort gate closes it in any
    /// precommit phase).  The connector then holds the closure for the
    /// owner's ABORT and has neither a pending nor an installed candidate.
    /// The crossed QUIESCE must not fail the session with a candidate
    /// identity mismatch; the owner's ABORT must still settle the attempt.
    #[tokio::test]
    async fn a_quiesce_crossing_the_candidate_close_waits_for_the_owner_abort() {
        let (mut actor, attempt, candidate_key, quiesce, mut control_receiver) =
            actor_after_a_crossed_quiesce().await;
        // A QUIESCE for any other attempt is still refused.
        let mut other = quiesce;
        other.message_id = "quiesce-other".to_owned();
        other.attempt.new_connection_id = "other-candidate".to_owned();
        let refused = actor
            .handle_rotate_quiesce(other)
            .expect_err("an unrelated attempt keeps the identity check");
        assert!(
            refused.to_string().contains("candidate identity mismatch"),
            "{refused}"
        );

        // The owner observes the close and aborts; the connector answers
        // with its closure evidence.
        actor
            .handle_control(ControlMessage::RotateAbort(RotateAbort {
                message_id: "abort".to_owned(),
                reply_to: String::new(),
                attempt: attempt.clone(),
                reason: "candidate transport lost".to_owned(),
                remaining_ms: 5_000,
            }))
            .await
            .expect("the owner's ABORT settles the crossed attempt");
        assert_eq!(actor.rotation.phase(), RotationPhase::Aborting);
        assert!(actor.pending_candidate_close.is_none());
        let aborted = drain_control_messages(&mut control_receiver)
            .into_iter()
            .find_map(|message| match message {
                ControlMessage::RotateAborted(aborted) => Some(aborted),
                _ => None,
            })
            .expect("ROTATE_ABORTED is sent to the owner");
        assert_eq!(aborted.reply_to, "abort");
        assert_eq!(aborted.attempt, attempt);
        assert_eq!(aborted.closed_connection_id, candidate_key.connection_id);
    }

    /// Task row M2-07, review: a crossed QUIESCE never replaces the owner's
    /// decision.  If ROTATE_ABORT never arrives, the overlap deadline moves
    /// the attempt to `Recovering` and the session fails with the bounded,
    /// retryable transport error, as it does for any undecided candidate
    /// loss; the crossed QUIESCE does not keep the attempt alive.
    #[tokio::test]
    async fn a_crossed_quiesce_without_an_abort_reaches_the_overlap_deadline() {
        let (mut actor, _attempt, _candidate_key, _quiesce, _control_receiver) =
            actor_after_a_crossed_quiesce().await;
        cross_overlap_deadline_and_grace(&mut actor);
        let mut failure = None;
        for _ in 0..4 {
            if let Err(error) = actor.handle_rotation_deadline().await {
                failure = Some(error);
                break;
            }
        }
        let failure = failure.expect("the overlap deadline ends the undecided attempt");
        assert_eq!(actor.rotation.phase(), RotationPhase::Recovering);
        assert!(failure.retryable(), "{failure:?}");
        assert!(
            matches!(
                &failure,
                ClientError::Transport { scope: "data rotation", detail }
                    if detail == "candidate abort owner decision not received before overlap deadline"
            ),
            "{failure:?}"
        );
    }

    /// Task row E1-34: an actor in `Preparing` whose candidate is still
    /// dialling, as `handle_rotate_prepare` leaves it.
    fn actor_with_a_dialling_candidate() -> (
        M2Actor,
        RotationAttemptIdentity,
        mpsc::Receiver<CarrierCommand>,
        mpsc::Receiver<crate::QueuedMessage>,
    ) {
        let (mut actor, active_key, active_receiver, control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "rotation",
            active_key.generation,
            active_key.generation + 1,
            active_key.connection_id.clone(),
            "candidate",
        );
        let now = actor.now_ms();
        actor
            .rotation
            .prepare(attempt.clone(), now)
            .expect("rotation prepares");
        actor.rotation_prepare_message_id = Some("prepare".to_owned());
        actor.pending_candidate = Some(PendingCandidate {
            attempt: attempt.clone(),
            prepare_message_id: "prepare".to_owned(),
            recovery: false,
            deadline_ms: now + 5_000,
            local_addr: None,
            dial: tokio::spawn(async {}),
            state: CandidateState::dialing(),
        });
        assert_eq!(actor.rotation.phase(), RotationPhase::Preparing);
        assert!(actor.admission.accepting());
        (actor, attempt, active_receiver, control_receiver)
    }

    /// Whether `open` was refused `GOAWAY` among the queued control replies.
    fn refused_as_draining(responses: &[ControlMessage], open: &Open) -> bool {
        responses.iter().any(|message| {
            matches!(
                message,
                ControlMessage::Rejected(rejected)
                    if rejected.reply_to == open.message_id && rejected.code == "GOAWAY"
            )
        })
    }

    /// Task row E1-34, measured in `verify-m7-trust-expiry` (4 failures in
    /// 30 runs, "production echo closed before response") as one of the two
    /// windows in which a connector waiting for the owner's ROTATE_ABORT
    /// refused OPENs.  No relay redeemed the ticket of a candidate whose
    /// every dial was refused before the upgrade: the owner holds no
    /// candidate and aborts only at its handshake deadline.  Until then it forwards OPENs, and they must be admitted on
    /// the old carrier, as they were while the dials were being refused.
    /// The connector froze admission when the redials gave up and refused
    /// every one of them `GOAWAY` "connector is draining".
    #[tokio::test]
    async fn an_open_after_a_never_upgraded_candidate_gives_up_is_admitted() {
        let (mut actor, attempt, _active_receiver, mut control_receiver) =
            actor_with_a_dialling_candidate();
        actor
            .handle_carrier_event(CarrierEvent::CandidateFailed {
                attempt: attempt.clone(),
                refused_before_upgrade: true,
            })
            .await
            .expect("a refused candidate is recorded for the owner's ABORT");
        assert!(actor.pending_candidate.is_none());
        assert!(
            actor
                .pending_candidate_close
                .as_ref()
                .is_some_and(|(closed, evidence)| closed == &attempt && evidence.local_closed),
            "the closure is still held for the owner's ABORT"
        );
        assert_eq!(actor.rotation.phase(), RotationPhase::Preparing);
        assert_eq!(
            actor.admission,
            Admission::Open,
            "nothing was lost: the old carrier is still the only data socket"
        );

        let open = test_open(2);
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("an OPEN in the gap before the owner's ABORT is handled");
        let responses = drain_control_messages(&mut control_receiver);
        assert!(
            !refused_as_draining(&responses, &open),
            "an OPEN before the owner's ABORT must not be refused as draining: {responses:?}"
        );
        assert!(actor.streams.contains_key(&open.stream_id));
    }

    /// The other half, and the refusal the gate observed: a candidate that
    /// failed any other way may have had its ticket redeemed, so its QUIESCE may
    /// be on the wire.  It keeps the freeze, and an OPEN in the gap is
    /// refused `GOAWAY`.
    #[tokio::test]
    async fn an_open_after_any_other_candidate_failure_is_still_refused_as_draining() {
        let (mut actor, attempt, _active_receiver, mut control_receiver) =
            actor_with_a_dialling_candidate();
        actor
            .handle_carrier_event(CarrierEvent::CandidateFailed {
                attempt,
                refused_before_upgrade: false,
            })
            .await
            .expect("a lost candidate is recorded for the owner's ABORT");
        assert_eq!(actor.admission, Admission::Frozen);
        let open = test_open(2);
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("an OPEN in the gap is handled");
        let responses = drain_control_messages(&mut control_receiver);
        assert!(refused_as_draining(&responses, &open), "{responses:?}");
        assert!(!actor.streams.contains_key(&open.stream_id));
    }

    /// The owner's decisions arriving after the give-up.  ROTATE_ABORT, the
    /// only one it can make having seen no candidate, freezes admission and
    /// old writes, is answered with this connector's closure, and its final
    /// ROTATE_ABORTED returns the attempt to `Active` with admission open
    /// and the stream admitted in the gap intact.
    #[tokio::test]
    async fn the_owner_abort_after_a_never_upgraded_give_up_settles_the_attempt() {
        let (mut actor, attempt, _active_receiver, mut control_receiver) =
            actor_with_a_dialling_candidate();
        actor
            .handle_carrier_event(CarrierEvent::CandidateFailed {
                attempt: attempt.clone(),
                refused_before_upgrade: true,
            })
            .await
            .expect("a refused candidate is recorded");
        let open = test_open(2);
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("the OPEN in the gap is admitted");
        drain_control_messages(&mut control_receiver);

        actor
            .handle_control(ControlMessage::RotateAbort(RotateAbort {
                message_id: "abort".to_owned(),
                reply_to: String::new(),
                attempt: attempt.clone(),
                reason: "candidate handshake deadline".to_owned(),
                remaining_ms: 5_000,
            }))
            .await
            .expect("the owner's ABORT is accepted after the give-up");
        assert_eq!(actor.rotation.phase(), RotationPhase::Aborting);
        assert_eq!(
            actor.admission,
            Admission::Frozen,
            "from ABORT to the final ABORTED the attempt is frozen as before"
        );
        assert!(actor.pending_candidate_close.is_none());
        let late = test_open(3);
        actor
            .handle_control(ControlMessage::Open(late.clone()))
            .await
            .expect("an OPEN during the abort exchange is handled");
        let responses = drain_control_messages(&mut control_receiver);
        assert!(refused_as_draining(&responses, &late), "{responses:?}");
        let aborted = responses
            .into_iter()
            .find_map(|message| match message {
                ControlMessage::RotateAborted(aborted) => Some(aborted),
                _ => None,
            })
            .expect("ROTATE_ABORTED is sent to the owner");
        assert_eq!(aborted.reply_to, "abort");
        assert_eq!(aborted.closed_connection_id, attempt.new_connection_id);

        actor
            .handle_control(ControlMessage::RotateAborted(RotateAborted {
                message_id: "aborted-final".to_owned(),
                reply_to: aborted.message_id,
                attempt: attempt.clone(),
                reason: aborted.reason,
                closed_connection_id: attempt.new_connection_id.clone(),
            }))
            .await
            .expect("the owner's final ABORTED completes the abort");
        assert_eq!(actor.rotation.phase(), RotationPhase::Active);
        assert_eq!(actor.admission, Admission::Open);
        assert!(
            actor.streams.contains_key(&open.stream_id),
            "the stream admitted before the ABORT survives it"
        );
    }

    /// No ROTATE_QUIESCE or ROTATE_COMMIT can follow a candidate whose
    /// ticket no relay redeemed: both follow its DATA_READY.  If the owner sends
    /// one anyway, the open admission must not let it through.  A QUIESCE for
    /// the attempt restores the freeze and is not applied; a COMMIT is the
    /// protocol error it always was, with no carrier promoted.
    #[tokio::test]
    async fn a_quiesce_or_commit_after_a_never_upgraded_give_up_fails_closed() {
        let (mut actor, attempt, _active_receiver, _control_receiver) =
            actor_with_a_dialling_candidate();
        let active_key = actor.active.key.clone();
        actor
            .handle_carrier_event(CarrierEvent::CandidateFailed {
                attempt: attempt.clone(),
                refused_before_upgrade: true,
            })
            .await
            .expect("a refused candidate is recorded");
        assert_eq!(actor.admission, Admission::Open);

        let commit = RotateCommit {
            message_id: "commit".to_owned(),
            reply_to: "drained".to_owned(),
            attempt: attempt.clone(),
            snapshot_id: "snapshot".to_owned(),
            drain_proofs: Vec::new(),
        };
        let refused = actor
            .handle_control(ControlMessage::RotateCommit(commit))
            .await
            .expect_err("a COMMIT with no drain proof and no candidate is refused");
        assert!(matches!(refused, ClientError::Protocol(_)), "{refused:?}");
        assert_eq!(actor.active.key, active_key, "no carrier was promoted");
        assert!(actor.retiring.is_none());
        assert_eq!(actor.rotation.phase(), RotationPhase::Preparing);

        actor
            .handle_control(ControlMessage::RotateQuiesce(RotateQuiesce {
                message_id: "quiesce".to_owned(),
                reply_to: "prepare".to_owned(),
                attempt,
                roster: tunnel_protocol::rotation_control::StreamRoster::new(
                    "snapshot",
                    Vec::new(),
                ),
                remaining_ms: 5_000,
            }))
            .await
            .expect("a QUIESCE for the held closure is not a protocol error");
        assert!(actor.quiesce.pending().is_none(), "nothing to barrier");
        assert_eq!(
            actor.admission,
            Admission::Frozen,
            "an impossible QUIESCE still ends in the frozen state"
        );
    }

    /// An actor that gave up a never-upgraded candidate and so still admits
    /// (task row E1-34), for the events that must end that.
    async fn actor_admitting_after_a_never_upgraded_give_up() -> (
        M2Actor,
        RotationAttemptIdentity,
        mpsc::Receiver<CarrierCommand>,
        mpsc::Receiver<crate::QueuedMessage>,
    ) {
        let (mut actor, attempt, active_receiver, control_receiver) =
            actor_with_a_dialling_candidate();
        actor
            .handle_carrier_event(CarrierEvent::CandidateFailed {
                attempt: attempt.clone(),
                refused_before_upgrade: true,
            })
            .await
            .expect("a refused candidate is recorded");
        assert_eq!(actor.admission, Admission::Open);
        assert!(actor.pending_candidate.is_none());
        (actor, attempt, active_receiver, control_receiver)
    }

    fn candidate_failure_reports(messages: &[ControlMessage]) -> Vec<&RotateCandidateFailed> {
        messages
            .iter()
            .filter_map(|message| match message {
                ControlMessage::RotateCandidateFailed(report) => Some(report),
                _ => None,
            })
            .collect()
    }

    /// E1-41/E1-51: one attempt is reported once, whatever calls for it
    /// again, and only while this connector still holds the attempt in
    /// `Preparing`.  Past that the owner holds the candidate itself, or has
    /// already decided.
    #[tokio::test]
    async fn a_candidate_failure_is_reported_once_an_attempt_and_only_while_preparing() {
        let (mut actor, attempt, _active_receiver, mut control_receiver) =
            actor_with_a_dialling_candidate();
        actor.reports_candidate_failure = true;
        drain_control_messages(&mut control_receiver);
        for loss in [
            CandidateLoss::DialFailed,
            CandidateLoss::Closed,
            CandidateLoss::RefusedBeforeUpgrade,
        ] {
            actor
                .report_candidate_failure(&attempt, loss)
                .expect("a report is queued or skipped");
        }
        let queued = drain_control_messages(&mut control_receiver);
        let reports = candidate_failure_reports(&queued);
        assert_eq!(reports.len(), 1, "{queued:?}");
        assert_eq!(reports[0].attempt, attempt);
        assert_eq!(reports[0].reason, "dial_failed");

        // A deadline loss is never reported, and nothing is reported once
        // the attempt has left `Preparing`.
        let (mut actor, attempt, _active_receiver, mut control_receiver) =
            actor_with_a_dialling_candidate();
        actor.reports_candidate_failure = true;
        drain_control_messages(&mut control_receiver);
        actor
            .report_candidate_failure(&attempt, CandidateLoss::Deadline)
            .expect("skipped");
        actor
            .rotation
            .abort(
                &attempt,
                actor.now_ms(),
                RecoveryReason::CandidateTransportLost,
            )
            .expect("the attempt leaves Preparing");
        actor
            .report_candidate_failure(&attempt, CandidateLoss::DialFailed)
            .expect("skipped");
        let queued = drain_control_messages(&mut control_receiver);
        assert!(candidate_failure_reports(&queued).is_empty(), "{queued:?}");
    }

    /// Every reason this connector can send is one the protocol accepts.
    #[test]
    fn every_reported_candidate_loss_uses_a_protocol_reason_code() {
        let mut reasons = Vec::new();
        for loss in [
            CandidateLoss::RefusedBeforeUpgrade,
            CandidateLoss::DialFailed,
            CandidateLoss::Closed,
            CandidateLoss::Deadline,
        ] {
            if let Some(reason) = loss.report_reason() {
                assert!(tunnel_protocol::ROTATE_CANDIDATE_FAILED_REASONS.contains(&reason));
                reasons.push(reason);
            }
        }
        assert_eq!(reasons, tunnel_protocol::ROTATE_CANDIDATE_FAILED_REASONS);
    }

    /// HELLO names the feature, so an owner that knows it can list it back.
    #[test]
    fn hello_names_the_candidate_failed_feature() {
        let ControlMessage::Hello(hello) = m2_hello(&RuntimeConfig::default()) else {
            panic!("m2_hello builds a HELLO");
        };
        assert!(
            hello
                .features
                .iter()
                .any(|feature| feature == tunnel_protocol::ROTATE_CANDIDATE_FAILED_FEATURE)
        );
    }

    /// The exemption ends at this connector's own candidate handshake
    /// deadline.  The session loop polls `handle_rotation_deadline` on every
    /// deadline tick whether or not a candidate is pending, so with the
    /// candidate given up the attempt still enters `Aborting` and freezes,
    /// and an OPEN is refused from then on; with no ROTATE_ABORT the overlap
    /// deadline then ends it as it ends any undecided candidate loss.
    #[tokio::test]
    async fn the_handshake_deadline_freezes_an_attempt_left_open_by_a_never_upgraded_give_up() {
        let (mut actor, _attempt, _active_receiver, mut control_receiver) =
            actor_admitting_after_a_never_upgraded_give_up().await;
        // Past this connector's candidate handshake deadline, inside the
        // overlap budget.
        actor.rotation_started = Instant::now()
            - Duration::from_millis(tunnel_protocol::rotation::DEFAULT_HANDSHAKE_TIMEOUT_MS + 500);
        actor
            .handle_rotation_deadline()
            .await
            .expect("the handshake deadline alone does not end the session");
        assert_eq!(actor.rotation.phase(), RotationPhase::Aborting);
        assert_eq!(
            actor.admission,
            Admission::Frozen,
            "the connector's own handshake deadline freezes the attempt"
        );
        drain_control_messages(&mut control_receiver);
        let open = test_open(2);
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("an OPEN after the handshake deadline is handled");
        let responses = drain_control_messages(&mut control_receiver);
        assert!(refused_as_draining(&responses, &open), "{responses:?}");

        cross_overlap_deadline_and_grace(&mut actor);
        let mut failure = None;
        for _ in 0..4 {
            let outcome = actor.handle_rotation_deadline().await;
            assert_eq!(actor.admission, Admission::Frozen);
            if let Err(error) = outcome {
                failure = Some(error);
                break;
            }
        }
        let failure = failure.expect("the overlap deadline ends the undecided attempt");
        assert_eq!(actor.rotation.phase(), RotationPhase::Recovering);
        assert!(
            matches!(
                &failure,
                ClientError::Transport { scope: "data rotation", detail }
                    if detail == "candidate abort owner decision not received before overlap deadline"
            ),
            "{failure:?}"
        );
    }

    /// The exemption ends when the active carrier is lost: nothing can serve
    /// a new stream, whatever the candidate's dials were answered.
    #[tokio::test]
    async fn losing_the_active_carrier_freezes_an_attempt_left_open_by_a_never_upgraded_give_up() {
        let (mut actor, _attempt, _active_receiver, mut control_receiver) =
            actor_admitting_after_a_never_upgraded_give_up().await;
        let active_key = actor.active.key.clone();
        actor
            .mark_carrier_closed(&active_key, true, true)
            .await
            .expect("the active carrier's loss is recorded");
        assert_eq!(actor.admission, Admission::Frozen);
        drain_control_messages(&mut control_receiver);
        let open = test_open(2);
        actor
            .handle_control(ControlMessage::Open(open.clone()))
            .await
            .expect("an OPEN after carrier loss is handled");
        let responses = drain_control_messages(&mut control_receiver);
        assert!(refused_as_draining(&responses, &open), "{responses:?}");
    }

    /// The exemption ends at the owner's RECOVERY_BEGIN: recovery owns the
    /// data path, and the held closure of the given-up candidate is attested
    /// in this connector's RECOVERY_CLOSED.
    #[tokio::test]
    async fn recovery_begin_freezes_an_attempt_left_open_by_a_never_upgraded_give_up() {
        let (mut actor, attempt, active_receiver, mut control_receiver) =
            actor_admitting_after_a_never_upgraded_give_up().await;
        // Carrier tasks that end when asked, so the active carrier's close
        // is evidenced.
        drop(active_receiver);
        let (active_tx, mut active_commands) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        let reader_cancel = actor.active.reader_cancel.clone();
        actor.active.tx = active_tx;
        actor.active.reader = Some(tokio::spawn(async move {
            reader_cancel.cancelled().await;
        }));
        actor.active.writer = Some(tokio::spawn(async move {
            while let Some(command) = active_commands.recv().await {
                if let CarrierCommand::Close(reply) = command {
                    let _ = reply.send(());
                    break;
                }
            }
        }));
        let active_key = actor.active.key.clone();
        let remaining_ms = actor.rotation.config().recovery_timeout_ms;
        actor
            .handle_recovery_begin(RecoveryBegin {
                message_id: "give-up-recovery-begin".to_owned(),
                reply_to: String::new(),
                attempt: RotationAttemptIdentity::new(
                    "session",
                    1,
                    "owner",
                    "give-up-recovery",
                    active_key.generation,
                    active_key.generation + 2,
                    active_key.connection_id.clone(),
                    "give-up-recovery-candidate",
                ),
                episode_id: "give-up-episode".to_owned(),
                attempt_no: 1,
                roster: tunnel_protocol::rotation_control::StreamRoster::new(
                    "give-up-snapshot",
                    vec![],
                ),
                remaining_ms,
            })
            .await
            .expect("RECOVERY_BEGIN is accepted after the give-up");
        assert_eq!(actor.admission, Admission::Frozen);
        assert!(actor.pending_candidate_close.is_none());
        let closed = drain_control_messages(&mut control_receiver)
            .into_iter()
            .find_map(|message| match message {
                ControlMessage::RecoveryClosed(closed) => Some(closed),
                _ => None,
            })
            .expect("RECOVERY_CLOSED is sent");
        assert!(
            closed
                .closed_connection_ids
                .contains(&attempt.new_connection_id),
            "the given-up candidate is attested closed: {:?}",
            closed.closed_connection_ids
        );
    }

    /// Task row M6-C195: an OPEN in the owner's QUIESCE roster that this
    /// connector refused leaves no stream here, and the owner fences it at
    /// zero because it emitted nothing on it.  The measured stall: the
    /// connector's drain proof waited for that stream forever, so under a
    /// flood a data rotation stayed frozen for its whole overlap budget and
    /// every unary echo in the roster ended `unknown`.  The owner's FROZEN
    /// must be answered with a drain proof at once.
    fn m6c195_draining_actor(
        roster: Vec<u64>,
    ) -> (
        M2Actor,
        RotationAttemptIdentity,
        mpsc::Receiver<CarrierCommand>,
        mpsc::Receiver<crate::QueuedMessage>,
        mpsc::Receiver<CarrierCommand>,
    ) {
        let (mut actor, old_key, old_receiver, control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let candidate_key = CarrierKey::new(2, "candidate");
        let (candidate_tx, candidate_receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        actor.candidate = Some(Carrier {
            key: candidate_key.clone(),
            local_addr: None,
            tx: candidate_tx,
            pending_controls: BTreeMap::new(),
            reader_cancel: CancellationToken::new(),
            reader: None,
            writer: None,
        });
        let attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            "rotation",
            old_key.generation,
            candidate_key.generation,
            old_key.connection_id.clone(),
            candidate_key.connection_id.clone(),
        );
        let now = actor.now_ms();
        actor
            .rotation
            .prepare(attempt.clone(), now)
            .expect("rotation prepares");
        actor
            .rotation
            .candidate_ready(&attempt, now)
            .expect("candidate is ready");
        actor
            .rotation
            .quiesce(
                &attempt,
                tunnel_protocol::rotation_control::StreamRoster::new("snapshot", roster.clone()),
                now,
            )
            .expect("rotation quiesces");
        let local_fence = FenceSnapshot::new(
            "snapshot",
            roster
                .iter()
                .map(|stream_id| StreamFence::new(*stream_id, Direction::ConnectorToRelay, 0))
                .collect(),
        );
        actor
            .rotation
            .frozen(
                &attempt,
                local_fence.clone(),
                Direction::ConnectorToRelay,
                now,
            )
            .expect("local fence is accepted");
        actor.local_fence = Some(local_fence);
        actor.phase_ids.local_frozen = Some("connector-frozen".to_owned());
        (
            actor,
            attempt,
            old_receiver,
            control_receiver,
            candidate_receiver,
        )
    }

    fn m6c195_owner_frozen(
        actor: &mut M2Actor,
        attempt: &RotationAttemptIdentity,
        fences: Vec<(u64, u64)>,
    ) -> RotateFrozen {
        let frozen = RotateFrozen {
            message_id: "owner-frozen".to_owned(),
            reply_to: "connector-frozen".to_owned(),
            attempt: attempt.clone(),
            snapshot: FenceSnapshot::new(
                "snapshot",
                fences
                    .into_iter()
                    .map(|(stream_id, last)| {
                        StreamFence::new(stream_id, Direction::RelayToConnector, last)
                    })
                    .collect(),
            ),
        };
        let message = ControlMessage::RotateFrozen(frozen.clone());
        let scope = actor
            .rotation_journal_scope(&message)
            .expect("the owner's FROZEN belongs to the active rotation");
        actor
            .observe_rotation_message(&message, scope)
            .expect("the owner's FROZEN is journaled");
        frozen
    }

    #[tokio::test]
    async fn m6c195_a_refused_open_fenced_at_zero_does_not_withhold_the_drain_proof() {
        // Stream 7 was in the roster and refused here: no stream remains.
        let (mut actor, attempt, _old, mut control_receiver, _candidate) =
            m6c195_draining_actor(vec![7]);
        assert!(!actor.streams.contains_key(&7));
        let frozen = m6c195_owner_frozen(&mut actor, &attempt, vec![(7, 0)]);
        actor
            .handle_rotate_frozen(frozen)
            .expect("the owner's fence is accepted");

        assert!(
            actor.sent_drain_proof,
            "a stream fenced at zero that this connector refused must not withhold the drain \
             proof until the overlap deadline (M6-C195)"
        );
        let drained: Vec<_> = drain_control_messages(&mut control_receiver)
            .into_iter()
            .filter_map(|message| match message {
                ControlMessage::RotateDrained(drained) => Some(drained),
                _ => None,
            })
            .collect();
        assert_eq!(drained.len(), 1, "exactly one ROTATE_DRAINED is queued");
        assert_eq!(drained[0].reply_to, "owner-frozen");
        assert_eq!(drained[0].proof.direction, Direction::RelayToConnector);
        assert_eq!(drained[0].proof.ack_cursors, vec![StreamAck::new(7, 0)]);
    }

    /// The other shape the review of PR #226 named: a roster OPEN still in the
    /// bounded deferred-admission queue when the owner's FROZEN arrives.  The
    /// connector holds no stream for it yet, and the owner, which has not
    /// been challenged for it, fenced it at zero.  The proof is sent at once
    /// and the OPEN stays queued for admission or refusal after the freeze.
    #[tokio::test]
    async fn m6c195_a_deferred_roster_open_fenced_at_zero_does_not_withhold_the_drain_proof() {
        let (mut actor, attempt, _old, mut control_receiver, _candidate) =
            m6c195_draining_actor(vec![7]);
        let open = test_open(7);
        let reservation = actor
            .reserve_pending_open(&open)
            .expect("the deferred OPEN is within its budget");
        let pending = actor
            .prepare_pending_open(open, reservation)
            .expect("the deferred OPEN is well formed");
        actor.pending_open_queue.push_back(pending);
        assert!(!actor.streams.contains_key(&7));
        let frozen = m6c195_owner_frozen(&mut actor, &attempt, vec![(7, 0)]);
        actor
            .handle_rotate_frozen(frozen)
            .expect("the owner's fence is accepted");

        assert!(
            actor.sent_drain_proof,
            "a deferred roster OPEN fenced at zero must not withhold the drain proof (M6-C195)"
        );
        assert_eq!(
            drain_control_messages(&mut control_receiver)
                .iter()
                .filter(|message| matches!(message, ControlMessage::RotateDrained(_)))
                .count(),
            1
        );
        assert_eq!(
            actor.pending_open_queue.len(),
            1,
            "the deferred OPEN is still queued, neither admitted nor dropped"
        );
    }

    /// The exception stays narrow: a stream the owner fenced above zero was
    /// dispatched, so this connector admitted it, and a proof must never
    /// claim bytes it cannot account for.  It keeps waiting, bounded by the
    /// overlap deadline.
    #[tokio::test]
    async fn m6c195_an_unknown_stream_fenced_above_zero_still_withholds_the_drain_proof() {
        let (mut actor, attempt, _old, mut control_receiver, _candidate) =
            m6c195_draining_actor(vec![7]);
        let frozen = m6c195_owner_frozen(&mut actor, &attempt, vec![(7, 2)]);
        actor
            .handle_rotate_frozen(frozen)
            .expect("the owner's fence is accepted");
        assert!(!actor.sent_drain_proof);
        assert!(
            drain_control_messages(&mut control_receiver)
                .iter()
                .all(|message| !matches!(message, ControlMessage::RotateDrained(_)))
        );
    }

    /// A test carrier with no reader or writer task, and its command queue.
    fn c274_carrier(key: &CarrierKey) -> (Carrier, mpsc::Receiver<CarrierCommand>) {
        let (tx, receiver) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        (
            Carrier {
                key: key.clone(),
                local_addr: None,
                tx,
                pending_controls: BTreeMap::new(),
                reader_cancel: CancellationToken::new(),
                reader: None,
                writer: None,
            },
            receiver,
        )
    }

    /// Task row M6-C274: the owner's RECOVERY_BEGIN for the lost active
    /// carrier `lost`, handled by the real `handle_recovery_begin`.
    async fn c274_begin_recovery(actor: &mut M2Actor, lost: &CarrierKey, successor: &CarrierKey) {
        c274_begin_recovery_episode(actor, lost, successor, "c274").await;
    }

    /// [`c274_begin_recovery`] for the episode named by `label`.
    async fn c274_begin_recovery_episode(
        actor: &mut M2Actor,
        lost: &CarrierKey,
        successor: &CarrierKey,
        label: &str,
    ) {
        let remaining_ms = actor.rotation.config().recovery_timeout_ms;
        actor
            .handle_recovery_begin(RecoveryBegin {
                message_id: format!("{label}-recovery-begin"),
                reply_to: String::new(),
                attempt: RotationAttemptIdentity::new(
                    "session",
                    1,
                    "owner",
                    format!("{label}-recovery"),
                    lost.generation,
                    successor.generation,
                    lost.connection_id.clone(),
                    successor.connection_id.clone(),
                ),
                episode_id: format!("{label}-episode"),
                attempt_no: 1,
                roster: tunnel_protocol::rotation_control::StreamRoster::new(
                    format!("{label}-recovery-snapshot"),
                    vec![],
                ),
                remaining_ms,
            })
            .await
            .expect("RECOVERY_BEGIN is accepted after the carrier loss");
        assert_eq!(actor.rotation.phase(), RotationPhase::Recovering);
    }

    /// Task row M6-C274: activate `successor` for the episode
    /// [`c274_begin_recovery`] began.  The closure/snapshot/READY handshake
    /// is recorded as done (as the other recovery activation tests do); the
    /// activation itself is the real `maybe_finish_recovery`.
    async fn c274_finish_recovery(
        actor: &mut M2Actor,
        successor: &CarrierKey,
    ) -> mpsc::Receiver<CarrierCommand> {
        let now = actor.now_ms();
        actor
            .rotation
            .reserve_recovery_socket(now)
            .expect("the recovery replacement is reserved");
        actor
            .recovery
            .as_mut()
            .expect("the recovery episode is in flight")
            .progress = RecoveryProgress::finished_for_test("c274-combined");
        let (carrier, receiver) = c274_carrier(successor);
        actor.candidate = Some(carrier);
        actor
            .maybe_finish_recovery()
            .await
            .expect("recovery activates its replacement");
        assert_eq!(actor.rotation.phase(), RotationPhase::Active);
        assert_eq!(&actor.active.key, successor);
        assert!(actor.recovery.is_none());
        receiver
    }

    /// Task row M6-C274: the owner's ordinary ROTATE_PREPARE for a rotation
    /// away from the current active carrier, through the real journaled
    /// `handle_control`, followed by the candidate's installation.  The
    /// fixture has no relay to dial, so the dial `handle_rotate_prepare`
    /// started is cancelled and joined and the candidate carrier is put in
    /// place as `maybe_install_candidate` would leave it; that function's
    /// trailing `apply_pending_quiesce` is left to the caller.
    async fn c274_prepare_rotation(
        actor: &mut M2Actor,
        label: &str,
    ) -> (
        RotationAttemptIdentity,
        CarrierKey,
        mpsc::Receiver<CarrierCommand>,
    ) {
        let old_key = actor.active.key.clone();
        let candidate_key =
            CarrierKey::new(old_key.generation + 1, format!("c274-{label}-candidate"));
        let attempt = RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            format!("c274-{label}-rotation"),
            old_key.generation,
            candidate_key.generation,
            old_key.connection_id.clone(),
            candidate_key.connection_id.clone(),
        );
        actor
            .handle_control(ControlMessage::RotatePrepare(RotatePrepare {
                message_id: format!("c274-{label}-prepare"),
                reply_to: String::new(),
                attempt: attempt.clone(),
                attachment_purpose: DataAttachmentPurpose::RotationCandidate,
                attachment_ticket: format!("c274-{label}-ticket"),
                reconnect_credential: None,
                remaining_ms: 5_000,
            }))
            .await
            .expect("ROTATE_PREPARE is accepted");
        assert_eq!(actor.rotation.phase(), RotationPhase::Preparing);
        let (_, dial, _) = actor
            .pending_candidate
            .take()
            .expect("ROTATE_PREPARE started a candidate dial")
            .into_resources();
        dial.abort();
        let _ = dial.await;
        let now = actor.now_ms();
        actor
            .rotation
            .candidate_ready(&attempt, now)
            .expect("the candidate is ready");
        let (candidate, candidate_receiver) = c274_carrier(&candidate_key);
        actor.candidate = Some(candidate);
        (attempt, candidate_key, candidate_receiver)
    }

    /// Which of the two arrival orders a fresh rotation's QUIESCE takes
    /// (`apply_pending_quiesce`: "Control delivery can beat the socket reader
    /// event").
    #[derive(Clone, Copy)]
    enum C274QuiesceOrder {
        /// The candidate is installed first (`maybe_install_candidate` runs
        /// `apply_pending_quiesce`), then QUIESCE is read.
        CandidateInstalledFirst,
        /// QUIESCE is read before anything re-applies a held one.
        QuiesceFirst,
    }

    /// Task row M6-C274: drive one ordinary scheduled rotation from `Active`
    /// through ROTATE_COMPLETE with the owner's real control messages, and
    /// return the activated carrier's queue.  `active_receiver` is the
    /// current active carrier's queue.
    async fn c274_complete_a_fresh_rotation(
        actor: &mut M2Actor,
        active_receiver: mpsc::Receiver<CarrierCommand>,
        control_receiver: &mut mpsc::Receiver<crate::QueuedMessage>,
        order: C274QuiesceOrder,
    ) -> mpsc::Receiver<CarrierCommand> {
        let mut active_receiver = active_receiver;
        let _ = drain_control_messages(control_receiver);
        while active_receiver.try_recv().is_ok() {}
        let old_key = actor.active.key.clone();
        let completed_before = actor.rotations_completed;
        let (attempt, candidate_key, candidate_receiver) =
            c274_prepare_rotation(actor, "fresh").await;
        if matches!(order, C274QuiesceOrder::CandidateInstalledFirst) {
            // `maybe_install_candidate` and every deadline tick run this.
            actor
                .apply_pending_quiesce()
                .expect("installing the fresh candidate applies no stale QUIESCE");
        }

        let snapshot_id = "c274-fresh-snapshot";
        actor
            .handle_control(ControlMessage::RotateQuiesce(RotateQuiesce {
                message_id: "c274-fresh-quiesce".to_owned(),
                reply_to: "c274-fresh-prepare".to_owned(),
                attempt: attempt.clone(),
                roster: tunnel_protocol::rotation_control::StreamRoster::new(snapshot_id, vec![]),
                remaining_ms: 5_000,
            }))
            .await
            .expect("the fresh rotation's QUIESCE is accepted");
        assert_eq!(actor.rotation.phase(), RotationPhase::Quiescing);
        assert!(
            matches!(active_receiver.try_recv(), Ok(CarrierCommand::Barrier)),
            "the fresh rotation's fence barrier is queued on the active carrier"
        );
        actor
            .handle_barrier_complete(&old_key)
            .expect("the fence barrier drains");
        let local_frozen = drain_control_messages(control_receiver)
            .into_iter()
            .find_map(|message| match message {
                ControlMessage::RotateFrozen(frozen) => Some(frozen),
                _ => None,
            })
            .expect("ROTATE_FROZEN is sent for the fresh rotation");
        assert_eq!(local_frozen.attempt, attempt);
        assert_eq!(local_frozen.reply_to, "c274-fresh-quiesce");

        let peer_fence = FenceSnapshot::new(snapshot_id, vec![]);
        actor
            .handle_control(ControlMessage::RotateFrozen(RotateFrozen {
                message_id: "c274-fresh-peer-frozen".to_owned(),
                reply_to: local_frozen.message_id.clone(),
                attempt: attempt.clone(),
                snapshot: peer_fence.clone(),
            }))
            .await
            .expect("the owner's fence is accepted");
        let local_drained = drain_control_messages(control_receiver)
            .into_iter()
            .find_map(|message| match message {
                ControlMessage::RotateDrained(drained) => Some(drained),
                _ => None,
            })
            .expect("ROTATE_DRAINED is sent for the fresh rotation");
        actor
            .handle_control(ControlMessage::RotateDrained(RotateDrained {
                message_id: "c274-fresh-peer-drained".to_owned(),
                reply_to: local_frozen.message_id.clone(),
                attempt: attempt.clone(),
                proof: tunnel_protocol::rotation_control::DrainProof::new(
                    snapshot_id,
                    local_frozen.snapshot.digest().expect("local fence digest"),
                    Direction::ConnectorToRelay,
                    vec![],
                ),
            }))
            .await
            .expect("the owner's drain proof is accepted");
        actor
            .handle_control(ControlMessage::RotateCommit(RotateCommit {
                message_id: "c274-fresh-commit".to_owned(),
                reply_to: local_drained.message_id.clone(),
                attempt: attempt.clone(),
                snapshot_id: snapshot_id.to_owned(),
                drain_proofs: vec![
                    tunnel_protocol::rotation_control::DrainProofRef {
                        snapshot_id: snapshot_id.to_owned(),
                        fence_digest: local_frozen.snapshot.digest().expect("local fence digest"),
                        direction: Direction::ConnectorToRelay,
                    },
                    tunnel_protocol::rotation_control::DrainProofRef {
                        snapshot_id: snapshot_id.to_owned(),
                        fence_digest: peer_fence.digest().expect("peer fence digest"),
                        direction: Direction::RelayToConnector,
                    },
                ],
            }))
            .await
            .expect("the fresh rotation commits");
        assert_eq!(actor.rotation.phase(), RotationPhase::Retiring);
        let committed = drain_control_messages(control_receiver)
            .into_iter()
            .find_map(|message| match message {
                ControlMessage::RotateCommitted(committed) => Some(committed),
                _ => None,
            })
            .expect("ROTATE_COMMITTED is sent for the fresh rotation");

        // The old carrier has no task: dropping its queue lets its close be
        // joined at once.
        drop(active_receiver);
        actor
            .handle_control(ControlMessage::RotateRetire(RotateRetire {
                message_id: "c274-fresh-retire".to_owned(),
                reply_to: committed.message_id.clone(),
                attempt: attempt.clone(),
                snapshot_id: snapshot_id.to_owned(),
            }))
            .await
            .expect("the fresh rotation retires the old carrier");
        let retired = drain_control_messages(control_receiver)
            .into_iter()
            .find_map(|message| match message {
                ControlMessage::RotateRetired(retired) => Some(retired),
                _ => None,
            })
            .expect("ROTATE_RETIRED is sent for the fresh rotation");
        assert_eq!(retired.closed_connection_id, old_key.connection_id);
        actor
            .handle_control(ControlMessage::RotateComplete(RotateComplete {
                message_id: "c274-fresh-complete".to_owned(),
                reply_to: retired.message_id.clone(),
                attempt,
                snapshot_id: snapshot_id.to_owned(),
                forced: false,
                reason: None,
            }))
            .await
            .expect("the fresh rotation completes");
        assert_eq!(actor.rotation.phase(), RotationPhase::Active);
        assert_eq!(actor.active.key, candidate_key);
        assert_eq!(actor.rotations_completed, completed_before + 1);
        assert!(actor.retiring.is_none());
        assert!(actor.candidate.is_none());
        candidate_receiver
    }

    /// Task row M6-C274: an actor that read ROTATE_QUIESCE, queued the fence
    /// barrier on its active carrier, lost that carrier before the barrier
    /// drained, and then recovered onto a successor.  Returns the actor in
    /// `Active`, the successor's queue and the control queue.
    async fn c274_actor_recovered_from_a_loss_in_quiescing() -> (
        M2Actor,
        mpsc::Receiver<CarrierCommand>,
        mpsc::Receiver<crate::QueuedMessage>,
    ) {
        let (mut actor, old_key, mut old_receiver, control_receiver) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        let (attempt, candidate_key, candidate_receiver) =
            c274_prepare_rotation(&mut actor, "lost").await;

        actor
            .handle_control(ControlMessage::RotateQuiesce(RotateQuiesce {
                message_id: "c274-lost-quiesce".to_owned(),
                reply_to: "c274-lost-prepare".to_owned(),
                attempt,
                roster: tunnel_protocol::rotation_control::StreamRoster::new(
                    "c274-lost-snapshot",
                    vec![],
                ),
                remaining_ms: 5_000,
            }))
            .await
            .expect("QUIESCE is accepted");
        assert_eq!(actor.rotation.phase(), RotationPhase::Quiescing);
        assert!(
            matches!(old_receiver.try_recv(), Ok(CarrierCommand::Barrier)),
            "the fence barrier is queued on the active carrier"
        );
        assert!(actor.quiesce.barrier_queued());

        // The active carrier is lost before its barrier drains: no
        // BarrierComplete will ever arrive for it.  Neither carrier has a
        // task, so dropping the queues lets each close be joined at once.
        drop(old_receiver);
        drop(candidate_receiver);
        actor
            .mark_carrier_closed(&old_key, true, true)
            .await
            .expect("the active carrier's loss is recorded");
        let successor_key = CarrierKey::new(candidate_key.generation + 1, "c274-successor");
        c274_begin_recovery(&mut actor, &old_key, &successor_key).await;
        // The deadline tick runs this throughout the episode.
        actor
            .apply_pending_quiesce()
            .expect("a tick during recovery applies nothing");
        let successor_receiver = c274_finish_recovery(&mut actor, &successor_key).await;
        (actor, successor_receiver, control_receiver)
    }

    /// Task row M6-C274, candidate installed before QUIESCE.  Before the
    /// fix the QUIESCE of the rotation that recovery superseded was still
    /// held, so installing the next rotation's candidate re-applied it
    /// against the new attempt and failed the session.
    #[tokio::test]
    async fn c274_a_rotation_after_a_carrier_loss_in_quiescing_completes() {
        let (mut actor, successor_receiver, mut control_receiver) =
            c274_actor_recovered_from_a_loss_in_quiescing().await;
        let _activated = c274_complete_a_fresh_rotation(
            &mut actor,
            successor_receiver,
            &mut control_receiver,
            C274QuiesceOrder::CandidateInstalledFirst,
        )
        .await;
    }

    /// Task row M6-C274, QUIESCE read first.  Before the fix the held
    /// QUIESCE made the next rotation's own QUIESCE a "semantic duplicate"
    /// with a changed message ID.
    #[tokio::test]
    async fn c274_a_quiesce_after_a_carrier_loss_in_quiescing_is_not_a_changed_duplicate() {
        let (mut actor, successor_receiver, mut control_receiver) =
            c274_actor_recovered_from_a_loss_in_quiescing().await;
        let _activated = c274_complete_a_fresh_rotation(
            &mut actor,
            successor_receiver,
            &mut control_receiver,
            C274QuiesceOrder::QuiesceFirst,
        )
        .await;
    }

    /// Task row M6-C274: a fence barrier that was queued on the lost carrier
    /// must not be remembered against the successor.  Before the fix
    /// `queue_pending_forget_barriers` skipped the active carrier for as
    /// long as that barrier was "queued", which after the loss was forever,
    /// so a STREAM_FORGET in `Active` never got its barrier and never
    /// reclaimed the stream.
    #[tokio::test]
    async fn c274_a_stream_forget_after_a_carrier_loss_in_quiescing_is_not_stalled() {
        let (mut actor, mut successor_receiver, _control_receiver) =
            c274_actor_recovered_from_a_loss_in_quiescing().await;
        while successor_receiver.try_recv().is_ok() {}
        let (stream, final_state) = test_stream_with_owner_forget_proof(1);
        actor.streams.insert(1, stream);
        actor
            .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
                message_id: "c274-forget".to_owned(),
                reply_to: String::new(),
                session_id: "session".to_owned(),
                epoch: 1,
                stream_id: 1,
                operation_id: "operation".to_owned(),
                direction: Direction::RelayToConnector,
                final_state,
            })
            .expect("STREAM_FORGET is accepted");
        assert!(
            matches!(successor_receiver.try_recv(), Ok(CarrierCommand::Barrier)),
            "the forget barrier is queued on the active carrier"
        );
        let active_key = actor.active.key.clone();
        actor
            .handle_barrier_complete(&active_key)
            .expect("the forget barrier drains");
        assert!(actor.pending_forgets.is_empty());
        assert!(!actor.streams.contains_key(&1), "the stream is reclaimed");
    }

    /// Task row M6-C274: the active carrier is lost in `Retiring` while the
    /// owner's ROTATE_RETIRE is deferred behind ACK debt the old carrier's
    /// full queue could not take.  Recovery closes the old carrier itself
    /// and attests it in RECOVERY_CLOSED, so the deferred RETIRE is void.
    /// Before the fix it was kept, and the next deadline tick retried it
    /// against the recovery attempt and ended the session.
    #[tokio::test]
    async fn c274_a_deferred_retire_does_not_survive_a_carrier_loss_in_retiring() {
        let (
            mut actor,
            attempt,
            candidate_key,
            old_closed,
            old_carrier_task,
            candidate_receiver,
            mut control_receiver,
        ) = retiring_connector_actor().await;

        // The old carrier's queue is full and stream 1 still owes it an ACK.
        // This test's runtime is single-threaded and nothing below yields
        // before RETIRE is handled, so the old carrier's task cannot drain
        // the queue first.
        {
            let retiring = actor.retiring.as_mut().expect("old carrier is retiring");
            while retiring.tx.try_send(CarrierCommand::Barrier).is_ok() {}
            let mut debt = PendingCarrierControl::default();
            debt.record_ack(1);
            retiring.pending_controls.insert(1, debt);
        }
        let committed_message_id = actor
            .phase_ids
            .local_committed
            .clone()
            .expect("ROTATE_COMMITTED was sent");
        actor
            .handle_control(ControlMessage::RotateRetire(RotateRetire {
                message_id: "c274-deferred-retire".to_owned(),
                reply_to: committed_message_id,
                attempt,
                snapshot_id: "snapshot".to_owned(),
            }))
            .await
            .expect("RETIRE is accepted and deferred");
        assert!(
            actor.pending_retire.is_some(),
            "RETIRE waits for the old carrier's ACK debt"
        );
        assert!(actor.retiring.is_some());

        // The activated carrier is lost; it has no task, so dropping its
        // queue lets its close be joined at once.
        drop(candidate_receiver);
        actor
            .mark_carrier_closed(&candidate_key, true, true)
            .await
            .expect("the active carrier's loss is recorded");
        let successor_key = CarrierKey::new(candidate_key.generation + 1, "c274-successor");
        c274_begin_recovery(&mut actor, &candidate_key, &successor_key).await;
        assert!(
            old_closed.load(Ordering::SeqCst),
            "recovery closes the old carrier"
        );
        old_carrier_task.await.expect("old carrier task joins");
        assert!(actor.retiring.is_none());
        assert!(
            actor.rotation_reply_cache.is_empty(),
            "the superseded attempt's cached replies are released with its journal"
        );

        // What the deadline tick runs, during the episode and after it.
        actor
            .retry_pending_retire()
            .await
            .expect("a tick during recovery retries no superseded RETIRE");
        let successor_receiver = c274_finish_recovery(&mut actor, &successor_key).await;
        actor
            .retry_pending_retire()
            .await
            .expect("a tick after recovery retries no superseded RETIRE");
        assert!(actor.pending_retire.is_none());

        let _activated = c274_complete_a_fresh_rotation(
            &mut actor,
            successor_receiver,
            &mut control_receiver,
            C274QuiesceOrder::CandidateInstalledFirst,
        )
        .await;
    }

    /// Task row M6-C274 follow-up: an actor in `Active` holding stream 1 and
    /// its owner-proven STREAM_FORGET, whose only carrier is then lost.
    /// `barrier_queued` chooses whether the forget's drain barrier reached
    /// the lost carrier's queue or was still waiting for room in it.
    /// `connector_saw_the_loss` chooses whether this connector observed the
    /// carrier close before the owner's RECOVERY_BEGIN, or the owner knew
    /// first (E1-60) and RECOVERY_BEGIN itself closes the carrier, whose
    /// reader and writer tasks are then joined by that close.
    async fn c274_actor_with_a_forget_owed_on_a_lost_carrier(
        barrier_queued: bool,
        connector_saw_the_loss: bool,
    ) -> (M2Actor, CarrierKey, mpsc::Receiver<crate::QueuedMessage>) {
        let (mut actor, old_key, mut old_receiver, control_receiver) = test_actor_with_carrier(1);
        if !barrier_queued {
            // The one-frame queue is full when the FORGET arrives.
            actor
                .active
                .tx
                .try_send(CarrierCommand::Barrier)
                .expect("the queue has one slot");
        }
        let (stream, final_state) = test_stream_with_owner_forget_proof(1);
        actor.streams.insert(1, stream);
        actor
            .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
                message_id: "c274-owed-forget".to_owned(),
                reply_to: String::new(),
                session_id: "session".to_owned(),
                epoch: 1,
                stream_id: 1,
                operation_id: "operation".to_owned(),
                direction: Direction::RelayToConnector,
                final_state,
            })
            .expect("STREAM_FORGET is accepted");
        let pending = actor
            .pending_forgets
            .get(&1)
            .expect("the FORGET is pending");
        assert_eq!(pending.carriers, vec![old_key.clone()]);
        assert_eq!(pending.barriers.queued(&old_key), barrier_queued);
        assert!(matches!(
            old_receiver.try_recv(),
            Ok(CarrierCommand::Barrier)
        ));

        if !connector_saw_the_loss {
            // The carrier is still attached here.  Its writer never reaches
            // the barrier; it ends only when RECOVERY_BEGIN closes it.
            let reader_cancel = actor.active.reader_cancel.clone();
            actor.active.reader = Some(tokio::spawn(async move {
                reader_cancel.cancelled().await;
            }));
            actor.active.writer = Some(tokio::spawn(async move {
                while let Some(command) = old_receiver.recv().await {
                    if let CarrierCommand::Close(reply) = command {
                        let _ = reply.send(());
                        break;
                    }
                }
            }));
            return (actor, old_key, control_receiver);
        }
        // The carrier is lost with the barrier undrained.  It has no task,
        // so dropping its queue lets its close be joined at once.
        drop(old_receiver);
        actor
            .mark_carrier_closed(&old_key, true, true)
            .await
            .expect("the active carrier's loss is recorded");
        // What the deadline tick runs before RECOVERY_BEGIN.  The closed
        // carrier's queue is gone, so there is nothing to barrier there and
        // nothing to fail on.
        actor
            .retry_pending_forget_barriers()
            .expect("a tick after the loss does not fail on the closed carrier");
        (actor, old_key, control_receiver)
    }

    /// Task row M6-C274 follow-up: recover, then require the FORGET to be
    /// completed by a barrier on the successor, the only carrier left.
    async fn c274_recover_and_reclaim_the_forgotten_stream(
        mut actor: M2Actor,
        old_key: CarrierKey,
    ) {
        let successor_key = CarrierKey::new(old_key.generation + 1, "c274-successor");
        c274_begin_recovery(&mut actor, &old_key, &successor_key).await;
        // What the deadline tick runs during the episode.
        actor
            .retry_pending_forget_barriers()
            .expect("a tick during recovery does not fail on the closed carrier");
        assert!(
            actor.pending_forgets.contains_key(&1),
            "nothing is reclaimed while no carrier is active"
        );
        let mut successor_receiver = c274_finish_recovery(&mut actor, &successor_key).await;
        while successor_receiver.try_recv().is_ok() {}
        assert!(
            actor.pending_forgets.contains_key(&1),
            "reclamation still waits for a barrier on the successor"
        );
        actor
            .retry_pending_forget_barriers()
            .expect("a tick after recovery queues the barrier on the successor");
        assert!(
            matches!(successor_receiver.try_recv(), Ok(CarrierCommand::Barrier)),
            "the forget barrier is queued on the successor carrier"
        );
        actor
            .handle_barrier_complete(&successor_key)
            .expect("the successor's barrier drains");
        assert!(actor.pending_forgets.is_empty());
        assert!(!actor.streams.contains_key(&1), "the stream is reclaimed");
    }

    /// Task row M6-C274 follow-up.  A FORGET whose barrier was queued on the
    /// carrier that was then lost waited for that carrier's BarrierComplete
    /// for ever: the stream was never reclaimed, and as a pre-QUIESCE forget
    /// it also kept every later rotation's QUIESCE from being applied.
    #[tokio::test]
    async fn c274_a_forget_barrier_queued_on_a_lost_carrier_moves_to_the_successor() {
        for connector_saw_the_loss in [true, false] {
            let (actor, old_key, _control_receiver) =
                c274_actor_with_a_forget_owed_on_a_lost_carrier(true, connector_saw_the_loss).await;
            c274_recover_and_reclaim_the_forgotten_stream(actor, old_key).await;
        }
    }

    /// Task row M6-C274 follow-up.  A FORGET whose barrier had not been
    /// queued yet (the carrier's queue was full) was retried by the next
    /// deadline tick against a carrier that no longer existed, and ended the
    /// session with "carrier disappeared before barrier completion".
    #[tokio::test]
    async fn c274_a_forget_barrier_not_yet_queued_on_a_lost_carrier_does_not_end_the_session() {
        for connector_saw_the_loss in [true, false] {
            let (actor, old_key, _control_receiver) =
                c274_actor_with_a_forget_owed_on_a_lost_carrier(false, connector_saw_the_loss)
                    .await;
            c274_recover_and_reclaim_the_forgotten_stream(actor, old_key).await;
        }
    }

    /// Task row M6-C274, found by the real-socket gate: a second recovery
    /// episode in one session that begins inside an ordinary rotation.  The
    /// first episode's completed record is still retained, and
    /// `handle_recovery_begin` refused any new episode unless the rotation
    /// phase was `Active`, so the session ended with "RECOVERY_BEGIN changed
    /// while a recovery episode is active" although no episode was active.
    #[tokio::test]
    async fn c274_a_second_recovery_episode_may_begin_inside_a_rotation() {
        let (mut actor, mut successor_receiver, mut control_receiver) =
            c274_actor_recovered_from_a_loss_in_quiescing().await;
        assert!(
            actor.completed_recovery.is_some(),
            "the first episode's record is retained"
        );
        let first_successor = actor.active.key.clone();
        let (attempt, candidate_key, candidate_receiver) =
            c274_prepare_rotation(&mut actor, "second-loss").await;
        actor
            .handle_control(ControlMessage::RotateQuiesce(RotateQuiesce {
                message_id: "c274-second-loss-quiesce".to_owned(),
                reply_to: "c274-second-loss-prepare".to_owned(),
                attempt,
                roster: tunnel_protocol::rotation_control::StreamRoster::new(
                    "c274-second-loss-snapshot",
                    vec![],
                ),
                remaining_ms: 5_000,
            }))
            .await
            .expect("QUIESCE is accepted");
        assert_eq!(actor.rotation.phase(), RotationPhase::Quiescing);
        while successor_receiver.try_recv().is_ok() {}
        drop(successor_receiver);
        drop(candidate_receiver);
        actor
            .mark_carrier_closed(&first_successor, true, true)
            .await
            .expect("the active carrier's loss is recorded");

        let second_successor =
            CarrierKey::new(candidate_key.generation + 1, "c274-second-successor");
        c274_begin_recovery_episode(
            &mut actor,
            &first_successor,
            &second_successor,
            "c274-second",
        )
        .await;
        let second_receiver = c274_finish_recovery(&mut actor, &second_successor).await;
        let _activated = c274_complete_a_fresh_rotation(
            &mut actor,
            second_receiver,
            &mut control_receiver,
            C274QuiesceOrder::CandidateInstalledFirst,
        )
        .await;
    }

    /// Task row M6-C274 follow-up: stream `stream_id` and its owner-proven
    /// STREAM_FORGET, received now.
    fn c274_receive_a_forget(actor: &mut M2Actor, stream_id: u64) {
        let (stream, final_state) = test_stream_with_owner_forget_proof(stream_id);
        actor.streams.insert(stream_id, stream);
        actor
            .handle_stream_forget(tunnel_protocol::rotation_control::StreamForget {
                message_id: format!("c274-forget-{stream_id}"),
                reply_to: String::new(),
                session_id: "session".to_owned(),
                epoch: 1,
                stream_id,
                operation_id: "operation".to_owned(),
                direction: Direction::RelayToConnector,
                final_state,
            })
            .expect("STREAM_FORGET is accepted");
    }

    /// Task row M6-C274 follow-up, the overlap-deadline close site
    /// (`force_close_retiring_carrier`).  A FORGET received in `Retiring`
    /// names the old carrier; its barrier there never drains, and the forced
    /// completion closes that carrier.  The FORGET waited for the closed
    /// carrier's BarrierComplete for the rest of the session.
    #[tokio::test]
    async fn c274_a_forget_owed_on_a_force_closed_retiring_carrier_is_not_stalled() {
        let (
            mut actor,
            attempt,
            candidate_key,
            old_closed,
            old_carrier_task,
            _candidate_receiver,
            _control_receiver,
        ) = retiring_connector_actor().await;
        let old_key = actor.retiring.as_ref().expect("old carrier").key.clone();
        c274_receive_a_forget(&mut actor, 2);
        let pending = actor
            .pending_forgets
            .get(&2)
            .expect("the FORGET is pending");
        assert!(pending.barriers.queued(&old_key) && pending.barriers.queued(&candidate_key));
        actor
            .handle_barrier_complete(&candidate_key)
            .expect("the active carrier's barrier drains");
        assert!(actor.pending_forgets.contains_key(&2));

        cross_overlap_deadline_and_grace(&mut actor);
        actor
            .handle_rotate_complete(RotateComplete {
                message_id: "c274-forced-complete".to_owned(),
                reply_to: String::new(),
                attempt,
                snapshot_id: "snapshot".to_owned(),
                forced: true,
                reason: Some("connector_retirement_missing".to_owned()),
            })
            .await
            .expect("the forced completion is absorbed");
        assert!(old_closed.load(Ordering::SeqCst));
        old_carrier_task.await.expect("old carrier task joins");
        assert_eq!(actor.rotation.phase(), RotationPhase::Active);
        assert!(
            actor.pending_forgets.is_empty() && !actor.streams.contains_key(&2),
            "the barrier owed on the force-closed carrier is satisfied by its close"
        );
    }

    /// Task row M6-C274 follow-up, the two candidate close sites of an
    /// aborted rotation: the candidate's own close seen first
    /// (`mark_carrier_closed`), or the owner's ROTATE_ABORT closing it
    /// (`close_candidate_resources`).  A FORGET received in `Preparing`
    /// names the installed candidate; before the fix it waited for the
    /// closed candidate's BarrierComplete for the rest of the session and,
    /// as a pre-QUIESCE forget, held back every later rotation's QUIESCE.
    #[tokio::test]
    async fn c274_a_forget_owed_on_an_aborted_candidate_is_not_stalled() {
        for connector_saw_the_close in [true, false] {
            let (mut actor, active_key, mut active_receiver, mut control_receiver) =
                test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
            let (attempt, candidate_key, candidate_receiver) =
                c274_prepare_rotation(&mut actor, "aborted").await;
            c274_receive_a_forget(&mut actor, 2);
            let pending = actor
                .pending_forgets
                .get(&2)
                .expect("the FORGET is pending");
            assert!(
                pending.barriers.queued(&active_key) && pending.barriers.queued(&candidate_key)
            );
            assert!(matches!(
                active_receiver.try_recv(),
                Ok(CarrierCommand::Barrier)
            ));
            actor
                .handle_barrier_complete(&active_key)
                .expect("the active carrier's barrier drains");
            assert!(actor.pending_forgets.contains_key(&2));

            // The candidate has no task: dropping its queue lets its close
            // be joined at once.
            drop(candidate_receiver);
            if connector_saw_the_close {
                actor
                    .mark_carrier_closed(&candidate_key, true, true)
                    .await
                    .expect("the candidate close is held for the owner's ABORT");
            }
            let _ = drain_control_messages(&mut control_receiver);
            actor
                .handle_control(ControlMessage::RotateAbort(RotateAbort {
                    message_id: "c274-abort".to_owned(),
                    reply_to: String::new(),
                    attempt: attempt.clone(),
                    reason: "candidate transport lost".to_owned(),
                    remaining_ms: 5_000,
                }))
                .await
                .expect("the owner's ABORT is accepted");
            assert!(actor.candidate.is_none());
            // What the deadline tick runs while the abort is settling.
            actor
                .retry_pending_forget_barriers()
                .expect("a tick does not fail on the closed candidate");
            let aborted = drain_control_messages(&mut control_receiver)
                .into_iter()
                .find_map(|message| match message {
                    ControlMessage::RotateAborted(aborted) => Some(aborted),
                    _ => None,
                })
                .expect("ROTATE_ABORTED is sent to the owner");
            actor
                .handle_control(ControlMessage::RotateAborted(RotateAborted {
                    message_id: "c274-aborted-final".to_owned(),
                    reply_to: aborted.message_id,
                    attempt: attempt.clone(),
                    reason: aborted.reason,
                    closed_connection_id: attempt.new_connection_id.clone(),
                }))
                .await
                .expect("the owner's final ABORTED completes the abort");
            assert_eq!(actor.rotation.phase(), RotationPhase::Active);
            actor
                .retry_pending_forget_barriers()
                .expect("a tick after the abort does not fail on the closed candidate");
            assert!(
                actor.pending_forgets.is_empty() && !actor.streams.contains_key(&2),
                "the barrier owed on the closed candidate is satisfied by its close \
                 (connector_saw_the_close={connector_saw_the_close})"
            );
        }
    }
}
