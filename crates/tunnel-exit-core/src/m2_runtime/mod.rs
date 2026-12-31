//! M2 connector runtime.
//!
//! This module is intentionally an actor around the protocol crate's pure
//! sequence and rotation state.  WebSocket readers and writers only report
//! typed events; the actor owns logical stream counters, carrier identity,
//! rotation phase, and all bounded queues.  A physical data connection is
//! never allowed to create a new logical sequence space.

use crate::device_liveness::{Received, Watched};
use crate::{
    AuthContext, AuthEvent, BufferedInput, ClientError, ClientSink, ClientStream, ClientWebSocket,
    ConnectionHandle, ConnectionLifecycle, ConnectionStatus, DualDeadline, ExportKind,
    OutboundQueue, QueueBudget, Readiness, SessionConfig, SessionConnectOptions, SessionInfo,
    TcpPath, WriterFailure, WriterTestGate, ask_for_a_sign_of_life, configured_services,
    data_url_for, encode_control, message_id, message_size, open_socket,
    open_socket_noting_refusal, receive_data_ready, receive_welcome, sanitize_error,
    send_control_direct, session_failure_result, socket_local_addr, split_device_socket, tcp_path,
    while_connecting, writer_loop,
};
use futures_util::{SinkExt, StreamExt};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    mem::size_of,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
};
use tokio_tungstenite::tungstenite::{Message, Utf8Bytes};
use tokio_util::sync::CancellationToken;
use tunnel_protocol::control::{MAX_METADATA_VALUE_BYTES, MAX_ROTATION_RECOVERY_TIMEOUT_MS};
use tunnel_protocol::control_journal::{
    CanonicalRequest, ControlJournal, MAX_JOURNAL_BYTES, MAX_JOURNAL_ENTRIES,
    Observation as JournalObservation, RequestFingerprint,
};
use tunnel_protocol::open_refusal::{self, OpenRefusal};
use tunnel_protocol::replay::{REPLAY_BATCH, ReplayBuilder, ReplayCursor};
use tunnel_protocol::rotation::{
    ClosureEvidence, RecoveryReadiness, RecoveryReason, RotationConfig, RotationPhase,
    RotationSide, RotationState,
};
use tunnel_protocol::rotation_control::{
    DataAttachmentPurpose, FenceSnapshot, RecoveryBegin, RecoveryClosed, RecoverySide, Resume,
    ResumeDirectionState, ResumeStage, Resumed, RotationAttemptIdentity, StreamAck, StreamFence,
    combined_closure_digest,
};
use tunnel_protocol::sequence::{
    DirectionSnapshot, HeldFrame, SequenceLimits, StreamSnapshot, StreamState,
};
use tunnel_protocol::{
    AuthorizationChallenge, AuthorizationConfirmed, AuthorizationInvalidated, Cancel,
    ControlMessage, DataPark, DataParked, DataReady, DataWake, Direction, Frame, FrameError,
    FrameKind, Hello, MAX_CONTROL_MESSAGE_BYTES, MAX_FRAME_LEN, MAX_PAYLOAD_LEN,
    OWNER_FENCING_FEATURE, Open, Opened, OwnerFence, OwnerFenceState, Ping, Pong, Rejected,
    RotateAbort, RotateAborted, RotateCandidateFailed, RotateCommit, RotateCommitted,
    RotateComplete, RotateDrained, RotateFrozen, RotatePrepare, RotateQuiesce, RotateRequest,
    RotateRetire, RotateRetired, RotateWarm, WRITE_BATCH_BYTES, decode_control,
    decode_control_with_roster_limit, encode_control_with_roster_limit,
};
use url::Url;

mod candidate_redial;
pub(crate) use candidate_redial::max_dials as max_candidate_dials;
mod candidate_warm;
mod forget_barriers;
mod http_body_zstd;
mod live_streams;
#[path = "../m2_http.rs"]
mod m2_http;
mod terminal_ack;
pub use m2_http::HttpPoolScope;
mod stream_state;
#[cfg(test)]
use crate::http_forward::DefaultStatusProjection;
use crate::http_forward::{
    HttpActorRequest, ServiceRegistry, StatusProjection, StreamAuthorityHandle,
};
pub(crate) use candidate_redial::{NotOpened, UpgradeRefusal};
use candidate_warm::{
    CandidateWarm, FillerWrite, WARM_CLOSE_LIMIT, WarmEvent, WarmReading, WarmTotals, WarmWriting,
};
use forget_barriers::{BarrierEvent, ForgetBarriers};
use http_body_zstd::{SessionBodyZstd, accepted_http_body_zstd};
use live_streams::{LiveStreams, StreamTotals};
use m2_http::{DeviceHttpState, FS_STREAM_OPERATION, HTTP_FORWARD_OPERATION};
use stream_state::{InputEvent, InputState, OutputEvent, OutputState};

const M2_FEATURE: &str = "ordered-rotation-v1";
const M1_FEATURES: [&str; 3] = ["m1-control-data", "authorization-challenge", "echo"];
const M2_CONTROL_QUEUE_FRAMES: usize = 16;
const M2_CONTROL_QUEUE_BYTES: usize = 64 * 1024;
/// Control writer bounds for a negotiated `small-256` session. OPENs,
/// challenges and renewals share these slots, so there is one for each of its
/// streams. The session's `max_queue_frames` and `max_queue_bytes` can still
/// lower them.
const M2_CONTROL_QUEUE_SMALL_256_FRAMES: usize = crate::config::HTTP_OPEN_SMALL_256_STREAMS;
const M2_CONTROL_QUEUE_SMALL_256_BYTES: usize = 512 * 1024;

/// The control writer's messages and bytes for one session.
fn control_queue_bounds(limits: &crate::config::LimitsConfig, small_256: bool) -> (usize, usize) {
    let (frames, bytes) = if small_256 {
        (
            M2_CONTROL_QUEUE_SMALL_256_FRAMES,
            M2_CONTROL_QUEUE_SMALL_256_BYTES,
        )
    } else {
        (M2_CONTROL_QUEUE_FRAMES, M2_CONTROL_QUEUE_BYTES)
    };
    (
        limits.max_queue_frames.min(frames),
        limits.max_queue_bytes.min(bytes),
    )
}
// Deferred critical replies use a separate, explicit spill bound alongside
// the fixed writer queue: at most four messages and one maximum protocol
// control frame (96 KiB aggregate with the 64 KiB writer queue, or 544 KiB
// with the 512 KiB queue of a small-256 session). This is the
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
// `retained_stream_limit(max_streams)` (at most 512 for negotiated small-256,
// otherwise 128), at 2 KiB each (a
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
/// One part in this many of the window pool and its places may be held by calls
/// that are answered and wait for the end of their request, on top of what the
/// open calls hold.
///
/// The relay lets go of such a call when it reads the answer's FIN. Its OPEN
/// for the next one comes on the control socket and can overtake the last
/// request frame on the data socket. Without this the exit then refuses a call
/// that the relay had a place for.
const ENDING_CALLS_PART: usize = 4;
const M2_DEADLINE_POLL: Duration = Duration::from_millis(100);
/// A negotiated HTTP reclaim notice is advisory and noncritical, but its
/// stream IDs must remain bounded while the control writer is full.  The
/// protocol's maximum batch is smaller than this queue so a full queue is
/// still recoverable on the next ordinary deadline tick.
const M2_PENDING_RECLAIM_IDS: usize = tunnel_protocol::http_open::MAX_RECLAIM_PENDING;
const M2_RECLAIM_BATCH_THRESHOLD: usize = 16;
const M2_RECOVERY_RESET_FENCED_SUCCESSOR: &str = "fenced_successor_activated";
const M2_EVENT_CAPACITY: usize = 256;
const M2_CARRIER_QUEUE_FRAMES: usize = 128;
/// Large DATA waits with its own stream while this much is queued for the
/// writer, so that a frame of another stream has little ahead of it: at
/// 300 Mbit/s this is 7 ms (M6-C948). The writer sends it in less time than
/// the actor may need to queue more, so it doesn't slow a transfer down.
const M2_BULK_QUEUE_BYTES: usize = 256 * 1024;
/// DATA with a larger payload than this is part of a transfer.
const M2_SMALL_PAYLOAD_BYTES: usize = 4 * 1024;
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
const M2_CARRIER_RESERVED_FRAMES: usize = tunnel_protocol::replay::CARRIER_FEEDBACK_SLOTS;
const M2_CARRIER_RESERVED_BYTES: usize = 256 * 1024;
// The wire always needs space for cumulative ACKs. A RESET also
// retains its two-byte reason until the peer acknowledges it.
const M2_FEEDBACK_HEADERS: usize = M2_CARRIER_RESERVED_FRAMES * tunnel_protocol::HEADER_LEN;
const M2_FEEDBACK_BYTES: usize =
    M2_FEEDBACK_HEADERS + M2_CARRIER_RESERVED_FRAMES * size_of::<u16>();
/// Give cancellation, deadlines and incoming traffic a turn between batches.
const OUTPUT_PROGRESS_BATCH: usize = 8;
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
    let journal_limit = if max_streams > crate::config::DEFAULT_MAX_STREAMS {
        512
    } else {
        MAX_JOURNAL_ENTRIES
    };
    max_streams
        .saturating_mul(M2_RETAINED_STREAM_FACTOR)
        .min(journal_limit)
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
/// Lead time for renewing a confirmed grant. The relay still checks each
/// challenge against the live grant, owner and device identity.
const M2_AUTH_REFRESH_MARGIN: Duration = Duration::from_millis(1_500);

/// Spread HTTP renewals over five maintenance ticks so simultaneous opens
/// do not all compete for the control slots at once. There are 16, or 256
/// for a `small-256` session. For the usual two-second grant, start 500–900 ms after the challenge was created. Leave
/// at least a second before expiry and keep the usual lead for short grants.
/// This affects scheduling only. The two expiry clocks never move.
fn refresh_lead(stream_id: u64, operation: &str, deadline: DualDeadline) -> Duration {
    let span = deadline
        .monotonic
        .saturating_duration_since(deadline.started);
    if operation != HTTP_FORWARD_OPERATION || span < Duration::from_millis(1_900) {
        return M2_AUTH_REFRESH_MARGIN;
    }
    let slot = (stream_id % 5) as u32;
    let target = Duration::from_millis(500) + slot * M2_DEADLINE_POLL;
    span.saturating_sub(target).min(M2_AUTH_REFRESH_MARGIN)
}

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

/// The reader, writer and actor send the same immutable identity on every
/// frame. Keep one copy per carrier, including during rotation. Comparisons
/// still use both fields even when the keys were created independently.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct CarrierKey(Arc<CarrierIdentity>);

#[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
struct CarrierIdentity {
    generation: u64,
    connection_id: String,
}

impl std::ops::Deref for CarrierKey {
    type Target = CarrierIdentity;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl CarrierKey {
    fn new(generation: u64, connection_id: impl Into<String>) -> Self {
        Self(Arc::new(CarrierIdentity {
            generation,
            connection_id: connection_id.into(),
        }))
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

struct QueuedCarrierFrame {
    bytes: Vec<u8>,
    bytes_len: usize,
    budget: Arc<QueueBudget>,
}

/// Decode and hash large DATA before the bounded actor handoff. Preserve
/// errors in order so the actor checks the carrier and rotation fence first.
enum CarrierMessage {
    Binary(Result<HeldFrame, FrameError>),
    Keepalive,
    Text,
    Close,
}

impl From<Message> for CarrierMessage {
    fn from(message: Message) -> Self {
        match message {
            Message::Binary(bytes) => Self::Binary(HeldFrame::decode_owned(bytes)),
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => Self::Keepalive,
            Message::Text(_) => Self::Text,
            Message::Close(_) => Self::Close,
        }
    }
}

impl std::fmt::Debug for CarrierMessage {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CarrierMessage")
            .finish_non_exhaustive()
    }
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
        // A batched frame transferred its reservation to the first frame.
        if self.bytes_len == 0 {
            return;
        }
        self.budget.release(self.bytes_len);
        // The actor is the only waiter. One permit covers any number of
        // completed writes, including one before the next select is polled.
        self.budget.carrier_drained.notify_one();
    }
}

#[derive(Debug)]
enum CarrierEvent {
    Message {
        key: CarrierKey,
        // The candidate variants already reserve space for an entire
        // rotation identity. Use that space instead of boxing each DATA.
        message: CarrierMessage,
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
    // Only rotation dials need the full identity. Keep its strings out of
    // each slot in the per-session data event queue.
    CandidateOpened {
        attempt: Box<RotationAttemptIdentity>,
    },
    CandidateFailed {
        attempt: Box<RotationAttemptIdentity>,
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
    /// Published before this writer closes its receiver and enqueues the
    /// ordered WriterFailed event.  Reservations must stop as soon as this
    /// flag is visible, even during the small event-queue handoff window.
    writer_failure_announced: Arc<AtomicBool>,
    pending_controls: BTreeMap<u64, PendingCarrierControl>,
    reader_cancel: CancellationToken,
    reader: Option<JoinHandle<()>>,
    writer: Option<JoinHandle<()>>,
}

/// Exactly one reason to wake a retained writer. A successful wake is
/// advisory: the actor checks the FIFO and both budgets again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WriterWait {
    Idle,
    Slots(usize),
    Bytes(usize),
}

impl WriterWait {
    fn after_byte_refusal(queued: usize) -> Self {
        // With no encoded bytes outstanding, only an actor event (e.g.
        // an ACK releasing replay) can change the retained byte total.
        if queued == 0 {
            Self::Idle
        } else {
            Self::Bytes(queued)
        }
    }

    async fn changed(self, carrier: &Carrier, budget: &QueueBudget) {
        match self {
            Self::Idle => std::future::pending().await,
            Self::Slots(count) => carrier.wait_for_capacity(count).await,
            Self::Bytes(queued) => {
                // The actor is the only producer. No charge can be added
                // while it waits. Always recheck, including after a stale
                // wake from an earlier batch or a cancelled select.
                while budget.current() >= queued {
                    budget.carrier_drained.notified().await;
                }
            }
        }
    }
}

enum WriterReservation {
    Ready(mpsc::OwnedPermit<CarrierCommand>),
    Deferred,
    Closed,
}

impl Carrier {
    /// The actor is the only producer. Release even a successful reservation
    /// before dispatch so the ordinary frame and byte checks still decide.
    /// Closing the channel also wakes the actor. Its ordered writer event
    /// remains responsible for handling that loss.
    async fn wait_for_capacity(&self, slots: usize) {
        drop(self.tx.reserve_many(slots).await);
    }

    /// A send failure is already on the way to the actor through the
    /// ordered event queue. Defer earlier work just as for a full writer
    /// until the actor can freeze the stream and account for the loss.
    /// This never queues a frame or completes an outstanding barrier.
    fn reserve_writer(&self) -> WriterReservation {
        let reservation = self.tx.clone().try_reserve_owned();
        if self.writer_failure_announced.load(Ordering::Acquire) {
            drop(reservation);
            return WriterReservation::Deferred;
        }
        match reservation {
            Ok(permit) => WriterReservation::Ready(permit),
            Err(mpsc::error::TrySendError::Full(_)) => WriterReservation::Deferred,
            Err(mpsc::error::TrySendError::Closed(_)) => WriterReservation::Closed,
        }
    }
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
    /// Keep the socket with this attempt even while its notification waits
    /// behind other actor events. Aborting and joining the dial must leave
    /// no live socket in the event queue when we attest local closure.
    opened: oneshot::Receiver<Box<ClientWebSocket>>,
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

        #[cfg(test)]
        pub(super) fn installed() -> Self {
            Self(Phase::Installed)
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
    // Only the journal owns the encoded RESUMED replies. These legs
    // record whether each one reached the bounded control writer.
    progress: RecoveryProgress<RecoveryClosed, ()>,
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
    // Each list is validated against the same immutable roster in order.
    // Its position identifies the stream across all six snapshots.
    local_snapshots: [Vec<ResumeDirectionState>; 2],
    remote_snapshots: [Vec<ResumeDirectionState>; 2],
    /// Fresh peer snapshots carried by the READY pair.  The initial
    /// snapshots above remain immutable recovery obligations and are never
    /// re-used as mutable ACK state after replay starts.
    remote_ready_snapshots: [Vec<ResumeDirectionState>; 2],
    /// Only the fresh READY pair can supply this proof.
    readiness: Option<RecoveryReadiness>,
    /// Created once from the immutable SNAPSHOT pair, never from a retry.
    replay: Option<RecoveryReplay>,
}

struct RecoveryReplay {
    cursor: ReplayCursor,
    /// Released one direction at a time as the journal takes ownership.
    announcements: [Vec<tunnel_protocol::rotation_control::ReplayRange>; 2],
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
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RotationJournalScope {
    Active,
    Completed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputReservation {
    Ordinary,
    Terminal,
    /// Echo bytes moved from the receive, reassembly or authorization queue.
    AcceptedInput,
}

#[derive(Debug)]
pub(super) struct PendingOutput {
    stream_id: u64,
    kind: FrameKind,
    payload: Vec<u8>,
    reset_reason: Option<u16>,
}

impl PendingOutput {
    /// Transfer the payload only after a bounded pending slot was admitted.
    fn take_for_queue(&mut self) -> Self {
        Self {
            payload: std::mem::take(&mut self.payload),
            ..*self
        }
    }
}

/// A fragmented response still occupies just one FIFO slot. Only the
/// head can be sequenced. The rest is stored in reverse chunk order so
/// that advancing the head transfers ownership without moving a suffix.
#[derive(Debug)]
pub(super) struct DeferredOutput {
    head: PendingOutput,
    remaining: Vec<Vec<u8>>,
}

impl std::ops::Deref for DeferredOutput {
    type Target = PendingOutput;

    fn deref(&self) -> &Self::Target {
        &self.head
    }
}

impl DeferredOutput {
    fn bytes(&self) -> usize {
        self.payload.len() + self.remaining.iter().map(Vec::len).sum::<usize>()
    }

    /// Called only once the prefix has been sequenced. A single-byte
    /// credit grant must not turn a large record into one Vec per byte.
    fn advance(&mut self, prefix: usize) -> bool {
        if prefix < self.head.payload.len() {
            // With tiny successive windows, divide the remaining
            // head geometrically. Keep a floor for allocation metadata
            // and a ceiling for the first split of a large record.
            let chunk = prefix.max(
                (self.head.payload.len() / 2)
                    .clamp(tunnel_protocol::HEADER_LEN, M2_SMALL_PAYLOAD_BYTES),
            );
            self.remaining.extend(
                self.head.payload[prefix..]
                    .chunks(chunk)
                    .rev()
                    .map(<[u8]>::to_vec),
            );
        }
        let Some(next) = self.remaining.pop() else {
            return false;
        };
        self.head.payload = next;
        true
    }
}

#[derive(Debug, Default)]
struct PendingOutputs {
    queue: VecDeque<DeferredOutput>,
    // A known prefix of DATA for the first stream. Zero is always safe:
    // it just makes the selector examine every entry.
    front_data: usize,
}

impl std::ops::Deref for PendingOutputs {
    type Target = VecDeque<DeferredOutput>;

    fn deref(&self) -> &Self::Target {
        &self.queue
    }
}

impl PendingOutputs {
    fn push_back(&mut self, head: PendingOutput) {
        self.push_deferred(DeferredOutput {
            head,
            remaining: Vec::new(),
        });
    }

    fn push_deferred(&mut self, output: DeferredOutput) {
        if self.front_data == self.len()
            && output.kind == FrameKind::Data
            && self
                .front()
                .is_none_or(|first| first.stream_id == output.stream_id)
        {
            self.front_data += 1;
        }
        self.queue.push_back(output);
    }

    fn take_at(&mut self, index: usize) -> DeferredOutput {
        let output = self.queue.remove(index).expect("selected pending output");
        if index < self.front_data {
            self.front_data -= 1;
        }
        output
    }

    // Only used to put the same output (or its unsent suffix) back in
    // its original slot. A refusal never scans the following stream.
    fn restore_at(&mut self, index: usize, output: DeferredOutput) {
        if index == 0 && output.kind == FrameKind::Data {
            self.front_data += 1;
        }
        self.queue.insert(index, output);
    }

    fn refresh_front(&mut self) {
        if self.front_data == 0
            && let Some(first) = self.front()
        {
            self.front_data = self
                .iter()
                .take_while(|entry| {
                    entry.kind == FrameKind::Data && entry.stream_id == first.stream_id
                })
                .count();
        }
    }
}

/// The first response pair prepared for a deferred OPEN.  The IDs and grant
/// deadline are retained so a retry cannot refresh an authorization window or
/// nonce while waiting for bounded writer capacity.
#[derive(Debug)]
struct PendingAuthorization {
    opened_message_id: String,
    // A reserved HTTP opening uses its existing anchor and sends no challenge.
    challenge_message_id: Option<uuid::Uuid>,
    blocked_echo: Option<EchoPairBytes>,
    challenge_id: String,
    nonce: String,
    permission_digest: String,
    grant_revision: u64,
    auth_deadline: DualDeadline,
}

/// Only lengths survive a failed atomic write. Both validated control
/// messages are at most 32 KiB, and the UUID and lengths together fit in
/// the old message ID's String slot on 64-bit targets.
#[derive(Clone, Copy, Debug)]
struct EchoPairBytes {
    opened: u16,
    challenge: u16,
}

#[cfg(target_pointer_width = "64")]
const _: () =
    assert!(size_of::<(Option<uuid::Uuid>, Option<EchoPairBytes>)>() <= size_of::<String>());

/// A reservation held by one pending HTTP OPEN.  One anchor may authorize
/// every strictly later stream slot in its bounded range; this state only
/// keeps the selected anchor and the immutable grant deadline for this OPEN.
#[derive(Clone, Debug)]
struct PendingHttpOpen {
    anchor_id: String,
    auth_deadline: DualDeadline,
    generation: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum PendingHttpAuthorization {
    Confirmed(AuthorizationConfirmed),
    Invalidated(AuthorizationInvalidated),
}

#[derive(Clone, Debug)]
struct HttpOpenAnchor {
    session_id: String,
    epoch: u64,
    generation: u64,
    issuing_stream_id: u64,
    expires: DualDeadline,
    /// Sent on its own while the session is quiet. Nothing has to wake up
    /// to forget it: it is checked again before any use.
    renewed: bool,
}

#[derive(Debug)]
struct HttpOpenEscrow {
    /// Data may beat the matching OPEN, so this remains unbound until the
    /// control message names its actual anchor.  Overlapping offers must not
    /// be guessed by picking the newest anchor.
    anchor_id: Option<String>,
    // An offer issued after the first byte cannot have produced that byte.
    received: Instant,
    expires: DualDeadline,
    key: CarrierKey,
    frames: VecDeque<HeldFrame>,
    bytes: usize,
}

/// Bounded, actor-owned state for the negotiated opening extension.
/// All indices and pending bytes belong to one authenticated session.
#[derive(Default)]
struct HttpOpenings {
    /// Bounded single-use opening anchors issued by this exit. The key is the
    /// random OPENED message ID, never a caller-controlled reservation.
    anchors: BTreeMap<String, HttpOpenAnchor>,
    /// Issuing stream index for O(log n) future-slot lookup and eviction.
    /// Offers with the same stream ID are in the order they were made: the
    /// one on an OPENED, then those sent on their own.
    anchor_by_stream: BTreeMap<u64, Vec<String>>,
    /// Dual-clock expiry indexes. The actor samples each clock once per
    /// maintenance/open turn and visits only due anchors.
    anchor_expiry_mono: BTreeMap<Instant, BTreeSet<String>>,
    anchor_expiry_wall: BTreeMap<SystemTime, BTreeSet<String>>,
    wall_last: Option<SystemTime>,
    /// Reverse index for openings that reference one offer.
    anchor_streams: BTreeMap<String, BTreeSet<u64>>,
    /// Reserved openings currently waiting for an OPENED/authorization
    /// confirmation on the control socket.
    reserved_streams: BTreeMap<u64, String>,
    /// Early data that arrived before its reserved OPEN. Payloads are charged
    /// in the actor's aggregate retained-byte check while held here.
    escrow: BTreeMap<u64, HttpOpenEscrow>,
    escrow_bytes: usize,
    escrow_frames: usize,
    /// Resets for early frames released while the data writer was frozen.
    /// They are sent on the first writable turn, never directly across a
    /// quiesce fence.
    pending_resets: BTreeMap<u64, (CarrierKey, u16, u64)>,
    /// A freeze-edge reset must not silently discard early bytes if the
    /// reserved data lane is already unavailable. The actor loop turns this
    /// flag into a session-fatal error on its next turn.
    retire_failed: bool,
    /// Unknown streams reset on the negotiated data lane are tombstoned so a
    /// later OPEN cannot create a fresh sequence state after the peer has
    /// acknowledged that RESET.
    rejected_streams: BTreeSet<u64>,
    /// Old refusals folded into one monotonic fence for unadmitted IDs.
    /// Never apply this conservative lower bound to a live stream.
    rejected_through: u64,
    /// One exact owner answer may arrive while its reserved OPEN waits behind
    /// control-writer pressure. It is replayed only after the stream exists.
    pending_auth: BTreeMap<u64, PendingHttpAuthorization>,
    /// Streams whose escrow should be replayed through the ordinary frame
    /// path after the control OPEN creates their StreamState.
    ready: BTreeSet<u64>,
    /// The stream-ID monotonicity fence for reservations consumed by OPENs.
    last_reserved_stream: u64,
    /// Offers sent on their own after a call that asked for them.
    renewal: offer_renewal::Renewal,
    /// The highest stream ID that an OPEN has named.
    last_opened_stream: u64,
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
    http_open: Option<PendingHttpOpen>,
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
/// OpenJournal separately charges the full canonical wire length; this pool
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

/// The standard profile retains the protocol's historical OPEN table. The
/// owner-local 256-stream profile opts into its larger table at session setup;
/// it does not enlarge legacy or incompatible sessions.
const M2_OPEN_JOURNAL_MAX_ENTRIES: usize = MAX_JOURNAL_ENTRIES;
const M2_OPEN_JOURNAL_SMALL_256_ENTRIES: usize = crate::config::HTTP_OPEN_SMALL_256_OPEN_ENTRIES;
/// Retired stream IDs are kept as disjoint inclusive ranges.  The range count
/// is not derived from the retained-entry cap: a gap can be a stream the
/// session still retains, but it can equally be an ID the owner allocated and
/// never named in an OPEN or a STREAM_FORGET, so sustained control-queue
/// pressure can open arbitrarily many.  The bound is enforced by coalescing
/// instead, which is safe because every absorbed ID is below the reclamation
/// watermark and therefore already benign.
const M2_RETIRED_STREAM_RANGES: usize = MAX_JOURNAL_ENTRIES + 64;
// The journal retains encoded wire messages and deadline metadata rather than
// parsed response trees. Keep a conservative fixed charge for the enclosing
// indexes, identities and message metadata in addition to their encoded bytes.
const M2_OPEN_JOURNAL_ENTRY_OVERHEAD: usize = 256;
const M2_OPEN_JOURNAL_RESPONSE_OVERHEAD: usize = 256;

#[derive(Clone, Debug)]
enum OpenJournalState {
    Pending,
    // OPENED or REJECTED is the sole replayable message. The initial
    // authorization challenge has its own deadline and must never replay.
    Completed(Utf8Bytes),
    Tombstone,
}

#[derive(Debug)]
struct OpenJournalEntry {
    canonical: RequestFingerprint,
    operation_id: Box<str>,
    /// The fixed request charge admitted by `observe_request`, retained so that
    /// reclamation releases exactly what the entry reserved.
    request_bytes: usize,
    response_bytes: usize,
    state: OpenJournalState,
}

#[derive(Debug)]
enum OpenJournalObservation {
    New,
    PendingDuplicate,
    CompletedDuplicate(Utf8Bytes),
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
    entries: BTreeMap<Arc<str>, OpenJournalEntry>,
    /// The message IDs of each stream's entries, in the order they arrived.
    /// The first reserves its stream for the whole session, also once it is
    /// rejected or compacted. Every OPEN, STREAM_FORGET and status asks by
    /// stream, and the journal can hold thousands of entries.
    /// Share the ID with the primary index and keep the usual single
    /// request inline. Several requests may still name the same stream.
    by_stream: BTreeMap<u64, smallvec::SmallVec<[Arc<str>; 1]>>,
    active_entries: usize,
    tombstones: usize,
    used_bytes: usize,
    max_active_entries: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl OpenJournal {
    fn new(max_active_entries: usize, max_bytes: usize) -> Self {
        Self::new_with_entry_limit(max_active_entries, M2_OPEN_JOURNAL_MAX_ENTRIES, max_bytes)
    }

    fn new_with_entry_limit(
        max_active_entries: usize,
        max_entries: usize,
        max_bytes: usize,
    ) -> Self {
        Self {
            entries: BTreeMap::new(),
            by_stream: BTreeMap::new(),
            active_entries: 0,
            tombstones: 0,
            used_bytes: 0,
            max_active_entries: max_active_entries.max(1),
            max_entries: max_entries.max(1),
            max_bytes,
        }
    }

    #[cfg(test)]
    fn observe(
        &mut self,
        message_id: &str,
        canonical: &[u8],
        stream_id: u64,
        operation_id: &str,
    ) -> Result<OpenJournalObservation, OpenJournalError> {
        self.observe_request(
            message_id,
            RequestFingerprint::from_encoded(canonical),
            stream_id,
            operation_id,
        )
    }

    fn observe_request(
        &mut self,
        message_id: &str,
        canonical: RequestFingerprint,
        stream_id: u64,
        operation_id: &str,
    ) -> Result<OpenJournalObservation, OpenJournalError> {
        if let Some(entry) = self.entries.get(message_id) {
            if entry.canonical != canonical {
                return Err(OpenJournalError::ConflictingMessage);
            }
            return Ok(match &entry.state {
                OpenJournalState::Pending => OpenJournalObservation::PendingDuplicate,
                OpenJournalState::Completed(response) => {
                    OpenJournalObservation::CompletedDuplicate(response.clone())
                }
                OpenJournalState::Tombstone => OpenJournalObservation::Tombstone,
            });
        }
        // Keep the total retained table bounded by the tombstone budget.  An
        // active entry consumes one of the same fixed slots that its future
        // tombstone needs, so every admitted stream can still complete
        // STREAM_FORGET without discovering that no retention slot remains.
        if self.active_entries >= self.max_active_entries || self.entries.len() >= self.max_entries
        {
            return Err(OpenJournalError::Capacity);
        }
        let charge = M2_OPEN_JOURNAL_ENTRY_OVERHEAD
            .checked_add(message_id.len())
            .and_then(|value| value.checked_add(canonical.encoded_len()))
            .and_then(|value| value.checked_add(operation_id.len()))
            .ok_or(OpenJournalError::Capacity)?;
        if charge > self.max_bytes.saturating_sub(self.used_bytes) {
            return Err(OpenJournalError::Capacity);
        }
        let message_id: Arc<str> = Arc::from(message_id);
        self.entries.insert(
            Arc::clone(&message_id),
            OpenJournalEntry {
                canonical,
                operation_id: operation_id.into(),
                request_bytes: charge,
                response_bytes: 0,
                state: OpenJournalState::Pending,
            },
        );
        self.by_stream
            .entry(stream_id)
            .or_default()
            .push(message_id);
        self.active_entries += 1;
        self.used_bytes += charge;
        Ok(OpenJournalObservation::New)
    }

    fn response_charge(
        &self,
        message_id: &str,
        encoded_len: usize,
    ) -> Result<usize, OpenJournalError> {
        let response_bytes = M2_OPEN_JOURNAL_RESPONSE_OVERHEAD
            .checked_add(encoded_len)
            .ok_or(OpenJournalError::Capacity)?;
        let Some(entry) = self.entries.get(message_id) else {
            return Err(OpenJournalError::MissingMessage);
        };
        if !matches!(&entry.state, OpenJournalState::Pending) {
            return Err(OpenJournalError::ConflictingResponse);
        }
        if response_bytes > self.max_bytes.saturating_sub(self.used_bytes) {
            return Err(OpenJournalError::Capacity);
        }
        Ok(response_bytes)
    }

    fn complete(&mut self, message_id: &str, response: Utf8Bytes) -> Result<(), OpenJournalError> {
        let response_bytes = self.response_charge(message_id, response.len())?;
        let entry = self
            .entries
            .get_mut(message_id)
            .ok_or(OpenJournalError::MissingMessage)?;
        entry.response_bytes = response_bytes;
        entry.state = OpenJournalState::Completed(response);
        self.used_bytes += response_bytes;
        Ok(())
    }

    fn compact(&mut self, message_id: &str) -> Result<(), OpenJournalError> {
        let Some(entry) = self.entries.get_mut(message_id) else {
            return Ok(());
        };
        if matches!(entry.state, OpenJournalState::Tombstone) {
            return Ok(());
        }
        if self.tombstones >= self.max_entries {
            return Err(OpenJournalError::TombstoneCapacity);
        }
        self.used_bytes = self.used_bytes.saturating_sub(entry.response_bytes);
        entry.response_bytes = 0;
        entry.state = OpenJournalState::Tombstone;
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
        let Some(retained) = self.by_stream.get_mut(&stream_id) else {
            return 0;
        };
        let mut released = 0;
        retained.retain(|id| {
            let std::collections::btree_map::Entry::Occupied(slot) =
                self.entries.entry(Arc::clone(id))
            else {
                return true;
            };
            if slot.get().operation_id.as_ref() != operation_id {
                return true;
            }
            let entry = slot.remove();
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
            false
        });
        if retained.is_empty() {
            self.by_stream.remove(&stream_id);
        } else if retained.len() <= retained.capacity() / 4 {
            retained.shrink_to_fit();
        }
        released
    }

    fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// The distinct stream IDs of the retained entries, lowest first, at
    /// most `limit` of them.
    fn stream_ids(&self, limit: usize) -> impl Iterator<Item = u64> + '_ {
        self.by_stream.keys().copied().take(limit)
    }

    fn stream_message_is_reserved_by_other(&self, stream_id: u64, message_id: &str) -> bool {
        self.by_stream
            .get(&stream_id)
            .and_then(|retained| retained.first())
            .is_some_and(|first_message_id| first_message_id.as_ref() != message_id)
    }

    fn retained_operation_matches(&self, stream_id: u64, operation_id: &str) -> Option<bool> {
        let mut found = false;
        let retained = self.by_stream.get(&stream_id)?;
        for entry in retained.iter().filter_map(|id| self.entries.get(id)) {
            if !matches!(&entry.state, OpenJournalState::Tombstone) {
                found = true;
                if entry.operation_id.as_ref() == operation_id {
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

/// One validated, encoded challenge. Retries share the original wire bytes
/// and deadline. The stream takes the nonce and ID only on queue admission.
struct PendingAuthorizationRefresh {
    stream_id: u64,
    challenge_id: String,
    nonce: String,
    encoded: Message,
    auth_deadline: DualDeadline,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct PendingCarrierControl {
    /// A writer refusal or urgent feedback waiting behind same-stream output
    /// arms the early wake. Other ACKs continue to coalesce until a terminal,
    /// read or maintenance turn.
    retry_on_capacity: bool,
    acknowledged: Option<u64>,
    /// An absolute limit, including bytes released since the last send.
    /// Two carriers can owe the same update across a socket change.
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
    // Pending duplicates must reproduce the entire authenticated envelope.
    terminal_ack: Option<tunnel_protocol::HttpTerminalAck>,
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
        writer_failure_announced: Default::default(),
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
    fn absorb(&mut self, other: Self) {
        if let Some(acknowledged) = other.acknowledged {
            self.record_ack(acknowledged);
        }
        if let Some(limit) = other.window_limit {
            self.record_window_limit(limit);
        }
    }

    fn record_ack(&mut self, acknowledged: u64) {
        self.acknowledged = Some(
            self.acknowledged
                .map_or(acknowledged, |current| current.max(acknowledged)),
        );
    }

    fn record_window(&mut self, current: u64, released_bytes: usize) -> Result<(), ClientError> {
        if released_bytes == 0 {
            return Ok(());
        }
        let released = u64::try_from(released_bytes)
            .map_err(|_| ClientError::Protocol("receive byte counter exhausted".to_owned()))?;
        let base = self.window_limit.unwrap_or(current).max(current);
        self.window_limit = Some(
            base.checked_add(released)
                .ok_or_else(|| ClientError::Protocol("receive credit exhausted".to_owned()))?,
        );
        Ok(())
    }

    fn record_window_limit(&mut self, limit: u64) {
        self.window_limit = Some(
            self.window_limit
                .map_or(limit, |current| current.max(limit)),
        );
    }

    const fn is_empty(self) -> bool {
        self.acknowledged.is_none() && self.window_limit.is_none()
    }
}

fn has_pending_output_for_stream(pending_outputs: &PendingOutputs, stream_id: u64) -> bool {
    pending_outputs
        .iter()
        .any(|output| output.stream_id == stream_id)
}

fn should_ack_incoming_frame(kind: FrameKind) -> bool {
    matches!(kind, FrameKind::Data | FrameKind::Fin | FrameKind::Reset)
}

#[derive(Debug)]
struct M2Stream {
    // The sole export property needed after OPEN. Capture its value
    // once at admission and keep the same canary through every refresh.
    device_canary: Option<Box<str>>,
    operation_id: String,
    service_id: String,
    operation: String,
    auth: AuthContext,
    sequence: StreamState,
    /// Contiguous input awaiting authorization. Frames above a gap still
    /// belong to the sequence layer and are charged only there.
    pending: tunnel_protocol::StreamQueue<BufferedInput>,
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
    http: Option<Box<DeviceHttpState>>,
    /// Present only for a filesystem stream: the live authorization the
    /// provider reads before every host call.
    ///
    /// The connector confirms and invalidates it from the same places it moves
    /// `auth` below, so the provider's recheck after a queue wait sees exactly
    /// what the actor sees, without the provider ever holding the actor's lock
    /// or caching a decision.
    stream_authority: Option<std::sync::Arc<dyn StreamAuthorityHandle>>,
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

// A DATA frame usually completes exactly one record. Spill only when
// several records arrive in one frame.
type EchoResponses = smallvec::SmallVec<[Vec<u8>; 1]>;

/// Consume as many complete length-prefixed echo records as are available.
/// The buffer is the logical stream reassembly buffer, so an outer DATA frame
/// may contain a record tail, a complete record, and the start of the next
/// record.  Only the incomplete suffix remains retained after this function.
fn parse_echo_records(
    buffer: &mut Vec<u8>,
    expected: &mut Option<usize>,
    canary: &str,
    payload: Vec<u8>,
) -> Result<EchoResponses, ()> {
    if buffer.is_empty() {
        *buffer = payload;
    } else {
        // Four final bytes complete a maximum record. Avoid doubling the
        // allocation for this tail, and make room for the canary once.
        if buffer.len().saturating_add(payload.len()) >= MAX_PAYLOAD_LEN {
            buffer.reserve_exact(payload.len() + canary.len());
        }
        buffer.extend_from_slice(&payload);
    }
    let mut responses = EchoResponses::new();
    let mut response_bytes = 0_usize;
    let mut cursor = 0;
    loop {
        let available = buffer.len() - cursor;
        let record_length = match *expected {
            Some(length) => length,
            None => {
                if available < M2_RECORD_HEADER_BYTES {
                    break;
                }
                let header = &buffer[cursor..cursor + M2_RECORD_HEADER_BYTES];
                let length =
                    u32::from_be_bytes(header.try_into().expect("complete record header")) as usize;
                if length > M2_MAX_RECORD_BYTES {
                    return Err(());
                }
                length
            }
        };
        let complete_length = M2_RECORD_HEADER_BYTES.saturating_add(record_length);
        if available < complete_length {
            *expected = Some(record_length);
            break;
        }
        *expected = None;
        let response_length = canary.len().saturating_add(record_length);
        if response_length > M2_MAX_RECORD_BYTES.saturating_add(M2_MAX_CANARY_BYTES) {
            return Err(());
        }
        let total_response_length = M2_RECORD_HEADER_BYTES.saturating_add(response_length);
        response_bytes = response_bytes.saturating_add(total_response_length);
        if response_bytes > M2_MAX_RESPONSE_BATCH_BYTES {
            return Err(());
        }
        if cursor == 0 && available == complete_length {
            // Reuse the received allocation, leaving no full-size buffer
            // pinned to a quiet stream. No following record can fail.
            let mut response = std::mem::take(buffer);
            if !canary.is_empty() {
                response.reserve_exact(canary.len());
                response.resize(total_response_length, 0);
                let start = M2_RECORD_HEADER_BYTES + canary.len();
                response.copy_within(M2_RECORD_HEADER_BYTES..complete_length, start);
                response[..M2_RECORD_HEADER_BYTES]
                    .copy_from_slice(&(response_length as u32).to_be_bytes());
                response[M2_RECORD_HEADER_BYTES..start].copy_from_slice(canary.as_bytes());
            }
            responses.push(response);
            return Ok(responses);
        }
        let mut response = Vec::with_capacity(total_response_length);
        response.extend_from_slice(&(response_length as u32).to_be_bytes());
        response.extend_from_slice(canary.as_bytes());
        let body_start = cursor + M2_RECORD_HEADER_BYTES;
        let body_end = cursor + complete_length;
        response.extend_from_slice(&buffer[body_start..body_end]);
        responses.push(response);
        cursor += complete_length;
    }
    if cursor > 0 {
        let remaining = buffer.len() - cursor;
        if remaining == 0 {
            *buffer = Vec::new();
        } else if remaining < buffer.capacity() / 2 {
            *buffer = buffer[cursor..].to_vec();
        } else {
            buffer.copy_within(cursor.., 0);
            buffer.truncate(remaining);
        }
    }
    if buffer.len() > M2_MAX_REASSEMBLY_BYTES {
        return Err(());
    }
    Ok(responses)
}

impl M2Stream {
    /// The whole request is here, and it was at most [`SMALL_REQUEST`].
    fn whole_small_request(&self) -> bool {
        let request = self.sequence.direction(Direction::RelayToConnector);
        request.receive_terminal_sequence() == Some(request.recv_contiguous())
            && request.received_bytes() <= SMALL_REQUEST
    }

    fn can_refresh_authorization(&self) -> bool {
        matches!(
            self.operation.as_str(),
            "echo_stream" | HTTP_FORWARD_OPERATION | FS_STREAM_OPERATION
        ) && self.auth.is_current()
    }

    fn is_streaming(&self) -> bool {
        self.operation == "echo_stream"
    }

    fn is_echo(&self) -> bool {
        matches!(self.operation.as_str(), "echo" | "echo_stream")
    }

    fn canary_len(&self) -> usize {
        self.device_canary.as_deref().map_or(0, str::len)
    }

    /// Count only the extra bytes that completing this input would
    /// introduce. Inspect length prefixes across the reassembly boundary
    /// without consuming bytes or allocating responses while blocked.
    /// Return the full growth and the longest input prefix whose
    /// expansion fits one progress turn. Still validate the entire batch:
    /// malformed records must reach the parser's stream-local RESET.
    fn echo_growth(&self, payload: &[u8], progress_limit: usize) -> (usize, usize) {
        let width = self.canary_len();
        if width == 0 || !self.is_streaming() {
            return (width, payload.len());
        }
        let prefix = &self.record_buffer;
        let length = prefix.len() + payload.len();
        let mut cursor = 0;
        let mut growth = 0;
        let mut progress_end = 0;
        while cursor + M2_RECORD_HEADER_BYTES <= length {
            let header = std::array::from_fn(|i| {
                let index = cursor + i;
                if index < prefix.len() {
                    prefix[index]
                } else {
                    payload[index - prefix.len()]
                }
            });
            let body = u32::from_be_bytes(header) as usize;
            if body > M2_MAX_RECORD_BYTES {
                return (0, payload.len());
            }
            cursor += M2_RECORD_HEADER_BYTES + body;
            if cursor > length {
                break;
            }
            growth += width;
            if cursor + growth > M2_MAX_RESPONSE_BATCH_BYTES {
                return (0, payload.len());
            }
            if growth <= progress_limit {
                progress_end = cursor - prefix.len();
            }
        }
        (
            growth,
            if growth <= progress_limit {
                payload.len()
            } else {
                progress_end
            },
        )
    }

    /// One input frame can complete several records, or finish a record
    /// larger than this stream's replay allowance. Neither guarantees that
    /// the echo can be emitted in full before another ACK or credit update.
    fn echo_data_room(&self) -> usize {
        let sent = self.sequence.direction(Direction::ConnectorToRelay);
        let limits = sent.limits();
        if sent.replay_len() >= limits.max_replay_frames {
            return 0;
        }
        let credit = sent.send_credit().saturating_sub(sent.sent_bytes());
        limits
            .max_replay_bytes
            .saturating_sub(sent.replay_bytes())
            .min(usize::try_from(credit).unwrap_or(usize::MAX))
            .min(MAX_PAYLOAD_LEN)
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

/// The code of a relay's REJECTED for a whole session when it stops in order.
const RELAY_STOPPING_CODE: &str = "SHUTDOWN";
/// The code of one that lets this device go before it stops.
const RELAY_LET_GO_CODE: &str = "LET_GO";

struct M2Actor {
    config: SessionConfig,
    transport: Option<crate::device_transport::DeviceTransport>,
    /// Immutable HTTP window mode accepted from this session's WELCOME.
    http_window: tunnel_protocol::HttpWindow,
    /// Whether both sides selected the separately negotiated 32 MiB pool.
    http_window_large_pool: bool,
    /// Whether both sides allow framing room on the 1 MiB grant.
    http_window_framing: bool,
    /// Whether both sides selected the additive one-RTT HTTP opening profile.
    http_open_enabled: bool,
    /// Whether both sides selected the explicit owner-local 256-stream
    /// profile. This is separate from the v1 reservation capability so a
    /// standard session never inherits the larger actor tables.
    http_open_256_enabled: bool,
    /// Whether larger declared POSTs can also use an opening offer.
    http_open_uploads: bool,
    /// Whether the owner can raise a large reply's credit after its head.
    http_response_growth: bool,
    /// Whether both sides selected compressed HTTP bodies, and what became
    /// of each stream's marker.
    http_body_zstd: SessionBodyZstd,
    /// Whether the owner selected the HTTP stream-reclaim notice as part of
    /// the exact small-256 profile. Legacy sessions never emit it.
    http_reclaim_enabled: bool,
    /// The owner may duplicate its exact response FIN ACK on control.
    http_terminal_ack_enabled: bool,
    /// Session-scoped rotation roster bound. Legacy and incompatible peers
    /// retain the 128-entry wire/replay shape even when this exit is
    /// configured for small-256.
    max_roster_entries: usize,
    session: SessionInfo,
    owner_id: Arc<str>,
    owner_fence: Option<OwnerFenceState>,
    rotation: RotationState,
    control_queue: OutboundQueue,
    control_queue_counts: crate::ControlQueueCounts,
    pending_critical_controls: VecDeque<PendingCriticalControl>,
    pending_critical_control_bytes: usize,
    data_budget: Arc<QueueBudget>,
    events: mpsc::Sender<ActorEvent>,
    /// Registered in-process HTTP exports and their diagnostics.
    service_registry: Box<dyn ServiceRegistry>,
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
    /// The owner's WELCOME listed `rotate-warm-candidate-v1`.
    warms_candidates: bool,
    /// The owner's WELCOME listed `idle-data-park-v1`.
    idle_park_selected: bool,
    /// The data socket was retired for idle park; control stays up.
    data_parked: bool,
    /// A DATA_WAKE dial is in flight or waiting for DATA_READY.
    pending_wake: Option<DataWake>,
    /// Filler for the newest rotation attempt, from its PREPARE until the
    /// next one. Only on a session that negotiated it.
    candidate_warm: Option<CandidateWarm>,
    warm_totals: Arc<WarmTotals>,
    recovery: Option<Box<RecoveryRuntime>>,
    /// Retain the completed recovery handshake until its immutable episode
    /// deadline so duplicate READY/SNAPSHOT requests can be answered from the
    /// same bounded messages after activation.
    completed_recovery: Option<Box<RecoveryRuntime>>,
    control_journal: Option<ControlJournal>,
    rotation_journal: Option<ControlJournal>,
    rotation_journal_attempt: Option<RotationAttemptIdentity>,
    rotation_journal_deadline_ms: Option<u64>,
    rotation_prepare_message_id: Option<String>,
    phase_ids: RotationPhaseMessageIds,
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
    streams: LiveStreams,
    open_journal: OpenJournal,
    // Parsed deferred OPEN trees are charged in a separate pool from the
    // canonical wire journal and released by their owned reservation token.
    pending_open_budget: Arc<QueueBudget>,
    pending_open: Option<PendingOpen>,
    // The head is retried atomically; later OPENs retain their receive-time
    // operation deadlines in FIFO order and are bounded by max_streams.
    pending_open_queue: VecDeque<PendingOpen>,
    openings: HttpOpenings,
    // Keep only the first challenge blocked by the writer. Other streams
    // keep their existing deadlines and get a nonce when space returns.
    pending_authorization_refresh: Option<PendingAuthorizationRefresh>,
    // Reuse the sorted batch only while the control writer is blocked.
    remaining_http_refreshes: Option<DueRefreshes>,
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
    pending_outputs: PendingOutputs,
    pending_output_bytes: usize,
    // A frame can complete multiple records. Keep all unframed responses
    // charged while the first one tries to take a second, encoded copy.
    unframed_echo_bytes: usize,
    // Smallest expansion waiting in an already charged input queue.
    pending_echo_growth: Option<usize>,
    peer_fence: Option<Arc<FenceSnapshot>>,
    local_fence: Option<Arc<FenceSnapshot>>,
    sent_drain_proof: bool,
    quiesce: QuiesceStep<RotateQuiesce>,
    pending_retire: Option<RotateRetire>,
    pending_forgets: BTreeMap<u64, PendingStreamForget>,
    /// Reclaimed HTTP stream IDs accepted by the actor but not yet accepted
    /// by the noncritical control writer. Kept sorted for deterministic
    /// bounded batches and retried on the ordinary deadline tick.
    pending_http_reclaims: BTreeSet<u64>,
    /// Streams whose waiting reader may have something to read. Emptied at
    /// the end of every turn; see `serve_due_readers`.
    due_readers: Vec<u64>,
    /// Ended streams that owe their carrier nothing any more; see
    /// `refresh_forget_proofs_of`.
    due_proofs: Vec<u64>,
    /// A frame of this turn changed the status; see `publish_frame_status`.
    status_due: bool,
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
    read_gate_probe: Option<WriterTestGate>,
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
    recoveries_completed: u64,
    /// Sockets this session declared dead by the receive deadline.
    socket_receive_timeouts: u64,
    /// The relay said that it ends this session because it is stopping: the
    /// scope of the error to come.
    relay_stopping: Option<&'static str>,
    /// Late DATA_READY messages ignored because they named the rotation
    /// candidate this attempt had already closed
    /// (`is_closed_rotation_candidate_ready`; task row E1-63, item 5).
    late_candidate_readiness_ignored: u64,
    /// See [`ConnectionStatus::unneeded_resets`].
    unneeded_resets: u64,
    /// The filesystem mutation ledger, summed over completed exchanges.
    ///
    /// Folded in exactly once from the completed report slot at retirement or
    /// from `HttpActorRequest::Done`, then retained in every status snapshot.
    status_projection: Box<dyn StatusProjection>,
    status: watch::Sender<ConnectionStatus>,
    cancellation: CancellationToken,
    control_local_addr: Option<std::net::SocketAddr>,
}

struct PendingCriticalControl {
    message: Message,
    deadline: DualDeadline,
    bytes: usize,
}

/// How many more queued messages one turn of the session's loop handles, and
/// for how long after its begin it starts another. Control (a revocation is
/// one) and the deadlines wait for the message in hand, as they always did,
/// and for no more than this time besides. A stop is looked for before each
/// message.
const READY_BATCH: usize = 16;
const READY_TIME: Duration = Duration::from_micros(250);
/// The largest request, head and body, whose last ACK may wait for the answer.
/// The relay keeps the bytes until then: 256 calls are 512 KiB of its 64 MiB
/// at the largest window, 64 are 128 KiB of its 4 MiB at the smallest.
const SMALL_REQUEST: u64 = 2 * 1024;

mod admission;
mod authorization_refresh;
use authorization_refresh::{DueRefreshes, wait_for_refresh_capacity};
mod offer_renewal;
mod reserved_openings;
use admission::{Admission, AdmissionEvent};
mod recovery_state;
use recovery_state::{RecoveryEvent, RecoveryProgress};
mod rotation_steps;
use rotation_steps::{QuiesceEvent, QuiesceStep, RotationPhaseMessageIds};

mod control_io;
mod cursor_report;
mod data_io;
mod handshake;
mod rotation;
mod session_loop;
mod streams;

pub(crate) use handshake::connect_m2;
use handshake::*;
use session_loop::*;

#[cfg(test)]
mod tests;
