#![forbid(unsafe_code)]
//! Typed, bounded wire contracts for Agent Tunnel.
//!
//! Socket attachment/authentication code owns session and data-context
//! validation.  This crate provides the fixed binary frame codec, strict
//! bounded JSON control messages, and pure per-stream sequence/credit state.

/// Device control profile for mTLS WebSockets and MASQUE associations.
pub const CONTROL_SUBPROTOCOL: &str = "agent-tunnel.control.v1";
/// Device data profile for mTLS WebSockets and MASQUE associations.
pub const DATA_SUBPROTOCOL: &str = "agent-tunnel.data.v1";
/// A HELLO capability. The exit can split an HTTP response record across
/// DATA frames even when OPEN grants less than one full record of credit.
pub const HTTP_WINDOW_SPLIT_FEATURE: &str = "http-window-split-v1";
/// Negotiated cluster owner fencing capability in `HELLO` and `WELCOME`.
pub const OWNER_FENCING_FEATURE: &str = "owner-fencing-v1";
/// Target byte budget when coalescing queued frames into one TLS record write.
pub const WRITE_BATCH_BYTES: usize = 16 * 1024;

/// Optional HTTP credit ceilings in HELLO, ordered smallest first. A
/// constrained exit can ask for less credit. No feature can raise the
/// owner's own limit and old owners can ignore these identifiers.
pub const HTTP_WINDOW_CAPS: [(&str, usize); 4] = [
    ("http-window-max-8k-v1", 8 * 1024),
    ("http-window-max-16k-v1", 16 * 1024),
    ("http-window-max-32k-v1", 32 * 1024),
    ("http-window-max-64k-v1", 64 * 1024),
];

pub mod http_body;
pub mod http_open;
pub mod http_window;
pub use http_body::{HTTP_BODY_ZSTD_FEATURE, HTTP_BODY_ZSTD_KEY, HTTP_BODY_ZSTD_V1};
pub use http_window::{
    HTTP_RESPONSE_GROWTH_FEATURE, HTTP_WINDOW_FRAMING_FEATURE, HTTP_WINDOW_LARGE_POOL_FEATURE,
    HttpWindow,
};

/// The canonical 64 lowercase hex digits of a wire digest or proof nonce.
/// Write straight into the final string without formatting each byte into
/// a separate allocation.
#[must_use]
pub fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

pub mod congestion;
pub mod control;
pub mod control_journal;
pub mod device_proof;
pub mod frame;
#[cfg(feature = "network")]
pub mod network;
pub mod open_refusal;
pub mod owner_fencing;
pub mod replay;
pub mod rotation;
mod rotation_attempt;
pub mod rotation_control;
pub mod sequence;
mod stream_queue;
pub mod tcp_ceiling;
pub mod warm;

pub use stream_queue::StreamQueue;

pub use control::{
    AuthorizationChallenge, AuthorizationConfirmed, AuthorizationInvalidated,
    CONTROL_IDENTITY_REJECTED_CLOSE_CODE, CONTROL_IDENTITY_REJECTED_CLOSE_REASON,
    CONTROL_OWNER_BUSY_CLOSE_CODE, CONTROL_OWNER_BUSY_CLOSE_REASON,
    CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_CODE, CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_REASON, Cancel,
    Control, ControlError, ControlMessage, DEVICE_CONTROL_IDLE_TIMEOUT,
    DEVICE_CONTROL_PING_INTERVAL, DataPark, DataParked, DataReady, DataWake, GoAway, Hello,
    HttpOpenOffer, HttpStreamForget, HttpTerminalAck, IDLE_DATA_PARK_FEATURE,
    IDLE_DATA_PARK_LAZY_FEATURE, MAX_AUTHORIZATION_MESSAGE_BYTES, MAX_CONTROL_MESSAGE_BYTES,
    MAX_RESULT_DETAIL_BYTES, Message, Open, Opened, Ping, Pong, PrincipalSessionsEnd, Rejected,
    ResultDetail, ResultStatus, RotationPolicy, ServiceAdvertisement, StreamReclaimed, Welcome,
    decode_control, decode_control_with_roster_limit, encode_control,
    encode_control_with_roster_limit,
};
pub use frame::{
    DataContext, Frame, FrameError, FrameKind, HEADER_LEN, MAGIC, MAX_FRAME_LEN, MAX_PAYLOAD_LEN,
    PROTOCOL_MAJOR, decode, encode, reset_reason,
};
pub use owner_fencing::{
    MAX_OWNER_FENCE_HANDSHAKE_REMAINING_MS, MAX_OWNER_FENCE_REMAINING_MS,
    MAX_OWNER_FENCING_MESSAGE_BYTES, OwnerFence, OwnerFenceError, OwnerFencePhase, OwnerFenceState,
    OwnerFenced,
};
pub use rotation_control::{
    DataAttachmentPurpose, MAX_NEGOTIATED_REPLAY_RANGES, MAX_NEGOTIATED_ROTATION_ROSTER_ENTRIES,
    MAX_ROTATION_ROSTER_ENTRIES, ROTATE_CANDIDATE_FAILED_FEATURE, ROTATE_CANDIDATE_FAILED_REASONS,
    ROTATE_WARM_CANDIDATE_FEATURE, ROTATION_ROSTER_256_FEATURE, RecoveryBegin, RecoveryClosed,
    RecoverySide, Resume, ResumeStage, Resumed, RotateAbort, RotateAborted, RotateCandidateFailed,
    RotateCommit, RotateCommitted, RotateComplete, RotateDrained, RotateFrozen, RotatePrepare,
    RotateQuiesce, RotateRequest, RotateRetire, RotateRetired, RotateWarm, StreamForget,
    combined_closure_digest, negotiated_rotation_roster_limit,
};
pub use sequence::{
    Direction, DirectionSnapshot, DirectionState, ReceiveDisposition, RecoveryPlan, RecoveryRanges,
    SequenceError, SequenceLimits, SequenceRange, StreamSnapshot, StreamState, Terminal,
};
pub use warm::{
    MAX_WARM_ATTEMPT_BYTES, MAX_WARM_FILL_LEN, WARM_HEADER_LEN, WARM_WRITE_LIMIT, WarmError,
    WarmFinish, WarmHeader, WarmKind, WarmProgress, WarmRead, WarmReceiver, WarmSender, WarmStats,
    is_warm_message,
};
