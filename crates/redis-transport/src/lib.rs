//! One bounded RESP2 transport for Redis and Valkey.
//!
//! The crate knows whether a command has left and what Redis answered.  What
//! that means, for example whether a caller is authorized or a lease still
//! holds, is its user's to decide.  It never sends a command twice by itself,
//! except a prepared script's source once after a complete top-level
//! `NOSCRIPT`. Eligible scripts reserve that error for Redis.
//!
//! The relay catalog and public store use it for their Redis connections.
#![forbid(unsafe_code)]

mod batch_reads;
mod connect;
mod decode;
mod diagnostics;
mod error;
mod inbox;
mod lease;
mod line;
mod mget_snapshot;
mod mode_contract;
mod modes;
mod monitor;
mod owner;
mod pipeline;
mod pubsub;
mod recycle;
mod replication;
mod reply;
mod reply_control;
mod request;
mod script;
mod script_debug;
mod shared;
mod tracking;
mod words;

mod atomics {
    pub(crate) use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering, fence};
}

pub use batch_reads::{BatchLimits, DrainStop, OpKind, QueuedOp, cancel_at, drain_reads};
pub use connect::{ConnectConfig, Dial, Endpoint, Factory, Fresh, Login, Stream, Verified, Verify};
pub use decode::Decode;
pub use diagnostics::{Diagnostics, DiagnosticsSnapshot, Gauge, Reasons, TimingSummary};
pub use error::{Error, ErrorLine, Kind, Sent, ServerError, Stage, TlsFailure, Violation};
pub use lease::{LeaseConfig, Leased, Leases};
pub use mget_snapshot::{
    Isolation, Member, Plan, Projected, SnapshotError, SnapshotLimits, SnapshotRead,
    SnapshotScratch, encode_shared, execute_snapshot, plan, plan_and_encode_into, project,
    project_borrowed, project_into, shared_cost, unshared_cost,
};
pub use mode_contract::{ClientMode, Shutdown, ShutdownOutcome, ShutdownSave};
pub use modes::Exclusive;
pub use monitor::{Monitor, MonitorConfig, MonitorRecord};
pub use owner::{Owner, OwnerConfig, OwnerStats, RetryPolicy};
pub use pipeline::{
    Admission, Held, InFlight, Occupied, PipelineLimits, Queued, bounded_request, command_len,
    encode_command, encode_prefixed, prefixed_command_len,
};
pub use pubsub::{PubSub, PubSubConfig, PubSubFamily, PubSubFrame, PubSubFrameKind, PubSubMode};
pub use replication::{
    PsyncCursor, ReplicationAck, ReplicationChunk, ReplicationChunkKind, ReplicationId,
    ReplicationLimits, ReplicationRequest, ReplicationResponse, ReplicationSession,
    SnapshotFraming,
};
pub use reply::{ReplyLimits, Value, Values};
pub use reply_control::{
    ReplyControl, ReplyControlConfig, ReplyControlOutcome, ReplyMode, ReplyUnconfirmed,
};
pub use request::{Place, Reply, Request};
pub use script::{PreparedScript, Script};
pub use script_debug::{
    ScriptDebugConfig, ScriptDebugError, ScriptDebugEvent, ScriptDebugFrame, ScriptDebugMode,
    ScriptDebugPersistence, ScriptDebugPhase, ScriptDebugReply, ScriptDebugSession,
    ScriptDebugStatus,
};
pub use shared::{Shared, SharedConfig};
pub use tracking::{
    Invalidation, InvalidationConnection, InvalidationLifecycle, InvalidationReader,
    TrackingConfig, TrackingData, TrackingMode, TrackingOptions, TrackingPair,
};

/// Share a stream whose server the caller has already verified.  For tests
/// and measurements: everybody else has a [`Factory`].
#[doc(hidden)]
pub fn share_verified<S>(stream: S, config: SharedConfig) -> Shared
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
{
    Shared::start(stream, config)
}

#[cfg(test)]
mod live_tests;
