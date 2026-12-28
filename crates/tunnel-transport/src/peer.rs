//! Reusable, bounded HTTP transport for authenticated relay peers.
//!
//! This module owns the connection lifecycle and body chunk accounting.
//! Peers use HTTP/3 over QUIC unless a deployment chose one of the TCP
//! carriers in [`tcp`], which share the pool, limits, identity rotation, pin
//! revocation and drain here.  It deliberately does not know about relay ownership,
//! tenants, Redis, or application routing.  A caller supplies a policy which
//! is evaluated after the peer certificate has been verified and before a
//! request body is admitted.

mod choice;
mod client;
mod config;
mod connection;
mod drain;
mod pool;
mod server;
mod streams;
mod tcp;
mod wire;

#[cfg(test)]
#[path = "peer_resolver_lifecycle_tests.rs"]
mod resolver_lifecycle_tests;
#[cfg(test)]
mod tests;

pub use client::PeerClient;
pub use config::{
    DEFAULT_PEER_BODY_CHUNK_BYTES, DEFAULT_PEER_CONNECTION_BODY_BYTES, DEFAULT_PEER_CONNECTIONS,
    DEFAULT_PEER_DESTINATIONS, DEFAULT_PEER_HANDSHAKE_TIMEOUT, DEFAULT_PEER_HEADER_BYTES,
    DEFAULT_PEER_STREAM_BODY_BYTES, DEFAULT_PEER_STREAM_TIMEOUT, DEFAULT_PEER_STREAM_WINDOW_BYTES,
    DEFAULT_PEER_STREAMS_PER_CONNECTION, PEER_KEEP_ALIVE_INTERVAL, PEER_LIVENESS_TIMEOUT,
    PeerBodyChunk, PeerCongestion, PeerDestination, PeerHandlerFuture, PeerOpenProgress,
    PeerPinSnapshot, PeerPolicyRejected, PeerPoolConnectionStats, PeerPoolStats,
    PeerRequestHandler, PeerRequestPolicy, PeerTransportError, PeerTransportLimits,
    PeerTransportOpenStage, SharedPeerPins,
};
pub use connection::{
    LOCAL_IDENTITY_RETIRED_CODE, LOCAL_IDENTITY_RETIRED_REASON, PeerConnectionHandle,
};
pub use drain::{PeerServerConnectionStats, PeerServerDiagnostics, PeerServerStats};
pub use mesh_transport::pins::MAX_DYNAMIC_PEER_PINS;
pub use pool::MAX_ROTATION_DRAINING_CONNECTIONS;
pub use server::{PeerServer, serve_peer};
pub use streams::{
    PeerClientRecv, PeerClientSend, PeerClientStream, PeerServerRecv, PeerServerSend,
    PeerServerStream,
};
pub use tcp::{PeerCarrier, PeerTcpListener, UnknownPeerCarrier};

use client::Dialed;
use config::{
    CAPACITY_RELEASE_GRACE, VerifyPinSnapshot, configure_quic_connection, map_probe_error,
    stream_budgets, with_checkout_deadline,
};
#[cfg(test)]
use config::{DEFAULT_PEER_DRAIN_TIMEOUT, DEFAULT_PEER_IDLE_TIMEOUT};
use connection::{
    CONNECTION_JOIN_QUEUE, ClientConnection, ClientConnectionEvent, ClientConnectionEvents,
    ConnectionHandleLease, ConnectionIdleEviction, DrainOutcome, FORCED_JOIN_GRACE, PeerLink,
    RequestSender, drain_peer_tasks, drain_peer_tasks_with_grace,
    drain_peer_tasks_without_recording_task_errors, join_handle_until, join_handle_until_bounded,
    observe_h2_goaway, publish_client_connection_event, remote_goaway_observed, spawn_pin_watcher,
    supervise_client_connection,
};
#[cfg(test)]
use connection::{
    ClientConnectionPhase, JoinRequest, LocalCloseCause, after_stream_wait, record_connection_use,
};
use drain::{
    ConnectionDrain, DiagnosticsSlot, DrainEvent, PeerConnectionDrain,
    PeerServerConnectionDiagnostics, PeerShutdownMode, PlannedDrainSignal, PlannedDrainStep,
};
#[cfg(test)]
use drain::{
    DrainReport, IllegalDrainEvent, IllegalPlannedDrainEvent, PlannedDrainEvent, PlannedDrainPhase,
};
use pool::{
    Checkout, DialTurn, PERMITS_TO_TRY, POOL_COMMAND_QUEUE, PeerPool, PeerPoolShared, PoolCommand,
    run_peer_pool,
};
#[cfg(test)]
use pool::{CheckoutWaiter, DialSlot, steps};
#[cfg(test)]
use server::handle_incoming_stream;
use server::{Places, request_outcome};
use streams::{
    ClientRecvStream, ClientSendStream, ClientSender, ServerRecvStream, ServerSendStream,
    classify_client_stream_error, planned_drain_result,
};

#[cfg(test)]
use crate::{
    peer_probe::{ApprovedPeerPins, verified_peer_identity},
    tls::TlsIdentity,
};
#[cfg(test)]
use bytes::Bytes;
#[cfg(test)]
use http::{Request, Response};
#[cfg(test)]
use mesh_http::BodyBudget;
#[cfg(test)]
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
#[cfg(test)]
use tokio::{
    sync::{Semaphore, mpsc, oneshot, watch},
    task::JoinSet,
    time::{Instant, timeout},
};
#[cfg(test)]
use tokio_util::sync::CancellationToken;
