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
mod drain_state;
mod endpoint;
mod pool;
mod refusal;
mod server;
mod streams;
mod tcp;
mod tunnel;
mod wire;

#[cfg(all(test, feature = "http3"))]
#[path = "peer_resolver_lifecycle_tests.rs"]
mod resolver_lifecycle_tests;
#[cfg(all(test, feature = "http3"))]
mod tests;

pub use client::PeerClient;
pub use config::{
    DEFAULT_PEER_BODY_CHUNK_BYTES, DEFAULT_PEER_CONNECTION_BODY_BYTES, DEFAULT_PEER_CONNECTIONS,
    DEFAULT_PEER_DESTINATIONS, DEFAULT_PEER_HANDSHAKE_TIMEOUT, DEFAULT_PEER_HEADER_BYTES,
    DEFAULT_PEER_STREAM_BODY_BYTES, DEFAULT_PEER_STREAM_TIMEOUT, DEFAULT_PEER_STREAM_WINDOW_BYTES,
    DEFAULT_PEER_STREAMS_PER_CONNECTION, PEER_KEEP_ALIVE_INTERVAL, PEER_LIVENESS_TIMEOUT,
    PeerAdmissionDirectory, PeerBodyChunk, PeerCongestion, PeerDestination, PeerHandlerFuture,
    PeerOpenProgress, PeerPinSnapshot, PeerPolicyRejected, PeerPoolConnectionStats, PeerPoolStats,
    PeerRequestHandler, PeerRequestPolicy, PeerTransportError, PeerTransportLimits,
    PeerTransportOpenStage, SharedPeerPins,
};
pub use connection::{
    LOCAL_IDENTITY_RETIRED_CODE, LOCAL_IDENTITY_RETIRED_REASON, PeerConnectionHandle,
};
pub use drain::{PeerServerConnectionStats, PeerServerDiagnostics, PeerServerStats};
pub use mesh_transport::pins::MAX_DYNAMIC_PEER_PINS;
pub use pool::MAX_ROTATION_DRAINING_CONNECTIONS;
pub use server::PeerServer;
#[cfg(feature = "http3")]
pub use server::serve_peer;
pub use streams::{
    PeerClientRecv, PeerClientSend, PeerClientStream, PeerServerRecv, PeerServerSend,
    PeerServerStream,
};
pub use tcp::connect_wss_peer_tunnel;
pub use tcp::{PeerCarrier, PeerTcpListener, UnknownPeerCarrier};
pub use tunnel::{
    PeerTunnelConnectFuture, PeerTunnelConnector, PeerTunnelIo, PeerTunnelRoute, PeerTunnelStream,
};

use tokio::time::Instant;

use client::Dialed;
#[cfg(feature = "http3")]
use config::configure_quic_connection;
use config::{
    CAPACITY_RELEASE_GRACE, VerifyPinSnapshot, map_probe_error, stream_budgets,
    with_checkout_deadline,
};
#[cfg(all(test, feature = "http3"))]
use config::{DEFAULT_PEER_DRAIN_TIMEOUT, DEFAULT_PEER_IDLE_TIMEOUT};
use connection::{
    ClientConnection, ClientConnectionEvents, ConnectionTasks, FORCED_JOIN_GRACE, PeerLink,
    RequestSender, drain_peer_tasks, drain_peer_tasks_with_grace,
    drain_peer_tasks_without_recording_task_errors, join_handle_until, join_handle_until_bounded,
    observe_h2_goaway, spawn_pin_watcher,
};
#[cfg(feature = "http3")]
use connection::{ClientConnectionEvent, publish_client_connection_event, remote_goaway_observed};
#[cfg(all(test, feature = "http3"))]
use connection::{ClientConnectionPhase, LocalCloseCause, after_stream_wait};
use drain::{
    ConnectionDrain, DiagnosticsSlot, PeerServerConnectionDiagnostics, PeerShutdownMode,
    PlannedDrainSignal,
};
use drain_state::{DrainEvent, DrainOutcome, PeerConnectionDrain, PlannedDrainStep};
#[cfg(all(test, feature = "http3"))]
use drain_state::{
    DrainReport, IllegalDrainEvent, IllegalPlannedDrainEvent, PlannedDrainEvent, PlannedDrainPhase,
};
use endpoint::PeerEndpoint;
use pool::{PeerAdmission, PeerKey, PeerPolicyId, PeerPool, PeerRoute};
#[cfg(all(test, feature = "http3"))]
use server::handle_incoming_stream;
use server::{Places, request_outcome};
#[cfg(feature = "http3")]
use streams::{
    ClientRecvStream, ClientSendStream, ClientSender, ServerRecvStream, ServerSendStream,
    classify_client_stream_error, planned_drain_result,
};

#[cfg(all(test, feature = "http3"))]
use crate::{
    peer_probe::{ApprovedPeerPins, verified_peer_identity},
    tls::TlsIdentity,
};
#[cfg(all(test, feature = "http3"))]
use bytes::Bytes;
#[cfg(all(test, feature = "http3"))]
use http::{Request, Response};
#[cfg(all(test, feature = "http3"))]
use mesh_http::BodyBudget;
#[cfg(all(test, feature = "http3"))]
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
#[cfg(all(test, feature = "http3"))]
use tokio::{
    sync::{Semaphore, mpsc, oneshot},
    task::JoinSet,
    time::timeout,
};
#[cfg(all(test, feature = "http3"))]
use tokio_util::sync::CancellationToken;
