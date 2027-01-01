//! The reusable relay: one bounded actor for all live device sessions, and
//! the public, embedded and peer routes in front of it.
//!
//! Axum handlers authenticate and validate requests, then send typed commands
//! to that actor; handlers never mutate socket or epoch state themselves.  The
//! device listener is intended to be run through `tunnel-transport`, which
//! performs mandatory mTLS and injects the verified [`tunnel_transport::TlsIdentity`]
//! extension before the WebSocket upgrade.
//!
//! This crate reads no configuration file, opens no catalog and knows no
//! product built on top.  Start a relay from typed [`RelayOptions`] with
//! [`Relay`], serve its [`EmbeddedIngress`] from a host's own listener, and
//! add to it through [`RelayExtension`].  The `tunnel-relay` crate is one such
//! program: the TOML configuration, membership bootstrap, catalog commands and
//! public addresses.

#![deny(unsafe_code)]

mod actor;
pub(crate) use tunnel_cluster_runtime::authority_readiness;
mod body_zstd;
pub mod build_identity;
mod busy;
pub mod certificate_expiry;
mod clock_offset;
mod cloudfront;
mod config;
mod consumer_framing;
mod consumer_write_diagnostics;
mod embedded_rules;
pub(crate) use tunnel_cluster_runtime::even_out;
mod extension;
mod health;
mod http;
pub mod http_forward_diagnostics;
pub use tunnel_cluster_runtime::membership_runtime;
pub use tunnel_cluster_runtime::membership_version_state;
mod metrics;
/// An opt-in, host-authorized transparent WebSocket route to a private peer.
pub mod peer_tunnel;
mod protected_proxy;
pub use tunnel_cluster_runtime::node_fence;
pub use tunnel_cluster_runtime::ownership_surrender;
pub(crate) use tunnel_cluster_runtime::peer_consumer_transport_diagnostics;
pub use tunnel_cluster_runtime::peer_fault_diagnostics;
pub use tunnel_cluster_runtime::peer_rekey;
pub use tunnel_cluster_runtime::peer_runtime;
pub(crate) use tunnel_cluster_runtime::peer_transport_diagnostics;
pub use tunnel_cluster_runtime::recovery;
pub use tunnel_cluster_runtime::redis_connection;
pub use tunnel_cluster_runtime::relay_beacon;
mod round_trip;
pub use tunnel_cluster_runtime::routing;
mod runtime;
pub mod service_capabilities;
mod silence;
mod wire;

#[cfg(test)]
mod authority_readiness_tests;
#[cfg(test)]
mod node_fence_tests;
#[cfg(all(test, feature = "http3"))]
mod peer_runtime_probe_tests;

/// The relay's own admission, for a program that tests its limits against it.
#[cfg(feature = "test-support")]
pub mod test_support {
    pub use crate::http::{ScopedAdmission, ScopedAdmissionPermit};
}

/// What a program needs to put a relay together from its parts, beyond
/// starting one with [`Relay`] and its options: the rules a configuration
/// reader applies early, the listeners a start takes, and a consumer router of
/// its own over a running relay.
pub mod composition {
    pub use crate::actor::{PublicListeners, scheduled_rotations_preparing};
    pub use crate::cloudfront::CLOUDFRONT_PINS_REFUSAL;
    pub use crate::config::{
        DEFAULT_EXIT_WAIT, DEFAULT_HTTP_BODY_ZSTD_MAX_BUSY_PERCENT, DEFAULT_HTTP_BODY_ZSTD_MIN_RTT,
        DEFAULT_MAX_WAITING_CALLS, DEFAULT_MAX_WAITING_PER_EXIT, MAX_EXIT_GROUP_LIST,
        MAX_EXIT_WAIT, MAX_PENDING_OPERATIONS_CEILING, MAX_WAITING_PER_EXIT_CEILING,
    };
    pub use crate::embedded_rules::{
        MAX_EMBEDDED_DROP_REQUEST_HEADERS, embedded_drop_request_headers_refusal,
        embedded_path_prefix_is_valid,
    };
    pub use crate::health::ReadinessChecks;
    pub use crate::http::consumer_router_with_peer_and_barriers;
    pub use crate::protected_proxy::PROTECTED_PROXY_PINS_REFUSAL;
}

pub use actor::{
    EmbeddedIngress, EmbeddedOptions, EmbeddedRequest, EmbeddedServeError,
    EmbeddedViewerCertificateError, ExitDrainProgress, ExitDrainReport, ListenerSocketOptions,
    OwnershipSurrenderCheck, PeerListenerConfig, Relay, RelayError, RelayHandle, RunningRelay,
};
pub use cloudfront::CloudFrontOptions;
pub use config::{
    DEFAULT_HTTP_WIDE_CREDIT_MIB, DEFAULT_MAX_PENDING_OPERATIONS_PER_OWNER, ExitGroups,
    HTTP_OPEN_SMALL_256_PENDING_OPERATIONS, HTTP_OPEN_SMALL_256_PENDING_PER_OWNER,
    HTTP_OPEN_SMALL_256_STREAMS, HttpOpenProfile, MAX_PENDING_OPERATIONS_PER_OWNER_CEILING,
    OptionsError, PublicEdge, RelayLimits, RelayOptions,
};
pub use consumer_write_diagnostics::{
    ConsumerIngressKind, ConsumerWriteDiagnosticSnapshot, ConsumerWriteScope,
    ConsumerWriteTimeoutSnapshot,
};
pub use extension::{MetricsText, NoExtension, RelayExtension};
pub use health::RelayReadiness;
pub use http::forward::{
    EmbeddedHttpMount, HOP_AGGREGATE_BYTES, HTTP_FORWARD_PROFILE_CAPABILITY, HttpForwardExport,
    HttpForwardExports, HttpProxyMount, HttpRelayHoldPoint, HttpRelayInterposer,
    MAX_HTTP_PROXY_MOUNTS, MAX_PROFILE_ID_LEN, PEER_HOP_WINDOW_BYTES, PEER_HOP_WINDOW_RECORDS,
};
#[cfg(feature = "test-hooks")]
pub use http::fs::FS_PUMP_LOG_TARGET;
pub use http::{
    ConsumerUpgradeBarrier, ControlAttachBarrier, DeviceKeyProofConfig, DeviceKeyProofConfigError,
    MAX_KEY_PROOF_HOSTNAMES, MAX_PENDING_DEVICE_PROOFS, PeerAdmissionBarrier, PeerAdmissionScope,
    consumer_router, consumer_router_with_caller_auth, device_router, device_router_with_key_proof,
    device_router_with_peer_and_barrier, peer_ingress_handler,
    peer_ingress_handler_with_caller_auth, peer_ingress_handler_with_http_forward, router,
    router_with_caller_auth, router_with_peer,
};
pub use membership_runtime::{
    AdmissionDeadline, CheckpointAuthority, CheckpointAuthorityError, CheckpointRequest,
    CheckpointResponse, HttpsCheckpointAuthority, LocalKeyApproval, LocalServingSwitchError,
    MAX_MEMBERSHIP_PERSISTENCE_TIMEOUT, MembershipChanges, MembershipReadiness,
    MembershipRecordSource, MembershipRuntime, MembershipRuntimeConfig, MembershipRuntimeError,
    MembershipRuntimeHandle, MembershipSnapshot, MembershipUnreadyReason,
    OWN_KEY_SURRENDER_CONFIRMATIONS, PeerAdmission, PeerIdentity as MembershipPeerIdentity,
    PeerInvalidationReason,
};
pub use membership_version_state::{
    MembershipVersionStateIdentity, MembershipVersionStateStore, MembershipVersionStateStoreError,
};
pub use peer_consumer_transport_diagnostics::{
    PeerConsumerDiagnosticEventSnapshot, PeerConsumerDiagnosticH3Code, PeerConsumerDiagnosticRole,
    PeerConsumerDiagnosticSnapshot,
};
pub use peer_fault_diagnostics::{
    DiagnosticStamp, MAX_RECENT_PEER_FAULTS, MAX_TASK_CLOSURES, PeerFaultCause, PeerFaultContext,
    PeerFaultDiagnosticSnapshot, PeerFaultEventSnapshot, PeerFaultObserver, PeerFaultRole,
    TaskClosureCause, TaskClosureEventSnapshot, TaskClosureScope, TaskClosureStage,
};
pub use peer_runtime::peer_readiness::{
    ABSENT_PEER_CONFIRMATIONS, PEER_PROBE_TIMEOUT, PeerListenerState, PeerProbeState,
    PeerReadiness, PeerReadinessError, PeerReadinessSnapshot, PeerRouteReadiness, PeerRouteTarget,
    RouteRefusal,
};
pub use peer_runtime::{
    InboundPeerRequest, PeerBindingProvider, PeerIngressHandler, PeerOpenDiagnosticStage,
    PeerRuntime, PeerRuntimeError,
};
pub use peer_transport_diagnostics::{
    PeerTransportDiagnosticEventSnapshot, PeerTransportDiagnosticOutcome,
    PeerTransportDiagnosticRole, PeerTransportDiagnosticSnapshot,
};
pub use protected_proxy::{ProtectedProxyOptions, ViewerCertificateFormat};
pub use recovery::{
    QuiescenceAcknowledgement, QuiescenceStatus, RecoverRequest, RecoveryObservation,
    RecoveryOutcome, RecoveryWorkflowConfig, RecoveryWorkflowError,
};
#[cfg(feature = "test-hooks")]
pub use relay_beacon::DepartureBarrier;
pub use relay_beacon::{
    DEFAULT_RELAY_BEACON_REFRESH, DEFAULT_RELAY_BEACON_TTL, DepartureClearFailure,
    RelayBeaconError, RelayBeaconTiming, RelayLiveness, RelayLivenessDiagnostics,
};
pub use runtime::{
    MAX_RELAY_STATUS_SESSIONS, MAX_RELAY_STATUS_STREAM_CURSORS_PER_SESSION, OwnerUnregisterEvent,
    OwnerUnregisterKind, RelayCarrierSnapshot, RelayRotationSnapshot, RelaySessionSnapshot,
    RelaySnapshot, RelayStatusSessionSnapshot, RelayStatusSnapshot,
    RelayStatusStreamCursorSnapshot, RelayStreamSnapshot, RotationDeadlineEvent,
    RotationFreezeHoldSnapshot, StreamTerminalCause, StreamTerminalEvent,
    StreamTerminalReceiptEvent, recovery_reason_name,
};
pub use tunnel_cluster_runtime::{ClusterConfig, PrivateEndpointPolicyConfig};
pub use tunnel_protocol::HttpWindow;
pub use wire::{MAX_BODY_BYTES, MAX_CONTROL_BYTES};

/// Protocol major supported by this relay.
pub const PROTOCOL_MAJOR: u8 = 1;
/// The one M1 application export.  Later adapters add their own negotiated
/// feature names; the relay never accepts an executable or URL from a peer.
pub const ECHO_SERVICE_TYPE: &str = "echo";
/// The fixed operation name used by the echo grant.
pub const ECHO_OPERATION: &str = "echo:invoke";
/// The catalog service type of an `http-forward/1` export.
pub const HTTP_FORWARD_SERVICE_TYPE: &str = "http-forward";
/// The grant operation (and consumer token scope) for an `http-forward/1`
/// export.
pub const HTTP_FORWARD_OPERATION: &str = "http:invoke";
/// The grant operation (and consumer token scope) for opening connections
/// through an `http-proxy-v1` export that allows it (docs/connect.md).
pub const HTTP_CONNECT_OPERATION: &str = "http:connect";
/// The catalog service type of a filesystem export.
pub const FS_SERVICE_TYPE: &str = "fs";
/// The grant operation and consumer token scope that admit a filesystem
/// session at all.
///
/// Deliberately **not** one of the four capabilities. A scope is one name, and
/// the contract's model is that every capability a session holds was named
/// individually: a session-admitting scope that also meant `read` would make a
/// `list`-without-`read` grant unable to open a session, which is one of the
/// grant shapes the contract requires to work.
pub const FS_SESSION_OPERATION: &str = "fs:connect";
/// The grant operation naming the `read` capability.
pub const FS_READ_OPERATION: &str = "fs:read";
/// The grant operation naming the `write` capability. Gate 5 is where it
/// becomes usable; the name is pinned here so a grant seeded for it cannot mean
/// something else later.
pub const FS_WRITE_OPERATION: &str = "fs:write";
/// The grant operation naming the `list` capability.
pub const FS_LIST_OPERATION: &str = "fs:list";
/// The grant operation naming the `delete` capability. Gate 5's.
pub const FS_DELETE_OPERATION: &str = "fs:delete";
/// The service capability naming the export's observed case behaviour.
///
/// Required on a filesystem service record. The contract says the provider
/// **reports** the host's case behaviour and never assumes it, so a relay that
/// had to guess would be inventing it; an export without this capability is one
/// this relay does not serve, and discovery answers 404 for it exactly as it
/// does for an `http-forward` service naming no profile.
pub const FS_CASE_SENSITIVITY_CAPABILITY: &str = "fs_case_sensitivity";
/// The filesystem features an operator enabled and verified on the exit.
/// Missing or malformed values are treated as no optional provider features.
pub const FS_FEATURES_CAPABILITY: &str = "fs_features";
/// The service capability by which a device declares that its host cannot serve
/// filesystem exports at all.
///
/// `false` answers `403 ACCESS_DENIED`. Gate 2 declares filesystem exports
/// unsupported on Windows, in one function, so that discovery can answer 403
/// for such a host; this is how that declaration reaches the relay, which does
/// not know the device's operating system.
pub const FS_HOST_SUPPORTED_CAPABILITY: &str = "fs_host_supported";
