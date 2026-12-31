//! Relay cluster control plane, membership, peer routing, readiness, and recovery runtime.
//!
//! This crate owns the transport- and catalog-backed cluster control plane
//! without depending on Axum, HTTP forwarding, filesystem bridges, or the
//! relay's device actor.

#![forbid(unsafe_code)]

pub mod authority_readiness;
pub mod barrier;
pub mod clock;
pub mod config;
pub mod even_out;
pub mod file_identity;
pub mod membership_runtime;
pub mod membership_version_state;
pub mod node_fence;
pub mod owner_task;
pub mod ownership_surrender;
pub mod peer_consumer_transport_diagnostics;
pub mod peer_fault_diagnostics;
pub mod peer_rekey;
pub mod peer_runtime;
pub mod peer_transport_diagnostics;
pub mod recovery;
pub mod redis_connection;
mod redis_membership;
pub mod relay_beacon;
pub mod routing;

pub use barrier::{
    BarrierCore, BarrierEvent, BarrierPhase, PeerAdmissionBarrier, PeerAdmissionBarrierError,
    PeerAdmissionScope,
};
pub use clock::{
    CarrierDiagnosticKey, Custody, ECHO_SERVICE_TYPE, HTTP_FORWARD_SERVICE_TYPE, HttpDispatch,
    HttpOpening, LocalReadinessCheck, MAX_BODY_BYTES, MAX_OWNER_LEASE, SettlingObserver, Told,
    monotonic_millis, monotonic_millis_at,
};
pub use config::{ClusterConfig, PrivateEndpointPolicyConfig};
pub use membership_runtime::{
    AdmissionDeadline, CheckpointAuthority, CheckpointAuthorityError, CheckpointRequest,
    CheckpointResponse, HttpsCheckpointAuthority, LocalKeyApproval, LocalServingSwitchError,
    MAX_MEMBERSHIP_PERSISTENCE_TIMEOUT, MembershipChanges, MembershipReadiness,
    MembershipRecordSource, MembershipRuntime, MembershipRuntimeConfig, MembershipRuntimeError,
    MembershipRuntimeHandle, MembershipSnapshot, MembershipUnreadyReason,
    OWN_KEY_SURRENDER_CONFIRMATIONS, OwnershipSurrenderCause, PeerAdmission,
    PeerAdmissionCancellation, PeerIdentity as MembershipPeerIdentity, PeerInvalidationReason,
    peer_admission_lost,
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
pub use recovery::{
    QuiescenceAcknowledgement, QuiescenceStatus, RecoverRequest, RecoveryObservation,
    RecoveryOutcome, RecoveryWorkflowConfig, RecoveryWorkflowError,
};
pub use redis_membership::redis_membership_runtime;
#[cfg(feature = "test-hooks")]
pub use relay_beacon::DepartureBarrier;
pub use relay_beacon::{
    DEFAULT_RELAY_BEACON_REFRESH, DEFAULT_RELAY_BEACON_TTL, DepartureClearFailure,
    RelayBeaconError, RelayBeaconTiming, RelayLiveness, RelayLivenessDiagnostics,
};
