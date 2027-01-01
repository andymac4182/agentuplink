//! Shared transport primitives for the Agent Tunnel relay and connector.
//!
//! The crate deliberately stops at transport boundaries.  It does not assign
//! tenants, consume attachment tickets, or make routing decisions.  TLS
//! verification produces a typed [`TlsIdentity`]; the caller still has to
//! look that identity up in its durable credential catalogue before admitting
//! a control/data connection.

#![deny(missing_docs)]

mod fairness;
pub mod log_limit;
mod peer;
mod peer_identity;
mod peer_probe;
mod peer_silence;
mod peer_trust;
mod quiet_tls;
pub use quiet_tls::{QuietTlsStream, TlsAcceptor as DeviceTlsAcceptor, TlsStream};
pub use tunnel_identity::pem;
mod room;
mod server;
mod tls;

pub use fairness::{
    DEFAULT_TURNOVER_MAX_AGE, DEFAULT_TURNOVER_MAX_REQUESTS, HANDOFF_WAIT,
    ListenerFairnessSnapshot, ListenerTurnover, MAX_TURNOVER_MAX_AGE, MAX_TURNOVER_MAX_REQUESTS,
    MIN_TURNOVER_MAX_AGE, PRESSURE_WINDOW, listener_fairness,
};
pub use mesh_http::Body as PeerSendBody;
#[cfg(feature = "http3")]
pub use peer::serve_peer;
pub use peer::{
    DEFAULT_PEER_BODY_CHUNK_BYTES, DEFAULT_PEER_CONNECTION_BODY_BYTES, DEFAULT_PEER_CONNECTIONS,
    DEFAULT_PEER_DESTINATIONS, DEFAULT_PEER_HANDSHAKE_TIMEOUT, DEFAULT_PEER_HEADER_BYTES,
    DEFAULT_PEER_STREAM_BODY_BYTES, DEFAULT_PEER_STREAM_TIMEOUT, DEFAULT_PEER_STREAM_WINDOW_BYTES,
    DEFAULT_PEER_STREAMS_PER_CONNECTION, LOCAL_IDENTITY_RETIRED_CODE,
    LOCAL_IDENTITY_RETIRED_REASON, MAX_DYNAMIC_PEER_PINS, MAX_ROTATION_DRAINING_CONNECTIONS,
    PEER_KEEP_ALIVE_INTERVAL, PEER_LIVENESS_TIMEOUT, PeerAdmissionDirectory, PeerBodyChunk,
    PeerCarrier, PeerClient, PeerClientRecv, PeerClientSend, PeerClientStream, PeerCongestion,
    PeerConnectionHandle, PeerDestination, PeerHandlerFuture, PeerOpenProgress, PeerPinSnapshot,
    PeerPolicyRejected, PeerPoolConnectionStats, PeerPoolStats, PeerRequestHandler,
    PeerRequestPolicy, PeerServer, PeerServerConnectionStats, PeerServerDiagnostics,
    PeerServerRecv, PeerServerSend, PeerServerStats, PeerServerStream, PeerTcpListener,
    PeerTransportError, PeerTransportLimits, PeerTransportOpenStage, PeerTunnelConnectFuture,
    PeerTunnelConnector, PeerTunnelIo, PeerTunnelRoute, PeerTunnelStream, SharedPeerPins,
    UnknownPeerCarrier, connect_wss_peer_tunnel,
};
pub use peer_identity::{PeerIdentityError, RotatingPeerIdentity, StagedPeerIdentity};
pub use peer_probe::{
    ApprovedPeerPins, DEFAULT_PEER_PROBE_BODY_BYTES, DEFAULT_PEER_PROBE_CONNECTIONS,
    DEFAULT_PEER_PROBE_TIMEOUT, PeerProbeError, PeerProbeLimits, PeerProbeResponse,
};
#[cfg(feature = "http3")]
pub use peer_probe::{peer_probe, serve_peer_probe};
pub use peer_silence::PeerSilence;
pub use peer_trust::{
    ApprovedPeerCertificate, MAX_APPROVED_PEER_CERTIFICATE_BYTES, MAX_APPROVED_PEER_CERTIFICATES,
    PeerTrust, PeerTrustError,
};
pub use room::{ConnectionStanding, MAX_WAITING};
#[cfg(feature = "tls-refusal-diagnostics")]
pub use server::refusals::tls_refusals;
pub use server::{
    ACCEPT_ERROR_BACKOFF, AcceptedSocketDiagnostics, AcceptedSocketOptions, AuthenticatedH2,
    CONNECTION_LIMIT_BODY, CONNECTION_LIMIT_RETRY_AFTER_MS, DEFAULT_HANDSHAKE_TIMEOUT,
    DEFAULT_HTTP1_HEADER_READ_TIMEOUT, DEFAULT_MAX_CONCURRENT_HANDSHAKES,
    DEFAULT_MAX_HTTP1_HEADERS, DEFAULT_MAX_HTTP2_HEADER_LIST_BYTES, DEFAULT_MAX_HTTP2_STREAMS,
    DEFAULT_PRE_REQUEST_TIMEOUT, DEFAULT_REFUSAL_MARGIN, DEFAULT_REFUSAL_TIMEOUT, DeviceH2,
    Http2RequestWindow, ListenerCapacity, ListenerTimeouts, MAX_LISTENER_CONNECTIONS,
    MAX_REFUSAL_BODY_BYTES, MAX_REFUSAL_MARGIN, ServeIoOptions, TransportError,
    VerifiedConsumerProxy, VerifiedOrigin, accept_error_backoff, listen, log_tls_refusal, serve,
    serve_io, serve_io_with_options, serve_with_authenticated_h2, serve_with_http2_window,
    serve_with_listener_options, serve_with_pinned_consumer_proxy, serve_with_pinned_origin,
    serve_with_socket_options, transient_accept_error,
};
pub use tls::{
    CertificateRole, ClientTlsConfigError, KeyProofError, KeyProofSigner, KeyProofVerifier,
    MAX_KEY_PROOF_CHAIN, OnKeyProven, ProviderAlreadyInstalled, SanName, SpkiSha256,
    TlsConfigError, TlsIdentity, TlsIdentityError, install_process_crypto_provider,
    leaf_identity_from_der, load_client_config_from_pem, load_client_config_from_pem_with_alpn,
    load_consumer_server_config_from_pem, load_direct_device_client_config_from_pem_with_alpn,
    load_direct_device_server_config_from_pem, load_direct_device_server_config_from_pem_with_alpn,
    load_server_auth_client_config_from_pem_with_alpn, load_server_config_from_pem,
    load_server_config_from_pem_with_alpn, process_provider_is_aws_lc_rs, require_client_ca,
    require_root_certificates, sign_key_proof, spki_sha256_from_der,
    verify_device_certificate_chain_pem, verify_ml_dsa_65_device_certificate_chain_pem,
};
#[cfg(feature = "http3")]
pub use tls::{
    load_peer_client_config_from_pem, load_peer_server_config_from_pem, load_quinn_client_config,
    load_quinn_server_config,
};
