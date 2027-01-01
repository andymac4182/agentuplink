//! Connector library.
//!
//! A session has one mutually authenticated control WSS and one mutually
//! authenticated data WSS, with ordered data-carrier rotation and bounded
//! retained replay that preserve logical stream identity across physical
//! connections. Application operations are never resubmitted after an
//! ambiguous transport outcome.
//!
//! The core M2 session engine, carrier transport, and bounded exporter traits
//! live in [`tunnel_exit_core`]. This crate is the full CLI, supervisor, IPC,
//! credential-lifecycle, renewal, doctor, and built-in exporter facade.

#![forbid(unsafe_code)]
// Compile the gateway examples against the same public API available to a host.
#![cfg_attr(doctest, doc = include_str!("../../../docs/gateway-credentials.md"))]

/// The strict certificate-validity parser `doctor` and the supervisor share.
pub mod certificate_validity;
mod config;
mod connect;
/// A device that joined its relay with a connector token.
pub mod connector;
pub use connector::oauth;
pub mod credentials;
/// The device half of a `computer.v1` (CUA) export (M5 Lane B). Present only
/// in a build with the non-default `cua` feature.
#[cfg(feature = "cua")]
pub mod cua_export;
/// The device half of the filesystem endpoint (M4 gate 4).
pub mod fs_export;
mod gateway_credential;
pub mod http_forward;
mod http_proxy;
pub mod renewal;
/// The supervisor loop -- reconnect, backoff, credential pinning and export
/// wiring -- shared by the CLI and embedding hosts (E1-07).
pub mod supervisor;
/// Local, read-only supervisor status IPC (M6-06).
pub mod supervisor_ipc;

pub(crate) mod m2_runtime {
    pub(crate) use tunnel_exit_core::HttpPoolScope;
}
pub(crate) use tunnel_exit_core::LET_GO_SPREAD;
pub(crate) use tunnel_exit_core::stream_body;

mod extensions;
#[cfg(feature = "http-observation")]
mod http_measurements;
pub use config::FsExportSettings;
use config::{ExportKind, RuntimeConfig};
use credentials::{
    CredentialError, load_client_config_for_profile, load_embedded_key_proof_client_config,
    load_viewer_tls_client_config, pinned_or_read,
};
pub use extensions::{ClientExtensions, DeviceCredentialProvider};
pub use http_proxy::HttpProxyConfig;
use std::{
    error::Error,
    fmt,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
pub use tunnel_exit_core::{
    GatewayCredentialCallback, GatewayHandshakeRole, HttpExchangeSummary, HttpHandlerFuture,
    HttpObservation, HttpObserver, ViewerTlsIdentity, ViewerTlsIdentityProvider,
};

pub use config::{
    CUA_OPT_IN_ENV, CUA_PROFILE_ID, ConnectionConfig, ConnectionTransport, CredentialConfig,
    CuaBackendSettings, CuaExportSettings, DEFAULT_SUPERVISOR_SOCKET_NAME, DeviceAuth,
    DeviceKeyPolicy, ExportConfig as LocalExport, ExportKind as LocalExportKind, LimitsConfig,
    ReconnectConfig, RuntimeConfig as ConnectConfig, RuntimeConfigError, SupervisorConfig,
    TcpStartState, ViewerMtlsConfig,
};
pub use credentials::{CsrOutput, ImportedCredential};
pub use tokio_util::sync::CancellationToken as ConnectCancellation;
#[cfg(feature = "fleet-loopback")]
pub use tunnel_exit_core::fleet_loopback;
pub use tunnel_exit_core::{
    AUTHORIZATION_EXPIRED_MESSAGE, CandidateWarmCounts, ConnectionStatus, ControlQueueCounts,
    DEFAULT_CONNECTION_LIMIT_RETRY_AFTER_MS, DEVICE_CERTIFICATE_NOT_CURRENT_SCOPE,
    DEVICE_KEY_PROOF_UNEXPECTED_SCOPE, DEVICE_SOCKET_RECEIVE_TIMEOUT, DEVICE_SOCKET_SILENT_SCOPE,
    GATEWAY_CREDENTIAL_DENIAL_HEADER, GATEWAY_CREDENTIAL_DENIAL_VALUE, GATEWAY_CREDENTIAL_HEADER,
    GatewayCredential, GatewayCredentialError, GatewayCredentialFuture, GatewayCredentialProvider,
    GatewayHandshakeRequest, GatewaySocketRole, HOST_SLEPT, HttpBodyZstdCounts, HttpWindow,
    MAX_HONOURED_RETRY_AFTER_MS, MAX_PROTOCOL_MESSAGE_CHARS, NETWORK_CHANGED,
    OPEN_JOURNAL_STREAM_IDS_REPORTED, OpenRefusalCounts, RELAY_CERTIFICATE_NOT_CURRENT_SCOPE,
    RELAY_LET_GO_SCOPE, RELAY_STOPPING_SCOPE, Readiness, STREAM_CURSOR_ENTRIES_REPORTED,
    STREAM_FORGET_PROOF_EXPIRED, STREAM_FORGET_PROOF_SCOPE, SessionInfo, StreamAuthCounters,
    StreamCursorEntry, StreamCursorReport, StreamDirectionProgress,
    StreamExportCounters as FsCounters, TRANSPORT_FAILURE_POLICY, TcpStartCounts,
    max_candidate_dials,
};

pub use gateway_credential::FileGatewayCredentialProvider;

/// Every process exit status `tunnel-exit-node` can produce to report a
/// failure, as a closed set.
pub const CLI_DIAGNOSTIC_EXIT_CODES: [u8; 10] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 130];

/// Options for establishing one connector session.
#[derive(Clone)]
pub struct ConnectOptions {
    /// Validated runtime configuration.
    pub config: RuntimeConfig,
    /// Cancellation owned by the caller. Cancelling before or during
    /// admission closes both sockets and joins all connector tasks.
    pub cancellation: CancellationToken,
}

impl fmt::Debug for ConnectOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectOptions")
            .field("config", &self.config)
            .field("cancellation", &self.cancellation)
            .finish()
    }
}

impl ConnectOptions {
    #[must_use]
    pub fn new(config: RuntimeConfig) -> Self {
        Self {
            config,
            cancellation: CancellationToken::new(),
        }
    }
}

/// Handle for observing and stopping the foreground connector supervisor.
#[derive(Clone)]
pub struct ConnectionHandle {
    inner: tunnel_exit_core::ConnectionHandle,
}

impl fmt::Debug for ConnectionHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.inner, formatter)
    }
}

impl ConnectionHandle {
    fn from_core(inner: tunnel_exit_core::ConnectionHandle) -> Self {
        Self { inner }
    }

    /// The negotiated device carrier. This is fixed for the session,
    /// including data rotation, even when configured with `auto`.
    #[must_use]
    pub fn transport(&self) -> ConnectionTransport {
        self.inner.transport()
    }

    /// Subscribe to lifecycle changes without exposing payloads or secrets.
    #[must_use]
    pub fn readiness(&self) -> watch::Receiver<Readiness> {
        self.inner.readiness()
    }

    /// Subscribe to the actor-owned [status snapshot](ConnectionStatus).
    #[must_use]
    pub fn status(&self) -> watch::Receiver<ConnectionStatus> {
        self.inner.status()
    }

    /// Return the latest published [status snapshot](ConnectionStatus).
    #[must_use]
    pub fn status_snapshot(&self) -> ConnectionStatus {
        self.inner.status_snapshot()
    }

    /// Wait for Ready or a terminal closed state.
    pub async fn wait_ready(&mut self) -> Result<SessionInfo, ClientError> {
        self.inner.wait_ready().await.map_err(ClientError::from)
    }

    /// Stop both sockets and join the supervisor and writer tasks.
    pub async fn stop(&self) -> Result<(), ClientError> {
        self.inner.stop().await.map_err(ClientError::from)
    }

    /// Alias used by callers that model supervisor lifecycle as shutdown.
    pub async fn shutdown(&self) -> Result<(), ClientError> {
        self.stop().await
    }
}

/// Build the core [`tunnel_exit_core::DeviceTransport`] from an operator
/// [`RuntimeConfig`], loading or reusing pinned credentials once.
fn build_device_transport(
    config: &RuntimeConfig,
    session_config: &tunnel_exit_core::SessionConfig,
    extensions: &ClientExtensions,
) -> Result<tunnel_exit_core::DeviceTransport, ClientError> {
    match config.connection.device_auth {
        DeviceAuth::Mtls => {
            let tls = load_client_config_for_profile(config).map_err(ClientError::Credential)?;
            tunnel_exit_core::DeviceTransport::from_session_config(session_config, tls, None)
                .map_err(ClientError::from)
        }
        DeviceAuth::KeyProof | DeviceAuth::MtlsAndKeyProof => {
            let credentials = if let Some(provider) = &extensions.device_credentials {
                let Some(snapshot) = provider() else {
                    return Err(ClientError::Transport {
                        scope: "device credential provider",
                        detail: "credentials unavailable".to_owned(),
                    });
                };
                let mut provided = config.credentials.clone();
                provided.pinned = Some(snapshot);
                pinned_or_read(&provided).map_err(ClientError::Credential)?
            } else {
                pinned_or_read(&config.credentials).map_err(ClientError::Credential)?
            };
            let chain = credentials
                .certificate_chain()
                .map_err(ClientError::Credential)?;
            let signer = credentials
                .direct_key_proof_signer()
                .map_err(ClientError::Credential)?;
            let viewer_tls =
                load_viewer_tls_client_config(config, &credentials, std::time::SystemTime::now())
                    .map_err(ClientError::Credential)?
                    .map(ViewerTlsIdentity::new)
                    .or_else(|| extensions.viewer.clone());
            let mut pinned = config.credentials.clone();
            pinned.pinned = Some(credentials);
            let tls = if config.connection.device_auth == DeviceAuth::MtlsAndKeyProof {
                credentials::load_direct_device_client_config(&pinned)
            } else {
                load_embedded_key_proof_client_config(&pinned)
            }
            .map_err(ClientError::Credential)?;
            let mut transport =
                tunnel_exit_core::DeviceTransport::from_session_config_with_viewer_identity(
                    session_config,
                    tls,
                    Some(tunnel_exit_core::KeyProofMaterial { chain, signer }),
                    viewer_tls,
                )
                .map_err(ClientError::from)?;
            if let Some(provider) = &extensions.viewer_provider {
                transport = transport
                    .with_viewer_identity_provider(provider.clone())
                    .map_err(ClientError::from)?;
            }
            Ok(transport)
        }
    }
}

/// [`connect`] with in-process `http-forward/1` handlers registered for the
/// configured `http-forward` exports.
pub async fn connect_with_http_handlers(
    options: ConnectOptions,
    handlers: http_forward::HttpHandlers,
) -> Result<ConnectionHandle, ClientError> {
    let ConnectOptions {
        config,
        cancellation,
    } = options;
    connect_and_note_hello_with_config(
        &config,
        cancellation,
        handlers,
        &ClientExtensions::default(),
        &AtomicBool::new(false),
        None,
    )
    .await
}

async fn connect_and_note_hello_with_config(
    config: &RuntimeConfig,
    cancellation: CancellationToken,
    handlers: http_forward::HttpHandlers,
    extensions: &ClientExtensions,
    hello_sent: &AtomicBool,
    pinned_viewer_transport: Option<&tunnel_exit_core::DeviceTransport>,
) -> Result<ConnectionHandle, ClientError> {
    config.validate()?;
    if cancellation.is_cancelled() {
        return Err(ClientError::Cancelled);
    }
    let session_config = config.to_session_config();
    extensions.validate(config)?;
    let mut transport = match pinned_viewer_transport {
        Some(transport) => transport.clone(),
        None => build_device_transport(config, &session_config, extensions)?,
    };
    let credential_provider: Option<Arc<dyn GatewayCredentialProvider>> =
        match &config.gateway_credential_file {
            Some(path) => Some(Arc::new(FileGatewayCredentialProvider::new(path.clone()))),
            None => extensions.gateway_provider.clone(),
        };
    if let Some(provider) = credential_provider {
        transport = transport
            .with_gateway_credential_provider(&session_config, provider)
            .map_err(ClientError::from)?;
    }
    if let Some(callback) = &extensions.gateway {
        transport = transport.with_gateway_credential_callback(callback.clone());
    }
    let handlers = extensions.handlers(handlers)?;
    let registry = http_forward::SessionServiceRegistry::from_config(config, handlers);
    let core_options = tunnel_exit_core::SessionConnectOptions {
        config: session_config,
        transport,
        cancellation,
    };
    tunnel_exit_core::connect_session_noting_hello(
        core_options,
        Box::new(registry),
        Box::new(tunnel_exit_core::DefaultStatusProjection::new()),
        hello_sent,
    )
    .await
    .map(ConnectionHandle::from_core)
    .map_err(ClientError::from)
}

/// Connect the control/data pair, perform HELLO/WELCOME and DATA_READY, then
/// return a handle for the running session actor.
pub async fn connect(options: ConnectOptions) -> Result<ConnectionHandle, ClientError> {
    connect_with_extensions(options, ClientExtensions::default()).await
}

/// Connect once with host-supplied credentials and handlers. The core
/// manages both WebSockets, device proof and data rotation. Use
/// [`supervisor::run_with_extensions`] for managed reconnects.
pub async fn connect_with_extensions(
    options: ConnectOptions,
    extensions: ClientExtensions,
) -> Result<ConnectionHandle, ClientError> {
    let ConnectOptions {
        config,
        cancellation,
    } = options;
    let handlers = http_forward::HttpHandlers::new()
        .with_proxy_exports(&config)
        .map_err(|error| ClientError::Config(config::RuntimeConfigError::Invalid(error)))?;
    connect_and_note_hello_with_config(
        &config,
        cancellation,
        handlers,
        &extensions,
        &AtomicBool::new(false),
        None,
    )
    .await
}

/// The fixed message of a key-proof handshake refused for the TLS version.
const KEY_PROOF_REQUIRES_TLS_1_3: &str =
    "the relay's TLS endpoint does not support TLS 1.3, which the key-proof profile requires";

/// Errors returned by the connector API. Display text is safe for CLI JSON;
/// it does not include credentials, payloads, or endpoint query strings.
#[derive(Debug)]
pub enum ClientError {
    Config(RuntimeConfigError),
    Credential(CredentialError),
    Invalid(&'static str),
    /// The peer sent what the protocol does not allow.
    Protocol(String),
    /// The relay stated that it does not speak this client's protocol major.
    /// `PROTOCOL_ERROR`, terminal: only an upgrade of either side helps.
    ProtocolUnsupported(String),
    Transport {
        scope: &'static str,
        detail: String,
    },
    /// The authenticated relay rejected this session because the exact
    /// tenant/device owner slot is already held.
    OwnerBusy,
    /// The relay refused **this device's** certificate with a TLS alert.
    TlsRefused(&'static str),
    /// **This client** could not validate the certificate the endpoint at
    /// `relay_url` presented.
    RelayUntrusted(&'static str),
    /// Under the key-proof profile, which offers TLS 1.3 only: the endpoint
    /// answered that it has no TLS version in common.
    TlsVersionUnsupported,
    /// The configured gateway explicitly refused its credential with 401/403.
    GatewayCredentialDenied,
    /// The relay's listener was at its connection limit and refused the
    /// upgrade `503 CONNECTION_LIMIT`.
    ConnectionLimit {
        /// The relay's retry hint, capped at [`MAX_HONOURED_RETRY_AFTER_MS`].
        retry_after_ms: u64,
    },
    /// The upgrade was answered `429` or `503` with a `Retry-After` and it
    /// was not a `CONNECTION_LIMIT` refusal.
    RetryAfter {
        /// `429` or `503`.
        status: u16,
        /// The hint, capped at [`MAX_HONOURED_RETRY_AFTER_MS`].
        retry_after_ms: u64,
    },
    HandshakeTimeout,
    AuthorizationExpired,
    QueueLimit,
    /// The authenticated session cannot retain another OPEN response.
    OpenRetentionFull,
    Cancelled,
    SupervisorPanicked,
}

impl From<tunnel_exit_core::CoreError> for ClientError {
    fn from(error: tunnel_exit_core::CoreError) -> Self {
        match error {
            tunnel_exit_core::CoreError::Config(error) => Self::Config(error.into()),
            tunnel_exit_core::CoreError::RelayRefusedIdentity => {
                Self::Credential(CredentialError::RelayRefusedIdentity)
            }
            tunnel_exit_core::CoreError::RelayRefusedKeyProof => {
                Self::Credential(CredentialError::RelayRefusedKeyProof)
            }
            tunnel_exit_core::CoreError::KeyProofSigning(detail) => {
                Self::Credential(CredentialError::Tls(detail))
            }
            tunnel_exit_core::CoreError::Invalid(message) => Self::Invalid(message),
            tunnel_exit_core::CoreError::Protocol(message) => Self::Protocol(message),
            tunnel_exit_core::CoreError::ProtocolUnsupported(message) => {
                Self::ProtocolUnsupported(message)
            }
            tunnel_exit_core::CoreError::Transport { scope, detail } => {
                Self::Transport { scope, detail }
            }
            tunnel_exit_core::CoreError::OwnerBusy => Self::OwnerBusy,
            tunnel_exit_core::CoreError::TlsRefused(reason) => Self::TlsRefused(reason),
            tunnel_exit_core::CoreError::RelayUntrusted(reason) => Self::RelayUntrusted(reason),
            tunnel_exit_core::CoreError::TlsVersionUnsupported => Self::TlsVersionUnsupported,
            tunnel_exit_core::CoreError::GatewayCredentialDenied => Self::GatewayCredentialDenied,
            tunnel_exit_core::CoreError::ConnectionLimit { retry_after_ms } => {
                Self::ConnectionLimit { retry_after_ms }
            }
            tunnel_exit_core::CoreError::RetryAfter {
                status,
                retry_after_ms,
            } => Self::RetryAfter {
                status,
                retry_after_ms,
            },
            tunnel_exit_core::CoreError::HandshakeTimeout => Self::HandshakeTimeout,
            tunnel_exit_core::CoreError::AuthorizationExpired => Self::AuthorizationExpired,
            tunnel_exit_core::CoreError::QueueLimit => Self::QueueLimit,
            tunnel_exit_core::CoreError::OpenRetentionFull => Self::OpenRetentionFull,
            tunnel_exit_core::CoreError::Cancelled => Self::Cancelled,
            tunnel_exit_core::CoreError::SupervisorPanicked => Self::SupervisorPanicked,
        }
    }
}

impl ClientError {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Config(_) => "INVALID_CONFIG",
            Self::Credential(_) => "CREDENTIAL_ERROR",
            Self::Invalid(_) => "INVALID_INVOCATION",
            Self::Protocol(_) | Self::ProtocolUnsupported(_) => "PROTOCOL_ERROR",
            Self::Transport { .. } | Self::ConnectionLimit { .. } | Self::RetryAfter { .. } => {
                "TRANSPORT_ERROR"
            }
            Self::OwnerBusy => "OWNER_BUSY",
            Self::TlsRefused(_) => "CREDENTIAL_ERROR",
            Self::RelayUntrusted(_) => "RELAY_UNTRUSTED",
            Self::TlsVersionUnsupported => "TLS_VERSION_UNSUPPORTED",
            Self::GatewayCredentialDenied => "CREDENTIAL_ERROR",
            Self::HandshakeTimeout => "DEADLINE_EXCEEDED",
            Self::AuthorizationExpired => "AUTHORIZATION_STALE",
            Self::QueueLimit | Self::OpenRetentionFull => "RESOURCE_EXHAUSTED",
            Self::Cancelled => "CANCELLED",
            Self::SupervisorPanicked => "SUPERVISOR_FAILED",
        }
    }

    #[must_use]
    pub fn retryable(&self) -> bool {
        matches!(
            self,
            Self::Transport { .. }
                | Self::ConnectionLimit { .. }
                | Self::RetryAfter { .. }
                | Self::RelayUntrusted(_)
                | Self::TlsVersionUnsupported
                | Self::HandshakeTimeout
                | Self::OpenRetentionFull
        )
    }

    #[must_use]
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::ConnectionLimit { retry_after_ms } | Self::RetryAfter { retry_after_ms, .. } => {
                Some(Duration::from_millis(*retry_after_ms))
            }
            _ => None,
        }
    }

    fn safe_message(&self) -> String {
        match self {
            Self::Config(error) => error.to_string(),
            Self::Credential(error) => error.to_string(),
            Self::Invalid(message) => (*message).to_owned(),
            Self::Protocol(message) | Self::ProtocolUnsupported(message) => {
                tunnel_exit_core::bounded_peer_text(message)
            }
            Self::Transport { scope, detail }
                if *scope == "data rotation" || *scope == "retained recovery" =>
            {
                format!(
                    "{scope} failed: {}",
                    tunnel_exit_core::safe_rotation_detail(detail)
                )
            }
            Self::Transport { scope, detail } if *scope == "stream forget barrier" => {
                format!(
                    "{scope} failed: {}",
                    tunnel_exit_core::safe_barrier_detail(detail)
                )
            }
            Self::Transport { scope, detail }
                if *scope == DEVICE_CERTIFICATE_NOT_CURRENT_SCOPE
                    || *scope == RELAY_CERTIFICATE_NOT_CURRENT_SCOPE
                    || *scope == DEVICE_KEY_PROOF_UNEXPECTED_SCOPE
                    || *scope == DEVICE_SOCKET_SILENT_SCOPE
                    || *scope == NETWORK_CHANGED
                    || *scope == HOST_SLEPT
                    || *scope == STREAM_FORGET_PROOF_SCOPE =>
            {
                detail.clone()
            }
            Self::Transport { scope, .. } => format!("{scope} failed"),
            Self::OwnerBusy => {
                "device already has an active owner; stop it before starting another session"
                    .to_owned()
            }
            Self::TlsRefused(reason) | Self::RelayUntrusted(reason) => (*reason).to_owned(),
            Self::TlsVersionUnsupported => KEY_PROOF_REQUIRES_TLS_1_3.to_owned(),
            Self::GatewayCredentialDenied => {
                "the configured gateway rejected its credential (HTTP 401 or 403)".to_owned()
            }
            Self::ConnectionLimit { retry_after_ms } => {
                format!("relay listener connection limit reached; retry after {retry_after_ms} ms")
            }
            Self::RetryAfter {
                status,
                retry_after_ms,
            } => format!(
                "the relay answered the upgrade {status} and asked to retry after {retry_after_ms} ms"
            ),
            Self::HandshakeTimeout => "TLS/WebSocket handshake deadline exceeded".to_owned(),
            Self::AuthorizationExpired => AUTHORIZATION_EXPIRED_MESSAGE.to_owned(),
            Self::QueueLimit => "bounded connector queue limit reached".to_owned(),
            Self::OpenRetentionFull => {
                "OPEN idempotency retention is full; start a fresh session".to_owned()
            }
            Self::Cancelled => "connector cancelled".to_owned(),
            Self::SupervisorPanicked => "connector supervisor failed".to_owned(),
        }
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.safe_message())
    }
}

impl Error for ClientError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Config(error) => Some(error),
            Self::Credential(error) => Some(error),
            _ => None,
        }
    }
}

impl From<RuntimeConfigError> for ClientError {
    fn from(error: RuntimeConfigError) -> Self {
        Self::Config(error)
    }
}

/// Shared, bounded host measurements.
pub use tunnel_core::observation;

#[cfg(test)]
mod facade_tests {
    use super::*;
    use crate::supervisor::{Cause, SupervisorError, attempt_error};

    fn profile_with_certificate(
        not_before: (i32, u8, u8),
        not_after: (i32, u8, u8),
    ) -> (tempfile::TempDir, ConnectConfig) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("key");
        let mut params = rcgen::CertificateParams::default();
        params.not_before = rcgen::date_time_ymd(not_before.0, not_before.1, not_before.2);
        params.not_after = rcgen::date_time_ymd(not_after.0, not_after.1, not_after.2);
        let certificate = params.self_signed(&key).expect("certificate");
        let directory = tempfile::tempdir().expect("directory");
        let path = directory.path().join("device.pem");
        std::fs::write(&path, certificate.pem()).expect("write certificate");
        let mut config = ConnectConfig::default();
        config.credentials.client_certificate = path;
        (directory, config)
    }

    const NOW: i64 = 1_767_225_600;

    #[test]
    fn key_proof_not_current_and_rejected_map_through_supervisor_attempt_error() {
        let not_current = || {
            ClientError::from(tunnel_exit_core::CoreError::Transport {
                scope: DEVICE_CERTIFICATE_NOT_CURRENT_SCOPE,
                detail: "the relay refused this device's certificate as expired or not yet valid on the relay's clock".to_owned(),
            })
        };
        let (_dir, valid) = profile_with_certificate((2025, 1, 1), (2030, 1, 1));
        let decided = attempt_error(not_current(), &valid, NOW);
        assert_eq!(decided.cause, Cause::TransportError);
        assert!(decided.retryable);
        assert!(decided.message.contains("valid on this host's clock"));

        let (_dir, future) = profile_with_certificate((2027, 1, 1), (2030, 1, 1));
        let decided = attempt_error(not_current(), &future, NOW);
        assert_eq!(decided.cause, Cause::TransportError);
        assert!(decided.retryable);

        let (_dir, expired) = profile_with_certificate((2020, 1, 1), (2025, 1, 1));
        let decided = attempt_error(not_current(), &expired, NOW);
        assert_eq!(decided.cause, Cause::CredentialError);
        assert!(!decided.retryable);

        let rejected = ClientError::from(tunnel_exit_core::CoreError::RelayRefusedKeyProof);
        let decided = attempt_error(rejected, &valid, NOW);
        assert_eq!(decided.cause, Cause::CredentialError);
        assert!(!decided.retryable);

        let identity = ClientError::from(tunnel_exit_core::CoreError::RelayRefusedIdentity);
        let error = SupervisorError::from_client(identity);
        assert_eq!(error.cause, Cause::CredentialError);
        assert!(!error.retryable);
    }
}
