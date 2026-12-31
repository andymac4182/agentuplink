//! Core M2 session configuration and validated local service descriptors.
//!
//! Unlike `tunnel-exit-node`'s operator profile (`RuntimeConfig`), this module
//! carries only what the M2 device runtime needs to connect, negotiate, and
//! enforce local stream/queue/service policy — without loading credential
//! files or depending on concrete adapter command lines or supervisor IPC.

use http::header::HeaderName;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    error::Error,
    fmt,
    path::PathBuf,
    sync::{Arc, OnceLock},
};
use tunnel_core::{ConfigError as CoreConfigError, RotationConfig};
use tunnel_protocol::{
    HttpWindow,
    congestion::{MasqueCongestion, TcpCongestion},
};
use tunnel_tcp_start::{Mode, TcpStart};
use url::Url;

pub const MAX_DEVICE_ID_LEN: usize = 128;
pub const MAX_EXPORT_NAME_LEN: usize = 128;
pub const DEFAULT_MAX_STREAMS: usize = 64;
pub const DEFAULT_QUEUE_FRAMES: usize = 128;
pub const DEFAULT_QUEUE_BYTES: usize = 8 * 1024 * 1024;
pub const DEFAULT_GRANT_TIMEOUT_MS: u64 = 5_000;
pub const MAX_GRANT_TIMEOUT_MS: u64 = 5_000;

/// The exit-side HTTP opening profile. `small-256` is deliberately explicit:
/// an exit configured for it still runs at the ordinary 64-stream ceiling
/// unless the relay also selects `http-open-256-v1` in WELCOME.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HttpOpenProfile {
    #[default]
    Standard,
    #[serde(rename = "small-256")]
    Small256,
}

pub const HTTP_OPEN_SMALL_256_STREAMS: usize = 256;
pub const HTTP_OPEN_SMALL_256_QUEUE_FRAMES: usize = 512;
pub const HTTP_OPEN_SMALL_256_OPEN_ENTRIES: usize = 512;

/// Kind of a local export.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExportKind {
    Echo,
    /// An `http-forward/1` export. It is admitted only when an in-process
    /// handler is registered for the same service identifier.
    #[serde(rename = "http-forward")]
    HttpForward,
    /// A raw bidirectional stream export (such as a filesystem 9P2000.L
    /// service). It is admitted only when a matching stream exporter is
    /// registered for the same service identifier and operation.
    #[serde(rename = "fs")]
    Fs,
}

/// Whether an `http-forward/1` export may participate in one-RTT HTTP opening
/// reservations (`http-open-v1`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum HttpOpenEligibility {
    /// General HTTP handler: allows bodyless-read and streaming upload
    /// reservations, never fixed-body POST reservations.
    #[default]
    General,
    /// Fixed-destination HTTP proxy: also allows fixed-body POST reservations.
    FixedPostEnabled,
    /// Typed adapter (e.g., MCP, ACP, CUA) or non-HTTP export: never eligible
    /// for HTTP opening reservations.
    Disabled,
}

/// Validated local service descriptor consumed by the M2 device runtime.
///
/// Translates operator-level export configuration into the protocol-level
/// policy the session actor enforces, without carrying concrete adapter
/// settings or command lines.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalServiceDescriptor {
    pub kind: ExportKind,
    /// Optional synthetic response marker for echo exports (at most 256 bytes).
    pub device_canary: Option<String>,
    /// Whether this service may participate in one-RTT HTTP opening
    /// reservations.
    pub http_open_eligibility: HttpOpenEligibility,
}

impl Default for LocalServiceDescriptor {
    fn default() -> Self {
        Self::echo()
    }
}

impl LocalServiceDescriptor {
    /// An echo service with no canary.
    #[must_use]
    pub fn echo() -> Self {
        Self {
            kind: ExportKind::Echo,
            device_canary: None,
            http_open_eligibility: HttpOpenEligibility::Disabled,
        }
    }

    /// A general `http-forward/1` service.
    #[must_use]
    pub fn http_forward() -> Self {
        Self {
            kind: ExportKind::HttpForward,
            device_canary: None,
            http_open_eligibility: HttpOpenEligibility::General,
        }
    }

    /// A raw bidirectional stream (`fs`) service.
    #[must_use]
    pub fn fs() -> Self {
        Self {
            kind: ExportKind::Fs,
            device_canary: None,
            http_open_eligibility: HttpOpenEligibility::Disabled,
        }
    }

    /// Attach an echo `device_canary`.
    #[must_use]
    pub fn with_device_canary(mut self, canary: impl Into<String>) -> Self {
        self.device_canary = Some(canary.into());
        self
    }

    /// Set the HTTP opening reservation eligibility.
    #[must_use]
    pub fn with_http_open_eligibility(mut self, eligibility: HttpOpenEligibility) -> Self {
        self.http_open_eligibility = eligibility;
        self
    }

    /// Validate this service descriptor.
    pub fn validate(&self) -> Result<(), SessionConfigError> {
        if self.kind == ExportKind::HttpForward && self.device_canary.is_some() {
            return Err(SessionConfigError::Invalid(
                "an http-forward export has no device_canary",
            ));
        }
        if self.kind == ExportKind::Fs && self.device_canary.is_some() {
            return Err(SessionConfigError::Invalid(
                "an fs export has no device_canary",
            ));
        }
        if let Some(canary) = &self.device_canary
            && canary.len() > 256
        {
            return Err(SessionConfigError::Invalid(
                "echo device_canary must be at most 256 bytes",
            ));
        }
        Ok(())
    }
}

/// Where the device proves possession of its private key.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum DeviceAuth {
    /// In the TLS handshake, as a client certificate. The relay's own device
    /// listener requires this.
    #[default]
    #[serde(rename = "mtls")]
    Mtls,
    /// In the protocol, after the WebSocket upgrade: the device signs the
    /// relay's single-use challenge. For a relay behind a TLS-terminating
    /// proxy. TLS can independently authenticate a viewer to the proxy.
    #[serde(rename = "key-proof")]
    KeyProof,
    /// Authenticate the edge with viewer mTLS and prove possession of the
    /// same device credential to the relay on each upgraded WebSocket.
    #[serde(rename = "mtls-and-key-proof")]
    MtlsAndKeyProof,
}

/// The physical device-to-relay transport selected by `[connection]`.
///
/// WebSockets remain the default and preserve the existing control/data
/// behavior. MASQUE is deliberately opt-in so a profile cannot silently
/// change its socket protocol when a binary is rebuilt with another feature
/// set.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum ConnectionTransport {
    /// HTTP/1.1 WebSocket control and data sockets (the default profile).
    #[default]
    #[serde(rename = "websocket")]
    WebSocket,
    /// MASQUE CONNECT-UDP control and data sockets.
    #[serde(rename = "masque")]
    Masque,
    /// MASQUE over HTTP/2/TCP, also opt-in.
    #[serde(rename = "masque-h2")]
    MasqueH2,
    /// Try MASQUE over HTTP/3/UDP, then HTTP/2/TCP, then WebSockets when a
    /// MASQUE implementation explicitly reports it is unavailable before
    /// CONNECT-UDP admission.
    #[serde(rename = "auto")]
    Auto,
}

/// `[connection]`: device authentication, transport, proxy, and optional
/// origin-bound WebSocket gateway settings.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectionConfig {
    /// `"websocket"` (default), `"masque"`, `"masque-h2"`, or `"auto"`
    /// (the latter three require the non-default `masque` Cargo feature).
    pub transport: ConnectionTransport,
    /// How this exit paces HTTP/3 MASQUE uploads to the relay: `"cubic"`
    /// (default) or the opt-in `"bbr"`.
    #[serde(skip_serializing_if = "is_cubic")]
    pub masque_congestion: MasqueCongestion,
    /// How this exit's operating system paces WebSocket and HTTP/2 uploads to
    /// the relay: `"system"` (default, whatever the host uses), `"cubic"` or
    /// the opt-in `"bbr"`. Linux only. A host that does not offer the choice
    /// keeps its own, and the exit logs that once.
    #[serde(skip_serializing_if = "is_system_congestion")]
    pub tcp_congestion: TcpCongestion,
    /// Act as soon as this host reaches the relay from another address, as
    /// after a change of Wi-Fi network, instead of waiting for silence.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub follow_network: bool,
    /// How this exit's TCP sockets to the relay start: `"system"` (default)
    /// or the opt-in `"until-loss"`, which keeps a socket of a long link on
    /// Reno until its first confirmed loss. Linux only
    /// (docs/long-distance-links.md).
    #[serde(skip_serializing_if = "is_system")]
    pub tcp_slow_start: Mode,
    /// The state behind [`Self::tcp_start`]. Never part of a profile document.
    #[serde(skip)]
    pub tcp_start_state: TcpStartState,
    /// `"mtls"` (default), `"key-proof"` or `"mtls-and-key-proof"`.
    pub device_auth: DeviceAuth,
    /// An HTTP proxy to reach the relay through, `http://host:port`. The
    /// client sends `CONNECT` and runs TLS to the relay inside the tunnel, so
    /// the proxy sees only the relay's host name and port. Proxy
    /// authentication is not supported, and no environment variable is read:
    /// the proxy is used only when it is named here.
    pub proxy: Option<String>,
    /// Optional TLS client certificate for a WebSocket key-proof connection
    /// to the configured relay origin. This identity is independent of the
    /// device key proved inside each WebSocket.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_client_certificate: Option<PathBuf>,
    /// Private key paired with `tls_client_certificate`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_client_key: Option<PathBuf>,
    /// Optional custom header for data attachment tickets. When absent,
    /// tickets continue to use `Authorization: Bearer ...`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attachment_ticket_header: Option<String>,
}

fn is_cubic(value: &MasqueCongestion) -> bool {
    *value == MasqueCongestion::Cubic
}

fn is_system_congestion(value: &TcpCongestion) -> bool {
    *value == TcpCongestion::System
}

fn is_system(value: &Mode) -> bool {
    *value == Mode::System
}

/// Parse the optional ticket header after keeping it inside a safe custom
/// header namespace. Routing and caller identity headers are not credentials
/// for this purpose and cannot be selected here.
pub(crate) fn validated_attachment_ticket_header(
    name: &str,
) -> Result<HeaderName, SessionConfigError> {
    let invalid = || {
        SessionConfigError::Invalid(
            "connection.attachment_ticket_header must be a safe custom x- header",
        )
    };
    if !tunnel_protocol::device_proof::valid_attachment_ticket_header(name) {
        return Err(invalid());
    }
    HeaderName::from_bytes(name.as_bytes()).map_err(|_| invalid())
}

/// Lets the clones of one profile share one set of counters, so they last
/// longer than a session. It is not a setting: any two values are equal.
#[derive(Clone, Debug, Default)]
pub struct TcpStartState(Arc<OnceLock<TcpStart>>);

impl TcpStartState {
    /// Whether [`ConnectionConfig::tcp_start`] has been initialized for this
    /// profile.
    #[must_use]
    pub fn is_initialized(&self) -> bool {
        self.0.get().is_some()
    }
}

impl PartialEq for TcpStartState {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for TcpStartState {}

impl ConnectionConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Validate the opt-in WebSocket gateway settings without reading files.
    pub fn validate_gateway_options(&self) -> Result<(), SessionConfigError> {
        match (
            self.tls_client_certificate.as_ref(),
            self.tls_client_key.as_ref(),
        ) {
            (Some(certificate), Some(key)) => {
                if certificate.as_os_str().is_empty() || key.as_os_str().is_empty() {
                    return Err(SessionConfigError::Invalid(
                        "connection TLS client certificate and key paths must not be empty",
                    ));
                }
                if certificate == key {
                    return Err(SessionConfigError::Invalid(
                        "connection TLS client certificate and key must use separate files",
                    ));
                }
                if self.device_auth != DeviceAuth::KeyProof
                    || self.transport != ConnectionTransport::WebSocket
                {
                    return Err(SessionConfigError::Invalid(
                        "connection TLS client certificate requires WebSocket device_auth = \"key-proof\"",
                    ));
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(SessionConfigError::Invalid(
                    "connection.tls_client_certificate and connection.tls_client_key must be configured together",
                ));
            }
            (None, None) => {}
        }

        if let Some(name) = &self.attachment_ticket_header {
            if self.transport != ConnectionTransport::WebSocket {
                return Err(SessionConfigError::Invalid(
                    "connection.attachment_ticket_header requires connection.transport = \"websocket\"",
                ));
            }
            let header = validated_attachment_ticket_header(name)?;
            if header
                == http::HeaderName::from_static(
                    crate::gateway_credential::GATEWAY_CREDENTIAL_HEADER,
                )
                || header
                    == http::HeaderName::from_static(
                        crate::gateway_credential::GATEWAY_CREDENTIAL_DENIAL_HEADER,
                    )
            {
                return Err(SessionConfigError::Invalid(
                    "connection.attachment_ticket_header conflicts with a reserved gateway credential header",
                ));
            }
        }
        Ok(())
    }

    /// What wraps this exit's TCP sockets to the relay. With `"until-loss"`
    /// the first call checks the system, and later calls on this value and
    /// its clones return the same [`TcpStart`].
    #[must_use]
    pub fn tcp_start(&self) -> TcpStart {
        match self.tcp_slow_start {
            Mode::System => TcpStart::default(),
            mode => {
                let start = self.tcp_start_state.0.get_or_init(|| TcpStart::new(mode));
                start.clone()
            }
        }
    }

    /// The counters of [`Self::tcp_start`], or `None` with `"system"`.
    #[must_use]
    pub fn tcp_start_counts(&self) -> Option<crate::TcpStartCounts> {
        let start = self.tcp_start();
        start.is_configured().then(|| start.snapshot().into())
    }

    /// The proxy's host and port, when one is configured.
    ///
    /// # Errors
    /// A proxy URL that is not `http://host:port` with nothing else.
    pub fn proxy_address(&self) -> Result<Option<(String, u16)>, SessionConfigError> {
        let Some(proxy) = &self.proxy else {
            return Ok(None);
        };
        let invalid = || {
            SessionConfigError::Invalid(
                "connection.proxy must be http://host:port with no credentials, path, query or fragment",
            )
        };
        let url = Url::parse(proxy).map_err(|_| invalid())?;
        if url.scheme() != "http"
            || url.username() != ""
            || url.password().is_some()
            || !matches!(url.path(), "" | "/")
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(invalid());
        }
        let host = url.host_str().ok_or_else(invalid)?;
        // `Url` brackets an IPv6 literal; a socket address wants it bare.
        let host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        // `http://host` has an implied port 80, which `port()` hides.
        let port = url.port_or_known_default().ok_or_else(invalid)?;
        Ok(Some((host, port)))
    }
}

/// Resource limits enforced before work enters a client queue.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsConfig {
    pub max_streams: usize,
    pub max_queue_frames: usize,
    pub max_queue_bytes: usize,
    /// Ceiling offered in HELLO. Both peers must opt in to a larger window.
    #[serde(skip_serializing_if = "HttpWindow::is_standard")]
    pub http_window_kib: HttpWindow,
    /// Opt in to the separately negotiated 32 MiB aggregate HTTP pool.
    /// Without the peer capability, the existing 20 MiB pool remains active.
    #[serde(default)]
    pub http_window_large_pool: bool,
    /// Explicit owner-local one-RTT HTTP opening profile.
    #[serde(default)]
    pub http_open_profile: HttpOpenProfile,
    /// Offer compressed HTTP body records. On by default, because nothing is
    /// compressed until the relay and the service also turn it on. Set it to
    /// false to keep the decompressor out of use on this exit.
    pub http_body_zstd: bool,
    /// Offer to keep a permission offer fresh for 30 seconds after a call,
    /// with one small message a second. On by default, because nothing is
    /// sent until the relay also turns it on and asks. Set it to false on a
    /// machine that should not send anything of its own.
    pub http_open_renew: bool,
    pub grant_timeout_ms: u64,
    pub operation_timeout_ms: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_streams: DEFAULT_MAX_STREAMS,
            max_queue_frames: DEFAULT_QUEUE_FRAMES,
            max_queue_bytes: DEFAULT_QUEUE_BYTES,
            http_window_kib: HttpWindow::default(),
            http_window_large_pool: false,
            http_open_profile: HttpOpenProfile::Standard,
            http_body_zstd: true,
            http_open_renew: true,
            grant_timeout_ms: DEFAULT_GRANT_TIMEOUT_MS,
            operation_timeout_ms: 30_000,
        }
    }
}

impl LimitsConfig {
    /// The complete `small-256` profile: the widest windows a relay can
    /// select. They are offers, so a relay that keeps the standard ones, or
    /// is from before them, gets the session it always had.
    #[must_use]
    pub fn distant() -> Self {
        Self {
            max_streams: HTTP_OPEN_SMALL_256_STREAMS,
            max_queue_frames: HTTP_OPEN_SMALL_256_QUEUE_FRAMES,
            max_queue_bytes: HttpWindow::EXIT_QUEUE_BYTES,
            http_window_kib: HttpWindow::MiB1,
            http_window_large_pool: true,
            http_open_profile: HttpOpenProfile::Small256,
            ..Self::default()
        }
    }

    pub fn validate(&self) -> Result<(), SessionConfigError> {
        match self.http_open_profile {
            HttpOpenProfile::Standard => {
                if self.max_streams == 0 || self.max_streams > DEFAULT_MAX_STREAMS {
                    return Err(SessionConfigError::Invalid(
                        "limits.max_streams must be between 1 and 64",
                    ));
                }
            }
            HttpOpenProfile::Small256 => {
                if self.max_streams != HTTP_OPEN_SMALL_256_STREAMS
                    || self.max_queue_frames < HTTP_OPEN_SMALL_256_QUEUE_FRAMES
                {
                    return Err(SessionConfigError::Invalid(
                        "limits.http_open_profile = small-256 requires limits.max_streams = 256 and limits.max_queue_frames >= 512",
                    ));
                }
                if self.http_window_kib != HttpWindow::MiB1
                    || !self.http_window_large_pool
                    || self.max_queue_bytes != HttpWindow::EXIT_QUEUE_BYTES
                {
                    return Err(SessionConfigError::Invalid(
                        "limits.http_open_profile = small-256 requires limits.http_window_kib = 1024, limits.http_window_large_pool = true, and limits.max_queue_bytes = 134217728",
                    ));
                }
            }
        }
        if self.max_queue_frames == 0 || self.max_queue_frames > 1_024 {
            return Err(SessionConfigError::Invalid(
                "limits.max_queue_frames must be between 1 and 1024",
            ));
        }
        if self.http_window_kib.is_standard() {
            if !(256 * 1024..=DEFAULT_QUEUE_BYTES).contains(&self.max_queue_bytes) {
                return Err(SessionConfigError::Invalid(
                    "limits.max_queue_bytes must be between 262144 and 8388608",
                ));
            }
        } else if self.max_queue_bytes != HttpWindow::EXIT_QUEUE_BYTES
            || self.max_queue_frames < 128
        {
            return Err(SessionConfigError::Invalid(
                "limits.http_window_kib above 128 requires limits.max_queue_bytes = 134217728 and limits.max_queue_frames >= 128",
            ));
        }
        if self.http_window_large_pool && self.http_window_kib.is_standard() {
            return Err(SessionConfigError::Invalid(
                "limits.http_window_large_pool requires limits.http_window_kib = 512 or 1024",
            ));
        }
        if self.grant_timeout_ms == 0 || self.grant_timeout_ms > MAX_GRANT_TIMEOUT_MS {
            return Err(SessionConfigError::Invalid(
                "limits.grant_timeout_ms must be between 1 and 5000",
            ));
        }
        if self.operation_timeout_ms == 0 || self.operation_timeout_ms > 300_000 {
            return Err(SessionConfigError::Invalid(
                "limits.operation_timeout_ms must be between 1 and 300000",
            ));
        }
        Ok(())
    }
}

/// Validated core configuration for one M2 device session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionConfig {
    /// Stable local device/connector label. The relay binds its authoritative
    /// identity to the client certificate, not this label.
    pub device_id: String,
    /// Relay device WebSocket endpoint. Only `wss://` URLs are accepted.
    pub relay_url: String,
    /// Validated local service descriptors by catalog service identifier.
    pub services: BTreeMap<String, LocalServiceDescriptor>,
    /// Hard local resource limits.
    pub limits: LimitsConfig,
    /// Validated M2 data-socket rotation policy.
    pub rotation: RotationConfig,
    /// Transport, key-proof profile, congestion and proxy policy.
    pub connection: ConnectionConfig,
}

impl Default for SessionConfig {
    fn default() -> Self {
        let mut services = BTreeMap::new();
        services.insert("echo".to_owned(), LocalServiceDescriptor::echo());
        Self {
            device_id: "my-device".to_owned(),
            relay_url: "wss://relay.example.invalid/v1/tunnel/control".to_owned(),
            services,
            limits: LimitsConfig::default(),
            rotation: RotationConfig::default(),
            connection: ConnectionConfig::default(),
        }
    }
}

impl SessionConfig {
    /// Validate the semantic core configuration contract.
    pub fn validate(&self) -> Result<(), SessionConfigError> {
        if self.device_id.is_empty()
            || self.device_id.len() > MAX_DEVICE_ID_LEN
            || !self
                .device_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(SessionConfigError::Invalid(
                "device_id must contain 1 to 128 ASCII letters, digits, dots, hyphens, or underscores",
            ));
        }

        let url = Url::parse(&self.relay_url)
            .map_err(|_| SessionConfigError::Invalid("relay_url must be a valid URL"))?;
        if url.scheme() != "wss" {
            return Err(SessionConfigError::Invalid(
                "relay_url must use wss://; insecure WebSockets are not supported",
            ));
        }
        if url.host_str().is_none() {
            return Err(SessionConfigError::Invalid(
                "relay_url must contain a DNS host",
            ));
        }
        if url.username() != "" || url.password().is_some() {
            return Err(SessionConfigError::Invalid(
                "relay_url must not contain credentials",
            ));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(SessionConfigError::Invalid(
                "relay_url must not contain a query or fragment",
            ));
        }
        if !url.path().ends_with("/control") {
            return Err(SessionConfigError::Invalid(
                "relay_url must be the explicit control endpoint ending in /control",
            ));
        }

        self.connection.proxy_address()?;
        self.connection.validate_gateway_options()?;
        if self.connection.masque_congestion != MasqueCongestion::Cubic
            && !matches!(
                self.connection.transport,
                ConnectionTransport::Masque | ConnectionTransport::Auto
            )
        {
            return Err(SessionConfigError::Invalid(
                "connection.masque_congestion requires connection.transport = \"masque\" or \"auto\"",
            ));
        }
        if self.connection.tcp_congestion != TcpCongestion::System
            && self.connection.transport == ConnectionTransport::Masque
        {
            return Err(SessionConfigError::Invalid(
                "connection.tcp_congestion does not apply to connection.transport = \"masque\"; use masque_congestion",
            ));
        }
        if self.connection.tcp_slow_start != Mode::System
            && self.connection.transport == ConnectionTransport::Masque
        {
            return Err(SessionConfigError::Invalid(
                "connection.tcp_slow_start needs a TCP transport, and connection.transport = \"masque\" uses only HTTP/3",
            ));
        }
        if self.connection.transport != ConnectionTransport::WebSocket {
            if self.connection.device_auth != DeviceAuth::Mtls {
                return Err(SessionConfigError::Invalid(
                    match self.connection.transport {
                        ConnectionTransport::Masque => {
                            "connection.transport = \"masque\" requires device_auth = \"mtls\""
                        }
                        ConnectionTransport::MasqueH2 => {
                            "connection.transport = \"masque-h2\" requires device_auth = \"mtls\""
                        }
                        ConnectionTransport::Auto => {
                            "connection.transport = \"auto\" requires device_auth = \"mtls\""
                        }
                        ConnectionTransport::WebSocket => unreachable!(),
                    },
                ));
            }
            if self.connection.proxy.is_some() {
                return Err(SessionConfigError::Invalid(
                    match self.connection.transport {
                        ConnectionTransport::Masque => {
                            "connection.transport = \"masque\" does not support connection.proxy"
                        }
                        ConnectionTransport::MasqueH2 => {
                            "connection.transport = \"masque-h2\" does not support connection.proxy"
                        }
                        ConnectionTransport::Auto => {
                            "connection.transport = \"auto\" does not support connection.proxy"
                        }
                        ConnectionTransport::WebSocket => unreachable!(),
                    },
                ));
            }
            if url.path() != "/v1/tunnel/control" {
                return Err(SessionConfigError::Invalid(
                    "MASQUE and auto require the direct /v1/tunnel/control endpoint",
                ));
            }
            #[cfg(not(feature = "masque"))]
            return Err(SessionConfigError::Invalid(
                "connection.transport requires the non-default masque feature",
            ));
        }
        self.limits.validate()?;
        self.rotation
            .validate()
            .map_err(SessionConfigError::Rotation)?;
        if self.services.is_empty() {
            return Err(SessionConfigError::Invalid(
                "at least one local export must be configured",
            ));
        }
        for (name, service) in &self.services {
            if name.is_empty()
                || name.len() > MAX_EXPORT_NAME_LEN
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            {
                return Err(SessionConfigError::Invalid(
                    "export names must contain 1 to 128 ASCII letters, digits, dots, hyphens, or underscores",
                ));
            }
            service.validate()?;
        }
        Ok(())
    }
}

/// Errors returned when validating a [`SessionConfig`].
#[derive(Debug)]
pub enum SessionConfigError {
    Rotation(CoreConfigError),
    Invalid(&'static str),
}

impl fmt::Display for SessionConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rotation(error) => write!(formatter, "{error}"),
            Self::Invalid(message) => formatter.write_str(message),
        }
    }
}

impl Error for SessionConfigError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Rotation(error) => Some(error),
            Self::Invalid(_) => None,
        }
    }
}

#[cfg(test)]
mod gateway_option_tests {
    use super::{ConnectionConfig, ConnectionTransport, DeviceAuth, SessionConfigError};
    use std::path::PathBuf;

    fn invalid(connection: &ConnectionConfig) -> &'static str {
        match connection.validate_gateway_options() {
            Ok(()) => panic!("gateway option should be invalid"),
            Err(SessionConfigError::Invalid(message)) => message,
            Err(SessionConfigError::Rotation(_)) => panic!("unexpected rotation error"),
        }
    }

    #[test]
    fn viewer_tls_paths_are_a_separate_key_proof_identity() {
        let mut connection = ConnectionConfig {
            tls_client_certificate: Some(PathBuf::from("viewer-cert.pem")),
            tls_client_key: Some(PathBuf::from("viewer-key.pem")),
            device_auth: DeviceAuth::KeyProof,
            ..ConnectionConfig::default()
        };
        assert!(connection.validate_gateway_options().is_ok());

        connection.device_auth = DeviceAuth::Mtls;
        assert!(invalid(&connection).contains("key-proof"));
        connection.device_auth = DeviceAuth::KeyProof;
        connection.transport = ConnectionTransport::Masque;
        assert!(invalid(&connection).contains("WebSocket"));
    }

    #[test]
    fn viewer_tls_paths_must_be_paired_nonempty_and_separate() {
        let mut connection = ConnectionConfig {
            tls_client_certificate: Some(PathBuf::from("viewer-cert.pem")),
            ..ConnectionConfig::default()
        };
        assert!(invalid(&connection).contains("configured together"));
        connection.tls_client_key = Some(PathBuf::from("viewer-cert.pem"));
        assert!(invalid(&connection).contains("separate files"));
        connection.tls_client_key = Some(PathBuf::from("viewer-key.pem"));
        connection.tls_client_certificate = Some(PathBuf::new());
        assert!(invalid(&connection).contains("must not be empty"));
    }

    #[test]
    fn custom_ticket_header_is_independent_and_rejects_routing_names() {
        let mut connection = ConnectionConfig {
            attachment_ticket_header: Some("x-session-ticket".to_owned()),
            ..ConnectionConfig::default()
        };
        assert!(connection.validate_gateway_options().is_ok());

        for name in [
            "authorization",
            "x-forwarded-host",
            "x-real-ip",
            "x-original-uri",
            "x-authorization",
            "x-proxy-route",
            "x-",
            "x ticket",
        ] {
            connection.attachment_ticket_header = Some(name.to_owned());
            assert!(
                invalid(&connection).contains("safe custom x- header"),
                "{name}"
            );
        }

        connection.attachment_ticket_header = Some("x-session-ticket".to_owned());
        for name in [
            crate::gateway_credential::GATEWAY_CREDENTIAL_HEADER,
            crate::gateway_credential::GATEWAY_CREDENTIAL_DENIAL_HEADER,
        ] {
            connection.attachment_ticket_header = Some(name.to_owned());
            assert!(connection.validate_gateway_options().is_err(), "{name}");
        }
        connection.attachment_ticket_header = Some("x-session-ticket".to_owned());
        connection.transport = ConnectionTransport::Masque;
        assert!(invalid(&connection).contains("websocket"));
    }
}
