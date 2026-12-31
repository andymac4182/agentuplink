//! Configuration owned by the runnable client.
//!
//! [`RuntimeConfig`] contains the endpoint and credential references that are
//! required to establish both mutually authenticated WebSockets.  The validated rotation
//! policy is carried for the pending M2 runtime integration; this module does
//! not itself schedule or perform data-socket handover.

use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    error::Error,
    fmt, fs,
    path::{Component, Path, PathBuf},
};
use tunnel_core::{ConfigError as CoreConfigError, RotationConfig};
pub use tunnel_exit_core::config::{
    ConnectionConfig, ConnectionTransport, DeviceAuth, ExportKind, HttpOpenEligibility,
    LimitsConfig, LocalServiceDescriptor, SessionConfig, SessionConfigError, TcpStartState,
};
#[cfg(test)]
use tunnel_exit_core::config::{HTTP_OPEN_SMALL_256_STREAMS, HttpOpenProfile};
use tunnel_protocol::congestion::{MasqueCongestion, TcpCongestion};
use tunnel_tcp_start::Mode;
use url::Url;

const MAX_DEVICE_ID_LEN: usize = 128;
const MAX_EXPORT_NAME_LEN: usize = 128;
/// Why an fs export is refused off Unix; the same words
/// `tunnel_fs_host::unsupported_host_reason` uses.
pub const FS_EXPORT_UNSUPPORTED_ON_THIS_HOST: &str =
    "filesystem exports are unsupported on this host";

/// The only edge suffix accepted by the explicit CloudFront compatibility
/// profile.  A direct profile never infers a classical credential from a
/// generic hostname.
pub const CLOUDFRONT_EDGE_SUFFIX: &str = ".cloudfront.net";
/// The fixed WebSocket endpoint used by the CloudFront compatibility profile.
pub const CLOUDFRONT_CONTROL_PATH: &str = "/v1/tunnel/control";

/// Runtime configuration for one foreground connector.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RuntimeConfig {
    /// Stable local device/connector label.  The relay binds its authoritative
    /// identity to the client certificate, not this label.
    pub device_id: String,
    /// Relay device WebSocket endpoint.  Only `wss://` URLs are accepted.
    pub relay_url: String,
    /// Optional owner-only JSON file refreshed by an external gateway
    /// credential broker. Only this path is stored in a profile; the value
    /// is read separately for each device WebSocket handshake.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_credential_file: Option<PathBuf>,
    /// Separate viewer-facing client identity for a TLS-terminating gateway.
    /// Device authentication remains the protocol key proof from
    /// `credentials`; this certificate is only presented on the viewer hop.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub viewer_mtls: Option<ViewerMtlsConfig>,
    /// Local client certificate and private key plus the relay trust bundle.
    pub credentials: CredentialConfig,
    /// Local exports by service identifier.
    pub exports: BTreeMap<String, ExportConfig>,
    /// Hard local resource limits.
    pub limits: LimitsConfig,
    /// Validated M2 data-socket rotation policy.  The connector runtime does
    /// not consume this policy until rotation is integrated.
    pub rotation: RotationConfig,
    /// `tunnel-exit-node connect`'s reconnect policy (M6-C23).  Only the CLI's
    /// supervisor loop reads it; the library's `connect` makes one attempt.
    pub reconnect: ReconnectConfig,
    /// The local supervisor status IPC endpoint (M6-06).
    pub supervisor: SupervisorConfig,
    /// `[connection]`: how the device proves its key, optional origin-bound
    /// WebSocket gateway credentials, and whether it dials through an HTTP
    /// proxy (task row E1-06). The default is the mTLS profile with a direct
    /// connection, and is not written to a serialized profile.
    #[serde(skip_serializing_if = "ConnectionConfig::is_default")]
    pub connection: ConnectionConfig,
}

impl<'de> Deserialize<'de> for RuntimeConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = RawRuntimeConfig::deserialize(deserializer)?;
        Self::try_from(raw).map_err(serde::de::Error::custom)
    }
}

impl RuntimeConfig {
    /// Parse and validate TOML without touching the filesystem.
    pub fn parse(input: &str) -> Result<Self, RuntimeConfigError> {
        // Deserialize the raw shape here instead of `Self`: the custom
        // `Deserialize` implementation turns the alias/required-path
        // conversion errors into a TOML serde error.  Keeping this direct
        // preserves those existing static validation messages while parse
        // failures still cross the redaction boundary below.
        let raw: RawRuntimeConfig = toml::from_str(input)
            .map_err(|error| RuntimeConfigError::Parse(toml_error_summary(&error, input)))?;
        let config = Self::try_from(raw)?;
        config.validate()?;
        Ok(config)
    }

    /// Load and validate a runtime configuration file.
    ///
    /// With either viewer TLS configuration shape, resolve its file paths
    /// from this file's parent so an embedded host can use the result
    /// directly. Profiles without viewer TLS retain their caller-controlled
    /// [`RuntimeConfig::resolve_relative_to`].
    pub fn load(path: impl AsRef<Path>) -> Result<Self, RuntimeConfigError> {
        let path = path.as_ref();
        let input = fs::read_to_string(path)?;
        let config = Self::parse(&input)?;
        if config.viewer_mtls.is_none()
            && config.connection.tls_client_certificate.is_none()
            && config.connection.tls_client_key.is_none()
        {
            return Ok(config);
        }
        let file = std::path::absolute(path)?;
        let config = config.resolve_relative_to(file.parent().unwrap_or_else(|| Path::new(".")));
        // Relative and absolute paths can now name the same credential.
        config.validate()?;
        Ok(config)
    }

    /// Validate the semantic configuration contract.
    pub fn validate(&self) -> Result<(), RuntimeConfigError> {
        if self.device_id.is_empty()
            || self.device_id.len() > MAX_DEVICE_ID_LEN
            || !self
                .device_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(RuntimeConfigError::Invalid(
                "device_id must contain 1 to 128 ASCII letters, digits, dots, hyphens, or underscores",
            ));
        }

        let url = Url::parse(&self.relay_url)
            .map_err(|_| RuntimeConfigError::Invalid("relay_url must be a valid URL"))?;
        if url.scheme() != "wss" {
            return Err(RuntimeConfigError::Invalid(
                "relay_url must use wss://; insecure WebSockets are not supported",
            ));
        }
        if url.host_str().is_none() {
            return Err(RuntimeConfigError::Invalid(
                "relay_url must contain a DNS host",
            ));
        }
        if url.username() != "" || url.password().is_some() {
            return Err(RuntimeConfigError::Invalid(
                "relay_url must not contain credentials",
            ));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(RuntimeConfigError::Invalid(
                "relay_url must not contain a query or fragment",
            ));
        }
        if !url.path().ends_with("/control") {
            return Err(RuntimeConfigError::Invalid(
                "relay_url must be the explicit control endpoint ending in /control",
            ));
        }

        self.credentials.validate()?;
        self.connection.proxy_address()?;
        self.connection
            .validate_gateway_options()
            .map_err(|error| match error {
                SessionConfigError::Invalid(message) => RuntimeConfigError::Invalid(message),
                SessionConfigError::Rotation(_) => {
                    RuntimeConfigError::Invalid("connection gateway settings are invalid")
                }
            })?;
        if self.connection.masque_congestion != MasqueCongestion::Cubic
            && !matches!(
                self.connection.transport,
                ConnectionTransport::Masque | ConnectionTransport::Auto
            )
        {
            return Err(RuntimeConfigError::Invalid(
                "connection.masque_congestion requires connection.transport = \"masque\" or \"auto\"",
            ));
        }
        if self.connection.tcp_congestion != TcpCongestion::System
            && self.connection.transport == ConnectionTransport::Masque
        {
            return Err(RuntimeConfigError::Invalid(
                "connection.tcp_congestion does not apply to connection.transport = \"masque\"; use masque_congestion",
            ));
        }
        if self.connection.tcp_slow_start != Mode::System
            && self.connection.transport == ConnectionTransport::Masque
        {
            return Err(RuntimeConfigError::Invalid(
                "connection.tcp_slow_start needs a TCP transport, and connection.transport = \"masque\" uses only HTTP/3",
            ));
        }
        if self.connection.transport != ConnectionTransport::WebSocket {
            if self.connection.device_auth != DeviceAuth::Mtls {
                return Err(RuntimeConfigError::Invalid(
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
                return Err(RuntimeConfigError::Invalid(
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
                return Err(RuntimeConfigError::Invalid(
                    "MASQUE and auto require the direct /v1/tunnel/control endpoint",
                ));
            }
            #[cfg(not(feature = "masque"))]
            return Err(RuntimeConfigError::Invalid(
                "connection.transport requires the non-default masque feature",
            ));
        }

        let connection_viewer = match (
            self.connection.tls_client_certificate.as_ref(),
            self.connection.tls_client_key.as_ref(),
        ) {
            (Some(client_certificate), Some(client_key)) => Some(ViewerMtlsConfig {
                client_certificate: client_certificate.clone(),
                client_key: client_key.clone(),
            }),
            (None, None) => None,
            _ => {
                return Err(RuntimeConfigError::Invalid(
                    "connection.tls_client_certificate and connection.tls_client_key must be configured together",
                ));
            }
        };
        if self.viewer_mtls.is_some() && connection_viewer.is_some() {
            return Err(RuntimeConfigError::Invalid(
                "configure one viewer TLS profile: [viewer_mtls] or connection.tls_client_certificate/key",
            ));
        }
        let viewer_mtls = self.viewer_mtls.as_ref().or(connection_viewer.as_ref());
        if let Some(viewer_mtls) = viewer_mtls {
            if self.connection.transport != ConnectionTransport::WebSocket
                || self.connection.device_auth != DeviceAuth::KeyProof
            {
                return Err(RuntimeConfigError::Invalid(
                    "viewer_mtls requires connection.transport = \"websocket\" and connection.device_auth = \"key-proof\"",
                ));
            }
            if viewer_mtls.client_certificate.as_os_str().is_empty() {
                return Err(RuntimeConfigError::Invalid(
                    "viewer_mtls.client_certificate path must not be empty",
                ));
            }
            if viewer_mtls.client_key.as_os_str().is_empty() {
                return Err(RuntimeConfigError::Invalid(
                    "viewer_mtls.client_key path must not be empty",
                ));
            }
            if paths_alias(&viewer_mtls.client_certificate, &viewer_mtls.client_key)
                || [
                    &self.credentials.client_certificate,
                    &self.credentials.client_key,
                    &self.credentials.server_ca,
                ]
                .into_iter()
                .any(|device_path| {
                    paths_alias(&viewer_mtls.client_certificate, device_path)
                        || paths_alias(&viewer_mtls.client_key, device_path)
                })
                || self
                    .gateway_credential_file
                    .as_ref()
                    .is_some_and(|gateway_path| {
                        paths_alias(&viewer_mtls.client_certificate, gateway_path)
                            || paths_alias(&viewer_mtls.client_key, gateway_path)
                    })
            {
                return Err(RuntimeConfigError::Invalid(
                    "viewer_mtls certificate and key must be separate from each other, device credentials, and gateway_credential_file",
                ));
            }
        }

        if let Some(path) = &self.gateway_credential_file {
            if !path.is_absolute() {
                return Err(RuntimeConfigError::Invalid(
                    "gateway_credential_file must be an absolute path",
                ));
            }
            if self.connection.transport != ConnectionTransport::WebSocket {
                return Err(RuntimeConfigError::Invalid(
                    "gateway_credential_file requires connection.transport = \"websocket\"",
                ));
            }
            if path == &self.credentials.client_certificate
                || path == &self.credentials.client_key
                || path == &self.credentials.server_ca
            {
                return Err(RuntimeConfigError::Invalid(
                    "gateway_credential_file must be separate from device credential files",
                ));
            }
            #[cfg(not(unix))]
            return Err(RuntimeConfigError::Invalid(
                "owner-only gateway credential files are supported only on Unix",
            ));
        }
        self.limits.validate()?;
        self.rotation
            .validate()
            .map_err(RuntimeConfigError::Rotation)?;
        self.reconnect.validate()?;
        if self
            .supervisor
            .ipc_path
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            return Err(RuntimeConfigError::Invalid(
                "supervisor.ipc_path must not be empty",
            ));
        }
        if self.exports.is_empty() {
            return Err(RuntimeConfigError::Invalid(
                "at least one local export must be configured",
            ));
        }
        for (name, export) in &self.exports {
            if name.is_empty()
                || name.len() > MAX_EXPORT_NAME_LEN
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            {
                return Err(RuntimeConfigError::Invalid(
                    "export names must contain 1 to 128 ASCII letters, digits, dots, hyphens, or underscores",
                ));
            }
            if export.kind == ExportKind::HttpForward && export.device_canary.is_some() {
                return Err(RuntimeConfigError::Invalid(
                    "an http-forward export has no device_canary",
                ));
            }
            if let Some(proxy) = &export.proxy {
                if export.kind != ExportKind::HttpForward {
                    return Err(RuntimeConfigError::Invalid(
                        "a proxy table is only valid on an http-forward export",
                    ));
                }
                if export.mcp.is_some()
                    || export.acp.is_some()
                    || export.cua.is_some()
                    || export.fs.is_some()
                {
                    return Err(RuntimeConfigError::Invalid(
                        "an export carries one of a proxy, mcp, acp or cua table, never two",
                    ));
                }
                proxy.validate().map_err(RuntimeConfigError::Invalid)?;
            }
            if let Some(mcp) = &export.mcp {
                if export.kind != ExportKind::HttpForward {
                    return Err(RuntimeConfigError::Invalid(
                        "an mcp table is only valid on an http-forward export",
                    ));
                }
                mcp.validate()
                    .map_err(|error| RuntimeConfigError::Invalid(error.0))?;
            }
            if let Some(acp) = &export.acp {
                if export.kind != ExportKind::HttpForward {
                    return Err(RuntimeConfigError::Invalid(
                        "an acp table is only valid on an http-forward export",
                    ));
                }
                if export.mcp.is_some() {
                    // One handler is registered per service identifier, so two
                    // application tables on one export would silently mean
                    // "whichever `with_*_exports` ran last".  Refusing is the
                    // only answer that cannot depend on registration order.
                    return Err(RuntimeConfigError::Invalid(
                        "an export carries either an mcp table or an acp table, never both",
                    ));
                }
                acp.validate()
                    .map_err(|error| RuntimeConfigError::Invalid(error.0))?;
            }
            if let Some(cua) = &export.cua {
                if export.kind != ExportKind::HttpForward {
                    return Err(RuntimeConfigError::Invalid(
                        "a cua table is only valid on an http-forward export",
                    ));
                }
                if export.mcp.is_some() || export.acp.is_some() {
                    return Err(RuntimeConfigError::Invalid(
                        "an export carries one of an mcp, acp or cua table, never two",
                    ));
                }
                cua.validate()?;
            }
            match (export.kind, export.fs.as_ref()) {
                (ExportKind::Fs, None) => {
                    return Err(RuntimeConfigError::Invalid(
                        "an fs export requires an [exports.<service>.fs] table naming its root",
                    ));
                }
                (kind, Some(_)) if kind != ExportKind::Fs => {
                    return Err(RuntimeConfigError::Invalid(
                        "an fs table is only valid on an fs export",
                    ));
                }
                (ExportKind::Fs, Some(fs)) => {
                    // Gate 2 declares filesystem exports unsupported off Unix
                    // (`tunnel_fs_host::unsupported_host_reason`). Refused
                    // here, at `config check` and at startup, so a configured
                    // export is a named error rather than one that silently
                    // answers every session `root_unavailable`.
                    if cfg!(not(unix)) {
                        return Err(RuntimeConfigError::Invalid(
                            FS_EXPORT_UNSUPPORTED_ON_THIS_HOST,
                        ));
                    }
                    if fs.root.as_os_str().is_empty() {
                        return Err(RuntimeConfigError::Invalid(
                            "an fs export must name a root directory",
                        ));
                    }
                    if fs.capabilities.is_empty() {
                        // Default deny: an export granting nothing admits no
                        // session at all, rather than one that can do nothing.
                        return Err(RuntimeConfigError::Invalid(
                            "an fs export must name at least one capability",
                        ));
                    }
                    for capability in &fs.capabilities {
                        if tunnel_fs_core::Capability::parse(capability).is_none() {
                            return Err(RuntimeConfigError::Invalid(
                                "fs capabilities are read, write, list and delete",
                            ));
                        }
                    }
                }
                _ => {}
            }
            if export.kind == ExportKind::Fs && export.device_canary.is_some() {
                return Err(RuntimeConfigError::Invalid(
                    "an fs export has no device_canary",
                ));
            }
            if let Some(canary) = &export.device_canary
                && canary.len() > 256
            {
                return Err(RuntimeConfigError::Invalid(
                    "echo device_canary must be at most 256 bytes",
                ));
            }
        }
        Ok(())
    }

    /// Whether this is the narrowly scoped, legacy CloudFront mTLS profile.
    ///
    /// This is a derived tag rather than a free-form TOML switch: only a
    /// direct `wss://` WebSocket to a single-label lower-case CloudFront edge,
    /// using the fixed control path and mTLS with no proxy, can select the
    /// classical P-256 compatibility identity.  All other profiles remain
    /// direct ML-DSA profiles.
    #[must_use]
    pub fn is_cloudfront_compatibility_profile(&self) -> bool {
        if self.connection.transport != ConnectionTransport::WebSocket
            || self.connection.device_auth != DeviceAuth::Mtls
            || self.connection.proxy.is_some()
        {
            return false;
        }
        let Ok(url) = Url::parse(&self.relay_url) else {
            return false;
        };
        let Some(host) = url.host_str() else {
            return false;
        };
        url.scheme() == "wss"
            && url.username().is_empty()
            && url.password().is_none()
            && url.port().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.path() == CLOUDFRONT_CONTROL_PATH
            && valid_cloudfront_edge(host)
    }

    /// Require the explicit CloudFront profile shape before generating its
    /// classical compatibility CSR.  This keeps the exception from becoming
    /// a general P-256 fallback for direct deployments.
    pub fn validate_cloudfront_compatibility_profile(&self) -> Result<(), RuntimeConfigError> {
        if self.is_cloudfront_compatibility_profile() {
            Ok(())
        } else {
            Err(RuntimeConfigError::Invalid(
                "CloudFront compatibility requires a direct wss://*.cloudfront.net/v1/tunnel/control mTLS profile without a proxy",
            ))
        }
    }

    /// Resolve relative credential and supervisor paths against the directory
    /// containing the configuration file. Absolute paths are preserved. With
    /// viewer TLS enabled, the base is absolute so a later resolution stays
    /// idempotent; profiles without viewer TLS keep their existing path
    /// behavior.
    #[must_use]
    pub fn resolve_relative_to(&self, base: impl AsRef<Path>) -> Self {
        let base = base.as_ref();
        let has_viewer_tls = self.viewer_mtls.is_some()
            || self.connection.tls_client_certificate.is_some()
            || self.connection.tls_client_key.is_some();
        let resolved_base = if has_viewer_tls {
            absolute_base(base)
        } else {
            base.to_owned()
        };
        let resolve = |path: &Path| {
            if path.is_absolute() {
                path.to_owned()
            } else {
                resolved_base.join(path)
            }
        };
        let mut resolved = self.clone();
        resolved.credentials = self.credentials.resolve_relative_to(&resolved_base);
        resolved.viewer_mtls = self
            .viewer_mtls
            .as_ref()
            .map(|viewer_mtls| viewer_mtls.resolve_relative_to(&resolved_base));
        resolved.connection.tls_client_certificate = self
            .connection
            .tls_client_certificate
            .as_deref()
            .map(resolve);
        resolved.connection.tls_client_key = self.connection.tls_client_key.as_deref().map(resolve);
        resolved.supervisor.ipc_path = self.supervisor.ipc_path.as_deref().map(resolve);
        resolved
    }

    /// Translate this operator profile into a validated core [`SessionConfig`]
    /// carrying only protocol-level local service descriptors.
    #[must_use]
    pub fn to_session_config(&self) -> SessionConfig {
        let services = self
            .exports
            .iter()
            .map(|(name, export)| {
                let http_open_eligibility = if export.kind != ExportKind::HttpForward
                    || export.mcp.is_some()
                    || export.acp.is_some()
                    || export.cua.is_some()
                    || export.fs.is_some()
                {
                    HttpOpenEligibility::Disabled
                } else if export.proxy.is_some() {
                    HttpOpenEligibility::FixedPostEnabled
                } else {
                    HttpOpenEligibility::General
                };
                (
                    name.clone(),
                    LocalServiceDescriptor {
                        kind: export.kind,
                        device_canary: export.device_canary.clone(),
                        http_open_eligibility,
                    },
                )
            })
            .collect();
        SessionConfig {
            device_id: self.device_id.clone(),
            relay_url: self.relay_url.clone(),
            services,
            limits: self.limits.clone(),
            rotation: self.rotation.clone(),
            connection: self.connection.clone(),
        }
    }

    /// The local supervisor socket `connect` listens on and `status` and
    /// `doctor` read (M6-06).
    ///
    /// `[supervisor] ipc_path` when set; otherwise `supervisor.sock` in the
    /// directory holding the client private key, which `credentials create`
    /// makes owner-only (`0700`) and `doctor` checks. That default is the
    /// recommendation recorded in task row M0-03 (options (c) with (a)),
    /// applied by default pending owner confirmation (2026-09-25).
    #[must_use]
    pub fn supervisor_socket_path(&self) -> PathBuf {
        match &self.supervisor.ipc_path {
            Some(path) => path.clone(),
            None => self
                .credentials
                .client_key
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(DEFAULT_SUPERVISOR_SOCKET_NAME),
        }
    }
}

fn valid_cloudfront_edge(host: &str) -> bool {
    let Some(prefix) = host.strip_suffix(CLOUDFRONT_EDGE_SUFFIX) else {
        return false;
    };
    if host != host.to_ascii_lowercase()
        || prefix.len() < 3
        || prefix.len() > 63
        || prefix.contains('.')
    {
        return false;
    }
    let bytes = prefix.as_bytes();
    bytes
        .first()
        .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && bytes
            .last()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

/// File name of the default supervisor socket, beside the client key.
pub const DEFAULT_SUPERVISOR_SOCKET_NAME: &str = "supervisor.sock";

/// `[supervisor]`: where `connect` publishes its read-only status (M6-06).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SupervisorConfig {
    /// Explicit socket path; relative paths resolve from the profile's
    /// directory. Unset means `supervisor.sock` beside the client key.
    pub ipc_path: Option<PathBuf>,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        let mut exports = BTreeMap::new();
        exports.insert("echo".to_owned(), ExportConfig::default());
        Self {
            device_id: "my-device".to_owned(),
            relay_url: "wss://relay.example.invalid/v1/tunnel/control".to_owned(),
            gateway_credential_file: None,
            viewer_mtls: None,
            credentials: CredentialConfig::default(),
            exports,
            limits: LimitsConfig::default(),
            rotation: RotationConfig::default(),
            reconnect: ReconnectConfig::default(),
            supervisor: SupervisorConfig::default(),
            connection: ConnectionConfig::default(),
        }
    }
}

/// Viewer-facing client identity for a TLS-terminating gateway.
///
/// These paths are independent of [`CredentialConfig`], which holds the
/// device identity used by protocol key proof and the relay trust bundle.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewerMtlsConfig {
    /// Client certificate chain presented to the first TLS terminator.
    pub client_certificate: PathBuf,
    /// Private key corresponding to `client_certificate`.
    pub client_key: PathBuf,
}

impl fmt::Debug for ViewerMtlsConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ViewerMtlsConfig")
            .field("client_certificate", &"[redacted]")
            .field("client_key", &"[redacted]")
            .finish()
    }
}

impl ViewerMtlsConfig {
    fn resolve_relative_to(&self, base: &Path) -> Self {
        let resolve = |path: &Path| {
            if path.is_absolute() {
                path.to_owned()
            } else {
                base.join(path)
            }
        };
        Self {
            client_certificate: resolve(&self.client_certificate),
            client_key: resolve(&self.client_key),
        }
    }
}

fn absolute_base(base: &Path) -> PathBuf {
    if base.is_absolute() {
        return base.to_owned();
    }
    std::env::current_dir().map_or_else(|_| base.to_owned(), |cwd| cwd.join(base))
}

fn paths_alias(left: &Path, right: &Path) -> bool {
    lexical_path(left) == lexical_path(right)
}

fn lexical_path(path: &Path) -> PathBuf {
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(components.last(), Some(Component::Normal(_))) {
                    components.pop();
                } else if !path.is_absolute() {
                    components.push(Component::ParentDir);
                }
            }
            component => components.push(component),
        }
    }
    components
        .into_iter()
        .fold(PathBuf::new(), |mut normalized, component| {
            normalized.push(component.as_os_str());
            normalized
        })
}

/// Where the device private key is held and how it is loaded.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeviceKeyPolicy {
    /// Generate/load an ML-DSA-65 software private key. This is the default;
    /// existing classical software material remains loadable for the
    /// explicitly supported compatibility profiles.
    #[default]
    Software,
    /// For a direct profile, use ML-DSA-65 software because the platform
    /// hardware providers currently expose only classical P-256.  The
    /// explicitly validated CloudFront compatibility profile may instead use
    /// its opaque P-256 hardware reference and its software P-256 fallback.
    PreferHardware,
    /// Require a hardware key where the selected profile supports its
    /// algorithm.  Direct ML-DSA-65 profiles fail before key creation while
    /// the explicit CloudFront compatibility profile requires P-256 hardware.
    RequireHardware,
}

/// Paths used to construct the client TLS identity.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialConfig {
    #[serde(alias = "certificate", alias = "cert", alias = "client_cert")]
    pub client_certificate: PathBuf,
    #[serde(alias = "private_key", alias = "key", alias = "client_key")]
    pub client_key: PathBuf,
    #[serde(alias = "ca", alias = "server_ca")]
    pub server_ca: PathBuf,
    /// Policy used when loading `client_key` (PEM or an opaque hardware
    /// reference).
    #[serde(default)]
    pub key_policy: DeviceKeyPolicy,
    /// The three files' bytes, once [`CredentialConfig::pin`] has read them
    /// (task row M0-07).  Never part of a profile document: `connect` sets it
    /// when it starts, so a supervisor keeps the pair it started with until
    /// it is stopped and started, whatever `credentials renew` does on disk.
    #[serde(skip)]
    pub pinned: Option<crate::credentials::PinnedCredentials>,
}

impl Default for CredentialConfig {
    fn default() -> Self {
        Self {
            client_certificate: PathBuf::from("device-cert.pem"),
            client_key: PathBuf::from("device-key.pem"),
            server_ca: PathBuf::from("server-ca.pem"),
            key_policy: DeviceKeyPolicy::default(),
            pinned: None,
        }
    }
}

impl CredentialConfig {
    /// Read the certificate chain, private key and server trust once and use
    /// those bytes for every later session and rotation (M0-07).
    pub fn pin(&mut self) -> Result<(), crate::credentials::CredentialError> {
        self.pinned = Some(crate::credentials::PinnedCredentials::read(self)?);
        Ok(())
    }

    fn validate(&self) -> Result<(), RuntimeConfigError> {
        for (label, path) in [
            ("client certificate", &self.client_certificate),
            ("client private key", &self.client_key),
            ("server CA", &self.server_ca),
        ] {
            if path.as_os_str().is_empty() {
                return Err(RuntimeConfigError::Invalid(match label {
                    "client certificate" => "client certificate path must not be empty",
                    "client private key" => "client private key path must not be empty",
                    _ => "server CA path must not be empty",
                }));
            }
        }
        if self.client_certificate == self.client_key || self.client_certificate == self.server_ca {
            return Err(RuntimeConfigError::Invalid(
                "credential paths must refer to separate files",
            ));
        }
        Ok(())
    }

    fn resolve_relative_to(&self, base: &Path) -> Self {
        let resolve = |path: &Path| {
            if path.is_absolute() {
                path.to_owned()
            } else {
                base.join(path)
            }
        };
        Self {
            client_certificate: resolve(&self.client_certificate),
            client_key: resolve(&self.client_key),
            server_ca: resolve(&self.server_ca),
            key_policy: self.key_policy,
            pinned: self.pinned.clone(),
        }
    }
}

/// One local service that this connector exposes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExportConfig {
    #[serde(rename = "type", alias = "kind")]
    pub kind: ExportKind,
    /// Optional synthetic response marker.  It is returned by the relay's
    /// test adapter and never treated as a credential or executable path.
    pub device_canary: Option<String>,
    /// An MCP export served by the connector itself (M3-02): only valid on
    /// an `http-forward` export.  See `tunnel_mcp_export::config`.
    pub mcp: Option<tunnel_mcp_export::McpExportConfig>,
    /// An ACP export served by the connector itself (M8 chunk 3): only valid
    /// on an `http-forward` export, and never alongside an `mcp` table on the
    /// same export.  See `tunnel_acp_export::config`.
    pub acp: Option<tunnel_acp_export::AcpExportConfig>,
    /// A filesystem export served by the connector itself (M4 gate 4): only
    /// valid on an `fs` export, and required on one.  The root is operator
    /// configuration and is the one path this profile opens by name.
    pub fs: Option<FsExportSettings>,
    /// A `computer.v1` (CUA) export served by the connector itself (M5
    /// Lane B): only valid on an `http-forward` export, never alongside an
    /// `mcp` or `acp` table. **Parsed and validated by every build, served
    /// only by a build with the non-default `cua` feature, and then only
    /// when `AGENT_TUNNEL_CUA_LANE_B=1` is set** (see
    /// [`crate::http_forward::HttpHandlers::with_cua_exports`]).
    pub cua: Option<CuaExportSettings>,
    /// A fixed-destination HTTP proxy export. Only valid on `http-forward`
    /// exports and mutually exclusive with MCP, ACP, CUA and filesystem
    /// tables.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<crate::HttpProxyConfig>,
}

/// The pinned `computer.v1` profile identifier. Kept here, rather than read
/// from `tunnel-cua`, so a build without the `cua` feature can still refuse a
/// misspelt table at `config check`.
pub const CUA_PROFILE_ID: &str = "computer-v1";

/// The environment variable a device must set, to `1`, before a build with
/// the `cua` feature will serve a CUA export (M5 Lane B's opt-in).
pub const CUA_OPT_IN_ENV: &str = "AGENT_TUNNEL_CUA_LANE_B";

/// Ceiling on a declared point-space dimension; matches
/// `tunnel_cua::capture::MAX_CAPTURE_DIMENSION`.
pub const MAX_CUA_POINT_DIMENSION: u32 = 65_535;

/// Ceiling on the configured backend startup wait; matches
/// `tunnel_cua_export::config::MAX_STARTUP`.
pub const MAX_CUA_STARTUP_SECONDS: u64 = 120;

/// The operator configuration of one CUA export (M5 Lane B).
///
/// **Only for a dedicated, disposable machine.** A CUA backend moves a real
/// pointer and types on a real keyboard; `AGENTS.md` forbids exercising it
/// against anyone's active desktop.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CuaExportSettings {
    /// `computer-v1`, the only pinned profile.
    pub profile: String,
    /// The target OS session name the input lease is taken on. Default
    /// `primary`.
    pub target: Option<String>,
    /// The display's size in **input point space** (M5-C19 option (b),
    /// applied by default pending owner confirmation, 2026-09-25). Both or
    /// neither. With neither, every coordinate is refused
    /// (`CaptureRefusal::ScaleUndeclared`); with both, each capture's scale is
    /// derived from its own image, and the export refuses to declare a size
    /// the backend's `get_screen_size` contradicts.
    pub point_width: Option<u32>,
    pub point_height: Option<u32>,
    /// The `computer.v1` operations this device will serve **at most** (the
    /// local-configuration term of the capability intersection). Default
    /// deny: an empty list is refused.
    pub operations: Vec<String>,
    pub backend: CuaBackendSettings,
}

/// The supervised CUA backend process.
///
/// The backend publishes the loopback address it bound in `address_file`;
/// the device reads it back and refuses anything that is not loopback. The
/// address is never configured.
#[derive(Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CuaBackendSettings {
    /// Absolute path of the executable, run directly, never through a shell.
    pub command: PathBuf,
    pub args: Vec<String>,
    /// Absolute working directory.
    pub workspace: PathBuf,
    /// Absolute path the backend writes its bound loopback address to.
    pub address_file: PathBuf,
    /// Names copied from the connector's own environment when set.
    pub inherit_env: Vec<String>,
    /// Explicit environment values. The child environment is cleared first.
    pub env: BTreeMap<String, String>,
    /// How long to wait for the address, in seconds (default 20, at most 120).
    pub startup_seconds: Option<u64>,
}

/// `Debug` prints no argument or environment value: those may carry operator
/// secrets.
impl std::fmt::Debug for CuaBackendSettings {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CuaBackendSettings")
            .field("args", &self.args.len())
            .field("env_names", &self.env.keys().collect::<Vec<_>>())
            .field("inherit_env", &self.inherit_env)
            .field("startup_seconds", &self.startup_seconds)
            .finish_non_exhaustive()
    }
}

impl CuaExportSettings {
    /// Validate what can be validated without the `cua` feature.
    ///
    /// # Errors
    /// The first rule violated.
    pub fn validate(&self) -> Result<(), RuntimeConfigError> {
        if self.profile != CUA_PROFILE_ID {
            return Err(RuntimeConfigError::Invalid(
                "a cua export's profile must be computer-v1",
            ));
        }
        if let Some(target) = &self.target
            && (target.is_empty() || target.len() > 128)
        {
            return Err(RuntimeConfigError::Invalid(
                "a cua export's target must be 1 to 128 bytes",
            ));
        }
        match (self.point_width, self.point_height) {
            (None, None) => {}
            (Some(width), Some(height))
                if (1..=MAX_CUA_POINT_DIMENSION).contains(&width)
                    && (1..=MAX_CUA_POINT_DIMENSION).contains(&height) => {}
            _ => {
                return Err(RuntimeConfigError::Invalid(
                    "a cua export declares point_width and point_height together, each 1..=65535",
                ));
            }
        }
        if self.operations.is_empty() {
            return Err(RuntimeConfigError::Invalid(
                "a cua export must name at least one operation",
            ));
        }
        let backend = &self.backend;
        for path in [&backend.command, &backend.workspace, &backend.address_file] {
            if !path.is_absolute() {
                return Err(RuntimeConfigError::Invalid(
                    "a cua backend's command, workspace and address_file must be absolute paths",
                ));
            }
        }
        if backend.address_file == backend.workspace {
            return Err(RuntimeConfigError::Invalid(
                "a cua backend's address_file must not be its workspace",
            ));
        }
        if let Some(seconds) = backend.startup_seconds
            && !(1..=MAX_CUA_STARTUP_SECONDS).contains(&seconds)
        {
            return Err(RuntimeConfigError::Invalid(
                "a cua backend's startup_seconds must be 1..=120",
            ));
        }
        Ok(())
    }
}

/// The operator configuration of one filesystem export.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FsExportSettings {
    /// The host directory the export is rooted at.
    pub root: PathBuf,
    /// The capabilities this device will serve **at most**.
    ///
    /// The session's effective grant is this intersected with what the relay's
    /// OPEN named, so a relay can only ever narrow it. Default deny: an export
    /// that names nothing admits no session, which is gate 1's own rule.
    pub capabilities: Vec<String>,
    /// The optional provider features this export implements.
    ///
    /// The descriptor's own `features` spellings — `atomicRename`,
    /// `exclusiveCreate`, `symlinks`, `hardLinks` and the rest. **Default
    /// none**, which is the contract's own default: every feature is opt-in,
    /// and `hardLinks` in particular switches off the `st_nlink` write refusal,
    /// so an export that enabled one by omission would be wider than the
    /// operator asked for. A name this build does not know is ignored rather
    /// than refused, which can only ever fail to turn something on.
    pub features: Vec<String>,
}

impl Default for FsExportSettings {
    fn default() -> Self {
        Self {
            root: PathBuf::new(),
            capabilities: Vec::new(),
            features: Vec::new(),
        }
    }
}

impl Default for ExportConfig {
    fn default() -> Self {
        Self {
            kind: ExportKind::Echo,
            device_canary: None,
            mcp: None,
            acp: None,
            fs: None,
            cua: None,
            proxy: None,
        }
    }
}

/// Smallest `reconnect.initial_delay_ms`: below this a retry loop against a
/// relay that refuses at once is a busy loop in all but name.
pub const MIN_RECONNECT_DELAY_MS: u64 = 100;
/// Largest `reconnect.max_delay_ms` (5 minutes): a device may not stay away
/// from a relay that came back for longer than this after its last attempt.
pub const MAX_RECONNECT_DELAY_MS: u64 = 300_000;

/// How `tunnel-exit-node connect` reconnects after a retryable end of session
/// (task row M6-C23).  The defaults are the documented policy in
/// docs/runtime.md ("Reconnecting"): first delay about 1 s, doubling, capped
/// at 60 s, jittered, and no attempt limit.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReconnectConfig {
    /// `false` makes `connect` exit on the first end of session, as it did
    /// before M6-C23, for a supervisor that prefers to own restarts.  The
    /// `--no-reconnect` flag sets it for one run.
    pub enabled: bool,
    /// Upper bound of the first delay; the n-th consecutive failed attempt's
    /// bound is `initial_delay_ms * 2^(n-1)`, capped at `max_delay_ms`.
    pub initial_delay_ms: u64,
    /// Cap on every delay.
    pub max_delay_ms: u64,
    /// Consecutive failed attempts after which `connect` gives up and exits
    /// with the last attempt's cause; `0` means no limit.  The count resets
    /// when a session has stayed ready for `max_delay_ms`.
    pub max_attempts: u32,
}

impl Default for ReconnectConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            initial_delay_ms: 1_000,
            max_delay_ms: 60_000,
            max_attempts: 0,
        }
    }
}

impl ReconnectConfig {
    fn validate(&self) -> Result<(), RuntimeConfigError> {
        if self.initial_delay_ms < MIN_RECONNECT_DELAY_MS
            || self.initial_delay_ms > MAX_RECONNECT_DELAY_MS
        {
            return Err(RuntimeConfigError::Invalid(
                "reconnect.initial_delay_ms must be between 100 and 300000",
            ));
        }
        if self.max_delay_ms < self.initial_delay_ms || self.max_delay_ms > MAX_RECONNECT_DELAY_MS {
            return Err(RuntimeConfigError::Invalid(
                "reconnect.max_delay_ms must be between reconnect.initial_delay_ms and 300000",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRuntimeConfig {
    device_id: String,
    #[serde(default, alias = "endpoint", alias = "relay_endpoint")]
    relay_url: Option<String>,
    /// Read an origin-bound credential from an owner-only broker file
    /// before each device WebSocket handshake.
    #[serde(default)]
    gateway_credential_file: Option<PathBuf>,
    /// Present a separate client certificate to the WebSocket gateway and
    /// prove the device key to the relay.
    #[serde(default)]
    viewer_mtls: Option<ViewerMtlsConfig>,
    #[serde(default)]
    credentials: Option<RawCredentialConfig>,
    #[serde(
        default,
        alias = "client_certificate",
        alias = "certificate",
        alias = "cert"
    )]
    client_cert: Option<PathBuf>,
    #[serde(default, alias = "client_key", alias = "private_key", alias = "key")]
    private_key: Option<PathBuf>,
    #[serde(default, alias = "server_ca", alias = "ca")]
    trust_bundle: Option<PathBuf>,
    #[serde(default)]
    exports: Option<BTreeMap<String, ExportConfig>>,
    #[serde(default)]
    limits: LimitsConfig,
    #[serde(default)]
    rotation: RotationConfig,
    #[serde(default)]
    reconnect: ReconnectConfig,
    #[serde(default)]
    supervisor: SupervisorConfig,
    #[serde(default)]
    connection: ConnectionConfig,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCredentialConfig {
    #[serde(alias = "certificate", alias = "cert", alias = "client_cert")]
    client_certificate: Option<PathBuf>,
    #[serde(alias = "private_key", alias = "key", alias = "client_key")]
    client_key: Option<PathBuf>,
    #[serde(alias = "ca", alias = "server_ca")]
    server_ca: Option<PathBuf>,
    #[serde(default)]
    key_policy: DeviceKeyPolicy,
}

impl TryFrom<RawRuntimeConfig> for RuntimeConfig {
    type Error = RuntimeConfigError;

    fn try_from(raw: RawRuntimeConfig) -> Result<Self, Self::Error> {
        let credentials = raw.credentials.unwrap_or(RawCredentialConfig {
            client_certificate: None,
            client_key: None,
            server_ca: None,
            key_policy: DeviceKeyPolicy::default(),
        });
        let choose_path =
            |flat: Option<PathBuf>, nested: Option<PathBuf>, label: &'static str| match (
                flat, nested,
            ) {
                (Some(flat), Some(nested)) if flat != nested => {
                    Err(RuntimeConfigError::Invalid(label))
                }
                (Some(flat), _) | (_, Some(flat)) => Ok(flat),
                (None, None) => Err(RuntimeConfigError::Invalid(label)),
            };
        let relay_url = raw
            .relay_url
            .ok_or(RuntimeConfigError::Invalid("relay_url is required"))?;
        let credentials = CredentialConfig {
            client_certificate: choose_path(
                raw.client_cert,
                credentials.client_certificate,
                "client certificate path is required",
            )?,
            client_key: choose_path(
                raw.private_key,
                credentials.client_key,
                "client private key path is required",
            )?,
            server_ca: choose_path(
                raw.trust_bundle,
                credentials.server_ca,
                "server CA path is required",
            )?,
            key_policy: credentials.key_policy,
            pinned: None,
        };
        let exports = raw.exports.unwrap_or_else(|| {
            let mut map = BTreeMap::new();
            map.insert("echo".to_owned(), ExportConfig::default());
            map
        });
        Ok(Self {
            device_id: raw.device_id,
            relay_url,
            gateway_credential_file: raw.gateway_credential_file,
            viewer_mtls: raw.viewer_mtls,
            credentials,
            exports,
            limits: raw.limits,
            rotation: raw.rotation,
            reconnect: raw.reconnect,
            supervisor: raw.supervisor,
            connection: raw.connection,
        })
    }
}

/// Errors produced while parsing or validating a runtime configuration.
#[derive(Debug)]
pub enum RuntimeConfigError {
    Io(std::io::Error),
    /// A TOML parse/deserialization failure reduced to safe diagnostics.
    ///
    /// The TOML crate retains the complete source document in its error.  A
    /// profile is host-controlled input and may contain private paths or
    /// operator secrets, so this public error never retains that source or
    /// exposes parser text.  See `TomlErrorSummary`.
    Parse(TomlErrorSummary),
    Rotation(CoreConfigError),
    Invalid(&'static str),
}

impl From<SessionConfigError> for RuntimeConfigError {
    fn from(error: SessionConfigError) -> Self {
        match error {
            SessionConfigError::Rotation(error) => Self::Rotation(error),
            SessionConfigError::Invalid(message) => Self::Invalid(message),
        }
    }
}

/// A redacted TOML failure suitable for client and embedding diagnostics.
///
/// `toml::de::Error` retains the complete input and its `Display` output can
/// include the source line.  Keep only a bounded static category and a
/// byte-derived location.  In particular, do not copy an unknown field name:
/// TOML keys are untrusted profile input just like values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TomlErrorSummary {
    category: &'static str,
    line: Option<usize>,
    column: Option<usize>,
}

fn toml_error_summary(error: &toml::de::Error, input: &str) -> TomlErrorSummary {
    let message = error.message();
    let category = if message.starts_with("unknown field") {
        "unknown field"
    } else if message.starts_with("missing field") {
        "missing field"
    } else if message.starts_with("duplicate field") {
        "duplicate field"
    } else if message.starts_with("invalid type") {
        "invalid type"
    } else if message.starts_with("invalid value") {
        "invalid value"
    } else if message.starts_with("invalid length") {
        "invalid length"
    } else {
        "syntax or deserialization error"
    };
    let (line, column) = error
        .span()
        .map(|span| toml_error_location(input, span.start))
        .unwrap_or((None, None));
    TomlErrorSummary {
        category,
        line,
        column,
    }
}

fn toml_error_location(input: &str, offset: usize) -> (Option<usize>, Option<usize>) {
    let bytes = input.as_bytes();
    let offset = offset.min(bytes.len());
    let prefix = &bytes[..offset];
    let line = prefix.iter().filter(|byte| **byte == b'\n').count() + 1;
    let column = prefix
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(offset, |newline| offset.saturating_sub(newline + 1))
        + 1;
    (Some(line), Some(column))
}

impl fmt::Display for RuntimeConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "could not read runtime configuration: {error}"),
            Self::Parse(error) => {
                write!(formatter, "invalid TOML configuration: {}", error.category)?;
                if let (Some(line), Some(column)) = (error.line, error.column) {
                    write!(formatter, " at line {line}, column {column}")?;
                }
                Ok(())
            }
            Self::Rotation(error) => write!(formatter, "invalid rotation policy: {error}"),
            Self::Invalid(message) => formatter.write_str(message),
        }
    }
}

impl Error for RuntimeConfigError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            // The original TOML error retains and displays the untrusted
            // profile source.  It is intentionally not kept as a source.
            Self::Parse(_) => None,
            Self::Rotation(error) => Some(error),
            Self::Invalid(_) => None,
        }
    }
}

impl From<std::io::Error> for RuntimeConfigError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_protocol::HttpWindow;

    /// An fs export is valid configuration on a Unix host and a named refusal
    /// everywhere else. Both halves run somewhere in CI: the Unix half on the
    /// Linux and macOS jobs, the refusal on the Windows job, so the Windows
    /// connector cannot quietly accept an export it will never serve.
    #[test]
    fn an_fs_export_is_refused_by_name_where_filesystem_exports_are_unsupported() {
        let result = RuntimeConfig::parse(
            r#"
device_id = "fixture-one"
relay_url = "wss://relay.example.test/v1/tunnel/control"
client_cert = "client.pem"
private_key = "client-key.pem"
server_ca = "ca.pem"

[exports.files]
type = "fs"

[exports.files.fs]
root = "/srv/export"
capabilities = ["read", "list"]
"#,
        );
        if cfg!(unix) {
            result.expect("an fs export is valid configuration on a Unix host");
        } else {
            let error = result.expect_err("an fs export must be refused off Unix");
            assert!(
                error
                    .to_string()
                    .contains(FS_EXPORT_UNSUPPORTED_ON_THIS_HOST),
                "{error}"
            );
        }
    }

    fn valid_toml() -> &'static str {
        r#"
device_id = "fixture-one"
relay_url = "wss://relay.example.test/v1/tunnel/control"
client_cert = "client.pem"
private_key = "client-key.pem"
server_ca = "ca.pem"

[exports.echo]
type = "echo"
device_canary = "fixture-one"
"#
    }

    fn viewer_mtls_toml(certificate: &str, key: &str, connection: &str) -> String {
        format!(
            "{}\n[connection]\n{connection}\n\n[viewer_mtls]\nclient_certificate = {certificate:?}\nclient_key = {key:?}\n",
            valid_toml()
        )
    }

    #[test]
    fn parses_flat_fixture_configuration() {
        let config = RuntimeConfig::parse(valid_toml()).expect("valid runtime configuration");
        assert_eq!(config.device_id, "fixture-one");
        assert_eq!(config.connection.transport, ConnectionTransport::WebSocket);
        assert_eq!(config.viewer_mtls, None);
        assert_eq!(config.credentials.key_policy, DeviceKeyPolicy::Software);
        assert_eq!(
            config.exports["echo"].device_canary.as_deref(),
            Some("fixture-one")
        );
    }

    #[test]
    fn viewer_tls_paths_and_ticket_header_parse_independently() {
        let config = RuntimeConfig::parse(&format!(
            "{}\n[connection]\ndevice_auth = \"key-proof\"\ntls_client_certificate = \"viewer.pem\"\ntls_client_key = \"viewer-key.pem\"\n",
            valid_toml()
        ))
        .expect("separate viewer TLS identity");
        assert_eq!(
            config.connection.tls_client_certificate.as_deref(),
            Some(Path::new("viewer.pem"))
        );
        assert_eq!(
            config.connection.tls_client_key.as_deref(),
            Some(Path::new("viewer-key.pem"))
        );

        let config = RuntimeConfig::parse(&format!(
            "{}\n[connection]\nattachment_ticket_header = \"x-session-ticket\"\n",
            valid_toml()
        ))
        .expect("a custom ticket header does not require a companion certificate");
        assert_eq!(
            config.connection.attachment_ticket_header.as_deref(),
            Some("x-session-ticket")
        );

        let profiles = std::env::current_dir()
            .expect("working directory")
            .join("profiles");
        let resolved = RuntimeConfig::parse(&format!(
            "{}\n[connection]\ndevice_auth = \"key-proof\"\ntls_client_certificate = \"viewer.pem\"\ntls_client_key = \"viewer-key.pem\"\n",
            valid_toml()
        ))
        .expect("profile")
        .resolve_relative_to(&profiles);
        assert_eq!(
            resolved.connection.tls_client_certificate.as_deref(),
            Some(profiles.join("viewer.pem").as_path())
        );
        assert_eq!(
            resolved.connection.tls_client_key.as_deref(),
            Some(profiles.join("viewer-key.pem").as_path())
        );
    }

    #[test]
    fn invalid_viewer_tls_pairs_and_ticket_headers_are_refused_during_parse() {
        for connection in [
            "tls_client_certificate = \"viewer.pem\"\n",
            "tls_client_key = \"viewer-key.pem\"\n",
            "device_auth = \"key-proof\"\ntls_client_certificate = \"viewer.pem\"\ntls_client_key = \"viewer.pem\"\n",
            "tls_client_certificate = \"viewer.pem\"\ntls_client_key = \"viewer-key.pem\"\n",
            "attachment_ticket_header = \"authorization\"\n",
            "attachment_ticket_header = \"x-forwarded-host\"\n",
            "attachment_ticket_header = \"x-real-ip\"\n",
            "attachment_ticket_header = \"x-original-uri\"\n",
            "attachment_ticket_header = \"x-authorization\"\n",
            "attachment_ticket_header = \"x-agent-uplink-gateway-credential\"\n",
            "attachment_ticket_header = \"x-agent-uplink-gateway-credential-denial\"\n",
        ] {
            let source = format!("{}\n[connection]\n{connection}", valid_toml());
            assert!(
                RuntimeConfig::parse(&source).is_err(),
                "accepted invalid connection settings: {connection}"
            );
        }
    }

    #[test]
    fn viewer_tls_configuration_shapes_are_exclusive_and_connection_paths_load_from_profile() {
        let both = format!(
            "{}\n[connection]\ndevice_auth = \"key-proof\"\ntls_client_certificate = \"viewer.pem\"\ntls_client_key = \"viewer-key.pem\"\n\n[viewer_mtls]\nclient_certificate = \"other-viewer.pem\"\nclient_key = \"other-viewer-key.pem\"\n",
            valid_toml()
        );
        assert!(RuntimeConfig::parse(&both).is_err());

        let directory = tempfile::tempdir().expect("profile directory");
        let profile_path = directory.path().join("client.toml");
        let input = format!(
            "{}\n[connection]\ndevice_auth = \"key-proof\"\ntls_client_certificate = \"viewer.pem\"\ntls_client_key = \"viewer-key.pem\"\n",
            valid_toml()
        );
        fs::write(&profile_path, input).expect("write profile");
        let loaded = RuntimeConfig::load(&profile_path).expect("load connection viewer paths");
        let expected_certificate = directory.path().join("viewer.pem");
        let expected_key = directory.path().join("viewer-key.pem");
        assert_eq!(
            loaded.connection.tls_client_certificate.as_deref(),
            Some(expected_certificate.as_path())
        );
        assert_eq!(
            loaded.connection.tls_client_key.as_deref(),
            Some(expected_key.as_path())
        );
    }

    #[test]
    fn viewer_mtls_is_optional_strict_and_serializes_only_file_paths() {
        let absent = RuntimeConfig::parse(valid_toml()).expect("profile without viewer mTLS");
        assert!(absent.viewer_mtls.is_none());
        assert!(
            !toml::to_string(&absent)
                .expect("serialize profile without viewer mTLS")
                .contains("viewer_mtls")
        );

        let input = viewer_mtls_toml(
            "viewer-chain.pem",
            "viewer-key.pem",
            "transport = \"websocket\"\ndevice_auth = \"key-proof\"",
        );
        let config = RuntimeConfig::parse(&input).expect("valid viewer mTLS profile");
        assert_eq!(
            config.viewer_mtls,
            Some(ViewerMtlsConfig {
                client_certificate: PathBuf::from("viewer-chain.pem"),
                client_key: PathBuf::from("viewer-key.pem"),
            })
        );

        let serialized = toml::to_string(&config).expect("serialize viewer profile");
        assert!(serialized.contains("[viewer_mtls]"));
        assert!(serialized.contains("client_certificate = \"viewer-chain.pem\""));
        assert!(serialized.contains("client_key = \"viewer-key.pem\""));
        assert_eq!(
            RuntimeConfig::parse(&serialized)
                .expect("deserialize serialized viewer profile")
                .viewer_mtls,
            config.viewer_mtls
        );
        assert!(!format!("{config:?}").contains("viewer-chain.pem"));
        assert!(!format!("{config:?}").contains("viewer-key.pem"));
    }

    #[test]
    fn viewer_mtls_rejects_partial_empty_and_unknown_fields() {
        let partial = format!(
            "{}\n[connection]\ntransport = \"websocket\"\ndevice_auth = \"key-proof\"\n\n[viewer_mtls]\nclient_certificate = \"viewer.pem\"\n",
            valid_toml()
        );
        assert!(RuntimeConfig::parse(&partial).is_err());

        for (certificate, key) in [("", "viewer-key.pem"), ("viewer-chain.pem", "")] {
            let input = viewer_mtls_toml(
                certificate,
                key,
                "transport = \"websocket\"\ndevice_auth = \"key-proof\"",
            );
            assert!(RuntimeConfig::parse(&input).is_err());
        }

        let unknown = format!(
            "{}\n[connection]\ntransport = \"websocket\"\ndevice_auth = \"key-proof\"\n\n[viewer_mtls]\nclient_certificate = \"viewer.pem\"\nclient_key = \"viewer-key.pem\"\nprivate_key = \"alias.pem\"\n",
            valid_toml()
        );
        assert!(RuntimeConfig::parse(&unknown).is_err());

        let alias = format!("viewer_certificate = \"viewer.pem\"\n{}", valid_toml());
        assert!(RuntimeConfig::parse(&alias).is_err());
    }

    #[test]
    fn viewer_mtls_requires_unambiguous_websocket_key_proof_profile() {
        for device_auth in ["mtls", "mtls-and-key-proof"] {
            let input = viewer_mtls_toml(
                "viewer-chain.pem",
                "viewer-key.pem",
                &format!("transport = \"websocket\"\ndevice_auth = \"{device_auth}\""),
            );
            assert!(RuntimeConfig::parse(&input).is_err(), "{device_auth}");
        }

        for transport in ["masque", "masque-h2", "auto"] {
            let input = viewer_mtls_toml(
                "viewer-chain.pem",
                "viewer-key.pem",
                &format!("transport = \"{transport}\"\ndevice_auth = \"key-proof\""),
            );
            assert!(RuntimeConfig::parse(&input).is_err(), "{transport}");
        }
    }

    #[test]
    fn viewer_mtls_rejects_aliases_of_device_and_gateway_paths() {
        for (certificate, key) in [
            ("./client.pem", "viewer-key.pem"),
            ("viewer-chain.pem", "client-key.pem"),
            ("viewer-chain.pem", "ca.pem"),
            ("same.pem", "./same.pem"),
        ] {
            let input = viewer_mtls_toml(
                certificate,
                key,
                "transport = \"websocket\"\ndevice_auth = \"key-proof\"",
            );
            assert!(
                RuntimeConfig::parse(&input).is_err(),
                "{certificate}, {key}"
            );
        }

        let gateway_alias = format!(
            "gateway_credential_file = \"/run/user/1000/agentuplink/gateway.json\"\n{}",
            viewer_mtls_toml(
                "/run/user/1000/agentuplink/gateway.json",
                "viewer-key.pem",
                "transport = \"websocket\"\ndevice_auth = \"key-proof\"",
            )
        );
        assert!(RuntimeConfig::parse(&gateway_alias).is_err());
    }

    #[test]
    fn viewer_mtls_paths_resolve_from_profile_once_without_changing_absent_behavior() {
        let input = viewer_mtls_toml(
            "viewer-chain.pem",
            "viewer-key.pem",
            "transport = \"websocket\"\ndevice_auth = \"key-proof\"",
        );
        let parsed = RuntimeConfig::parse(&input).expect("parse relative viewer paths");
        let relative_base = Path::new("fixture-profiles/client");
        let resolved = parsed.resolve_relative_to(relative_base);
        let expected_base = absolute_base(relative_base);
        assert_eq!(
            resolved
                .viewer_mtls
                .as_ref()
                .expect("viewer config")
                .client_certificate,
            expected_base.join("viewer-chain.pem")
        );
        assert_eq!(
            resolved
                .viewer_mtls
                .as_ref()
                .expect("viewer config")
                .client_key,
            expected_base.join("viewer-key.pem")
        );
        assert_eq!(
            resolved.credentials.client_certificate,
            expected_base.join("client.pem")
        );
        assert_eq!(
            resolved.resolve_relative_to(relative_base).credentials,
            resolved.credentials
        );
        assert_eq!(
            resolved.resolve_relative_to(relative_base).viewer_mtls,
            resolved.viewer_mtls
        );

        let directory = tempfile::tempdir().expect("profile directory");
        let profile_path = directory.path().join("client.toml");
        fs::write(&profile_path, input).expect("write profile fixture");
        let loaded =
            RuntimeConfig::load(&profile_path).expect("load profile-relative viewer paths");
        assert_eq!(
            loaded
                .viewer_mtls
                .as_ref()
                .expect("viewer config")
                .client_certificate,
            directory.path().join("viewer-chain.pem")
        );
        assert_eq!(
            loaded
                .viewer_mtls
                .as_ref()
                .expect("viewer config")
                .client_key,
            directory.path().join("viewer-key.pem")
        );
        assert_eq!(
            loaded.resolve_relative_to(directory.path()).viewer_mtls,
            loaded.viewer_mtls
        );
        assert_eq!(
            loaded.credentials.client_certificate,
            directory.path().join("client.pem")
        );
        assert_eq!(loaded.resolve_relative_to(directory.path()), loaded);

        let without_viewer_path = directory.path().join("without-viewer.toml");
        fs::write(&without_viewer_path, valid_toml()).expect("write ordinary profile");
        let without_viewer =
            RuntimeConfig::load(&without_viewer_path).expect("load profile without viewer mTLS");
        assert_eq!(
            without_viewer.credentials.client_certificate,
            Path::new("client.pem")
        );
        assert_eq!(
            without_viewer
                .resolve_relative_to("relative-base")
                .credentials
                .client_certificate,
            Path::new("relative-base/client.pem")
        );
    }

    #[cfg(unix)]
    #[test]
    fn gateway_broker_profile_keeps_only_an_absolute_file_reference() {
        let config = RuntimeConfig::parse(&format!(
            "gateway_credential_file = \"/run/user/1000/agentuplink/gateway.json\"\n{}",
            valid_toml()
        ))
        .expect("valid owner-only broker path");
        assert_eq!(
            config.gateway_credential_file.as_deref(),
            Some(Path::new("/run/user/1000/agentuplink/gateway.json"))
        );
        let serialized = toml::to_string(&config).expect("serialize profile");
        assert!(serialized.contains("/run/user/1000/agentuplink/gateway.json"));
        assert!(!serialized.contains("synthetic-gateway-value"));

        let inline_value = RuntimeConfig::parse(&format!(
            "gateway_credential = \"synthetic-gateway-value\"\n{}",
            valid_toml()
        ));
        assert!(
            inline_value.is_err(),
            "profiles cannot store credential values"
        );

        let relative = RuntimeConfig::parse(&format!(
            "gateway_credential_file = \"gateway.json\"\n{}",
            valid_toml()
        ));
        assert!(relative.is_err(), "a relative broker path must be refused");
    }

    #[test]
    fn cloudfront_compatibility_tag_is_derived_and_fail_closed() {
        let cloudfront = RuntimeConfig::parse(&valid_toml().replace(
            "relay.example.test/v1/tunnel/control",
            "abc.cloudfront.net/v1/tunnel/control",
        ))
        .expect("CloudFront profile");
        assert!(cloudfront.is_cloudfront_compatibility_profile());
        cloudfront
            .validate_cloudfront_compatibility_profile()
            .expect("CloudFront profile shape");

        let wrong_suffix = RuntimeConfig::parse(&valid_toml().replace(
            "relay.example.test/v1/tunnel/control",
            "abc.example.net/v1/tunnel/control",
        ))
        .expect("ordinary WSS profile");
        assert!(!wrong_suffix.is_cloudfront_compatibility_profile());
        assert!(
            wrong_suffix
                .validate_cloudfront_compatibility_profile()
                .is_err()
        );

        let key_proof = RuntimeConfig::parse(&format!(
            "{}\n[connection]\ndevice_auth = \"key-proof\"\n",
            valid_toml().replace(
                "relay.example.test/v1/tunnel/control",
                "abc.cloudfront.net/v1/tunnel/control",
            )
        ))
        .expect("key-proof profile");
        assert!(!key_proof.is_cloudfront_compatibility_profile());

        let dual = RuntimeConfig::parse(&format!(
            "{}\n[connection]\ndevice_auth = \"mtls-and-key-proof\"\n",
            valid_toml().replace(
                "relay.example.test/v1/tunnel/control",
                "abc.cloudfront.net/v1/tunnel/control",
            )
        ))
        .expect("combined viewer and key proof profile");
        assert_eq!(dual.connection.device_auth, DeviceAuth::MtlsAndKeyProof);
        assert!(!dual.is_cloudfront_compatibility_profile());
    }

    #[test]
    fn device_key_policy_round_trips_kebab_case_values() {
        for (name, expected) in [
            ("software", DeviceKeyPolicy::Software),
            ("prefer-hardware", DeviceKeyPolicy::PreferHardware),
            ("require-hardware", DeviceKeyPolicy::RequireHardware),
        ] {
            let input = format!("{}\n[credentials]\nkey_policy = \"{name}\"\n", valid_toml());
            let config = RuntimeConfig::parse(&input).expect("valid device key policy");
            assert_eq!(config.credentials.key_policy, expected);

            let serialized = serde_json::to_value(&config).expect("serialize configuration");
            assert_eq!(serialized["credentials"]["key_policy"].as_str(), Some(name));
        }
    }

    #[test]
    fn masque_transport_is_explicit_and_requires_the_feature() {
        let input = format!("{}\n[connection]\ntransport = \"masque\"\n", valid_toml());
        let result = RuntimeConfig::parse(&input);
        if cfg!(feature = "masque") {
            let config = result.expect("MASQUE should parse in an opted-in build");
            assert_eq!(config.connection.transport, ConnectionTransport::Masque);
            assert_eq!(config.connection.device_auth, DeviceAuth::Mtls);
            assert!(config.connection.proxy.is_none());
        } else {
            let error = result.expect_err("MASQUE must fail without its feature");
            assert!(
                error
                    .to_string()
                    .contains("requires the non-default masque feature"),
                "unexpected error: {error}"
            );
        }
    }

    #[test]
    fn every_opt_in_transport_uses_its_stable_toml_name() {
        for (name, expected) in [
            ("masque", ConnectionTransport::Masque),
            ("masque-h2", ConnectionTransport::MasqueH2),
            ("auto", ConnectionTransport::Auto),
        ] {
            let input = format!("{}\n[connection]\ntransport = \"{name}\"\n", valid_toml());
            let result = RuntimeConfig::parse(&input);
            if cfg!(feature = "masque") {
                assert_eq!(
                    result
                        .expect("opt-in transport should parse")
                        .connection
                        .transport,
                    expected
                );
            } else {
                assert!(
                    result
                        .expect_err("opt-in transport must fail without its feature")
                        .to_string()
                        .contains("requires the non-default masque feature")
                );
            }
        }
    }

    #[test]
    fn masque_congestion_is_opt_in_and_needs_http3() {
        let parse = |transport: &str| {
            RuntimeConfig::parse(&format!(
                "{}\n[connection]\ntransport = \"{transport}\"\nmasque_congestion = \"bbr\"\n",
                valid_toml()
            ))
        };
        for transport in ["websocket", "masque-h2"] {
            let error = parse(transport).expect_err("BBR without HTTP/3");
            assert!(error.to_string().contains("masque_congestion"), "{error}");
        }
        if cfg!(feature = "masque") {
            let connection = parse("masque").expect("BBR over HTTP/3").connection;
            assert_eq!(connection.masque_congestion, MasqueCongestion::Bbr);
        }
        assert_eq!(
            ConnectionConfig::default().masque_congestion,
            MasqueCongestion::Cubic
        );
    }

    #[test]
    fn tcp_congestion_is_opt_in_and_needs_tcp() {
        let parse = |transport: &str| {
            RuntimeConfig::parse(&format!(
                "{}\n[connection]\ntransport = \"{transport}\"\ntcp_congestion = \"bbr\"\n",
                valid_toml()
            ))
        };
        let connection = parse("websocket").expect("BBR over TCP").connection;
        assert_eq!(connection.tcp_congestion, TcpCongestion::Bbr);
        let error = parse("masque").expect_err("no TCP socket to set");
        assert!(error.to_string().contains("tcp_congestion"), "{error}");
        assert_eq!(
            ConnectionConfig::default().tcp_congestion,
            TcpCongestion::System
        );
    }

    #[test]
    fn tcp_slow_start_is_opt_in_and_needs_tcp() {
        let parse = |connection: &str| {
            RuntimeConfig::parse(&format!("{}\n[connection]\n{connection}\n", valid_toml()))
        };
        for connection in ["", "tcp_slow_start = \"system\""] {
            let connection = parse(connection).expect("the default").connection;
            assert_eq!(connection, ConnectionConfig::default());
            assert!(!connection.tcp_start().is_configured());
            assert!(!connection.tcp_start_state.is_initialized());
            assert_eq!(connection.tcp_start_counts(), None);
            assert_eq!(
                toml::to_string(&connection).unwrap().find("slow_start"),
                None
            );
        }
        let connection = parse("tcp_slow_start = \"until-loss\"")
            .expect("the opt-in")
            .connection;
        assert_eq!(connection.tcp_slow_start, Mode::UntilLoss);
        assert!(
            toml::to_string(&connection)
                .unwrap()
                .contains("tcp_slow_start = \"until-loss\"")
        );
        assert!(parse("tcp_slow_start = \"reno\"").is_err());
        let transport = |name: &str| {
            parse(&format!(
                "transport = \"{name}\"\ntcp_slow_start = \"until-loss\""
            ))
        };
        let error = transport("masque").expect_err("HTTP/3 has no TCP socket");
        assert!(error.to_string().contains("tcp_slow_start"), "{error}");
        for name in ["masque-h2", "auto"] {
            assert_eq!(transport(name).is_ok(), cfg!(feature = "masque"), "{name}");
        }
    }

    /// The status fields are the crate's names, in the crate's order.
    #[test]
    fn tcp_start_counts_keep_their_names() {
        let mut snapshot = tunnel_tcp_start::Snapshot::default();
        for (at, (_, count)) in snapshot.results.iter_mut().enumerate() {
            *count = 10 + at as u64;
        }
        for (at, (_, count)) in snapshot.handovers.iter_mut().enumerate() {
            *count = 20 + at as u64;
        }
        let status =
            serde_json::to_value(crate::TcpStartCounts::from(snapshot.clone())).expect("status");
        for (name, count) in snapshot.results {
            assert_eq!(status[name], count, "{name}");
        }
        for (name, count) in snapshot.handovers {
            assert_eq!(status[format!("handover_{name}")], count, "{name}");
        }
    }

    #[test]
    fn clones_of_a_profile_share_the_tcp_start_counters() {
        let connection = ConnectionConfig {
            tcp_slow_start: Mode::UntilLoss,
            ..ConnectionConfig::default()
        };
        let clone = connection.clone();
        assert_eq!(connection.tcp_start_counts(), Some(Default::default()));
        assert!(clone.tcp_start_state.is_initialized());
        // Another profile starts from zero.
        let other = ConnectionConfig {
            tcp_start_state: TcpStartState::default(),
            ..connection
        };
        assert!(!other.tcp_start_state.is_initialized());
    }

    #[test]
    fn masque_rejects_key_proof_and_http_proxy() {
        let key_proof = format!(
            "{}\n[connection]\ntransport = \"masque\"\ndevice_auth = \"key-proof\"\n",
            valid_toml()
        );
        let key_proof_error = RuntimeConfig::parse(&key_proof).expect_err("key proof + MASQUE");
        assert!(
            key_proof_error
                .to_string()
                .contains("requires device_auth = \"mtls\""),
            "unexpected error: {key_proof_error}"
        );

        let proxy = format!(
            "{}\n[connection]\ntransport = \"masque\"\nproxy = \"http://127.0.0.1:8080\"\n",
            valid_toml()
        );
        let proxy_error = RuntimeConfig::parse(&proxy).expect_err("proxy + MASQUE");
        assert!(
            proxy_error
                .to_string()
                .contains("does not support connection.proxy"),
            "unexpected error: {proxy_error}"
        );
    }

    #[test]
    fn serialized_default_does_not_gain_a_connection_table() {
        let serialized = serde_json::to_string(&RuntimeConfig::default()).expect("serialize");
        assert!(
            !serialized.contains("connection"),
            "the default profile changed its serialized shape: {serialized}"
        );
        assert!(
            !serialized.contains("\"proxy\""),
            "the default export gained a proxy field: {serialized}"
        );
    }

    #[test]
    fn http_proxy_export_accepts_a_fixed_upstream() {
        let input = format!(
            "{}\n[exports.44444444-4444-4444-8444-444444444444]\ntype = \"http-forward\"\n\n[exports.44444444-4444-4444-8444-444444444444.proxy]\nupstream = \"https://api.example.com\"\n",
            valid_toml()
        );
        let config = RuntimeConfig::parse(&input).expect("fixed HTTP proxy export");
        let proxy = config.exports["44444444-4444-4444-8444-444444444444"]
            .proxy
            .as_ref()
            .expect("proxy settings");
        assert_eq!(proxy.upstream, "https://api.example.com");
        assert!(proxy.options.is_default());
    }

    #[test]
    fn http_proxy_export_takes_options_and_refuses_what_it_cannot_do() {
        let parse = |options: &str| {
            RuntimeConfig::parse(&format!(
                "{}\n[exports.proxied]\ntype = \"http-forward\"\n\n[exports.proxied.proxy]\nupstream = \"https://api.example.com\"\n\n[exports.proxied.proxy.options]\n{options}\n",
                valid_toml()
            ))
        };
        let config = parse(
            "websockets = true\ncookies = true\nresponse_headers = [\"x-app-version\"]\ntimeout_seconds = 900",
        )
        .expect("proxy options");
        let proxy = config.exports["proxied"].proxy.as_ref().expect("proxy");
        assert!(proxy.options.websockets && proxy.options.cookies);
        assert_eq!(proxy.options.timeout_seconds, Some(900));

        for options in [
            "timeout_seconds = 0",
            "request_headers = [\"host\"]",
            "web_sockets = true",
        ] {
            assert!(parse(options).is_err(), "{options}");
        }
    }

    #[test]
    fn http_proxy_export_requires_a_fixed_upstream() {
        let input = format!(
            "{}\n[exports.55555555-5555-4555-8555-555555555555]\ntype = \"http-forward\"\n\n[exports.55555555-5555-4555-8555-555555555555.proxy]\n",
            valid_toml()
        );
        assert!(
            RuntimeConfig::parse(&input).is_err(),
            "a proxy without a fixed upstream must be rejected"
        );
    }

    #[test]
    fn http_proxy_export_is_not_allowed_on_other_export_kinds() {
        let input = format!(
            "{}\n[exports.echo.proxy]\nupstream = \"https://api.example.com\"\n",
            valid_toml()
        );
        let error = RuntimeConfig::parse(&input).expect_err("proxy on echo export");
        assert!(
            error
                .to_string()
                .contains("only valid on an http-forward export"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn http_proxy_export_cannot_share_an_application_table() {
        let input = format!(
            "{}\n[exports.66666666-6666-4666-8666-666666666666]\ntype = \"http-forward\"\n\n[exports.66666666-6666-4666-8666-666666666666.proxy]\nupstream = \"https://api.example.com\"\n\n[exports.66666666-6666-4666-8666-666666666666.fs]\nroot = \"/srv/synthetic\"\ncapabilities = [\"read\"]\n",
            valid_toml()
        );
        let error = RuntimeConfig::parse(&input).expect_err("proxy + fs table");
        assert!(
            error
                .to_string()
                .contains("one of a proxy, mcp, acp or cua"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn toml_parse_diagnostics_redact_source_values_and_keys() {
        let marker = "PROFILE_SECRET_CANARY_84";
        let inputs = [
            // The source value is deliberately unterminated so the TOML
            // parser would normally quote the marker in its diagnostic.
            valid_toml().replace(
                "device_id = \"fixture-one\"",
                &format!("device_id = \"{marker}"),
            ),
            // Unknown-field diagnostics quote the offending key.  A profile
            // key is untrusted input too, so it must not cross this boundary.
            format!("{}\n{marker} = \"synthetic\"", valid_toml()),
            // Type diagnostics may quote the invalid string value.
            format!("limits = \"{marker}\"\n{}", valid_toml()),
        ];

        for input in inputs {
            let error = RuntimeConfig::parse(&input).expect_err("malformed profile");
            let message = error.to_string();
            assert!(
                message.starts_with("invalid TOML configuration:"),
                "missing stable TOML category: {message}"
            );
            assert!(
                message.contains("line ") && message.contains("column "),
                "missing safe TOML location: {message}"
            );
            assert!(
                !message.contains(marker),
                "TOML diagnostic leaked input: {message}"
            );
            assert!(
                !message.contains('|'),
                "TOML diagnostic retained a source-line rendering: {message}"
            );
            assert!(
                std::error::Error::source(&error).is_none(),
                "the retained TOML source must not be available through Error::source"
            );
            assert!(
                !format!("{error:?}").contains(marker),
                "Debug retained untrusted TOML input"
            );
        }
    }

    #[test]
    fn semantic_profile_errors_remain_static() {
        let marker = "PROFILE_SECRET_CANARY_84";
        let input = valid_toml().replace(
            "device_id = \"fixture-one\"",
            &format!("device_id = \"{marker}/invalid\""),
        );
        let error = RuntimeConfig::parse(&input).expect_err("invalid device id");
        let message = error.to_string();
        assert_eq!(
            message,
            "device_id must contain 1 to 128 ASCII letters, digits, dots, hyphens, or underscores"
        );
        assert!(!message.contains(marker));
    }

    #[test]
    fn parses_nested_credential_configuration() {
        let config = RuntimeConfig::parse(
            r#"
device_id = "fixture-one"
endpoint = "wss://relay.example.test/v1/tunnel/control"
[credentials]
certificate = "client.pem"
key = "client-key.pem"
ca = "ca.pem"
"#,
        )
        .expect("valid nested configuration");
        assert_eq!(
            config.credentials.client_certificate,
            PathBuf::from("client.pem")
        );
        assert!(config.exports.contains_key("echo"));
    }

    #[test]
    fn rejects_plaintext_urls_and_non_echo_exports() {
        for input in [
            valid_toml().replace("wss://", "ws://"),
            valid_toml().replace("type = \"echo\"", "type = \"mcp\""),
        ] {
            assert!(
                RuntimeConfig::parse(&input).is_err(),
                "accepted invalid input"
            );
        }
    }

    #[test]
    fn reconnect_defaults_and_bounds() {
        let config = RuntimeConfig::parse(valid_toml()).expect("valid default");
        assert_eq!(config.reconnect, ReconnectConfig::default());
        assert!(config.reconnect.enabled);
        let input = format!(
            "{}\n[reconnect]\nenabled = false\ninitial_delay_ms = 200\nmax_delay_ms = 400\nmax_attempts = 3",
            valid_toml()
        );
        let config = RuntimeConfig::parse(&input).expect("valid reconnect override");
        assert!(!config.reconnect.enabled);
        assert_eq!(config.reconnect.initial_delay_ms, 200);
        assert_eq!(config.reconnect.max_delay_ms, 400);
        assert_eq!(config.reconnect.max_attempts, 3);
        for bad in [
            "initial_delay_ms = 99",
            "initial_delay_ms = 300001",
            "initial_delay_ms = 2000\nmax_delay_ms = 1000",
            "max_delay_ms = 300001",
            "jitter = 0",
        ] {
            let input = format!("{}\n[reconnect]\n{bad}", valid_toml());
            assert!(
                RuntimeConfig::parse(&input).is_err(),
                "{bad} must be refused"
            );
        }
    }

    #[test]
    fn m1_configuration_uses_default_rotation_policy() {
        let config = RuntimeConfig::parse(valid_toml()).expect("valid runtime configuration");
        assert_eq!(config.rotation, RotationConfig::default());
    }

    #[test]
    fn accepts_partial_rotation_overrides() {
        let input = format!(
            "{}\n[rotation]\ninterval_seconds = 600\noverlap_seconds = 45",
            valid_toml()
        );
        let config = RuntimeConfig::parse(&input).expect("valid rotation override");
        assert_eq!(config.rotation.interval_seconds, 600);
        assert_eq!(config.rotation.handshake_timeout_seconds, 10);
        assert_eq!(config.rotation.overlap_seconds, 45);
    }

    #[test]
    fn rejects_invalid_rotation_timing() {
        for timing in [
            "interval_seconds = 0",
            "interval_seconds = 86401",
            "handshake_timeout_seconds = 0",
            "handshake_timeout_seconds = 301",
            "overlap_seconds = 0",
            "overlap_seconds = 3601",
            "handshake_timeout_seconds = 30",
            "interval_seconds = 30",
        ] {
            let input = format!("{}\n[rotation]\n{timing}", valid_toml());
            assert!(RuntimeConfig::parse(&input).is_err(), "accepted {timing}");
        }
        let input = format!("{}\n[rotation]\ninterval_seconds = 0", valid_toml());
        let error = RuntimeConfig::parse(&input).expect_err("invalid rotation interval");
        assert!(error.to_string().contains("rotation.interval_seconds"));
    }

    #[test]
    fn rejects_unknown_rotation_keys() {
        for input in [
            format!("{}\nrotation_seconds = 10", valid_toml()),
            format!("{}\n[rotation]\ninterval_second = 300", valid_toml()),
        ] {
            assert!(
                RuntimeConfig::parse(&input).is_err(),
                "accepted unknown key"
            );
        }
    }

    #[test]
    fn accepts_uuid_named_echo_export() {
        let input = valid_toml().replace(
            "[exports.echo]",
            "[exports.11111111-1111-4111-8111-111111111111]",
        );
        let config = RuntimeConfig::parse(&input).expect("UUID-named export");
        assert!(
            config
                .exports
                .contains_key("11111111-1111-4111-8111-111111111111")
        );
    }

    #[test]
    fn extended_http_credit_is_opt_in_and_requires_the_full_exit_budget() {
        let standard = RuntimeConfig::parse(valid_toml()).expect("ordinary exit");
        assert_eq!(standard.limits.http_window_kib, HttpWindow::Standard);
        assert!(
            !serde_json::to_string(&standard)
                .expect("serialize")
                .contains("http_window_kib")
        );
        let parse = |limits: &str| RuntimeConfig::parse(&format!("{limits}\n{}", valid_toml()));
        assert_eq!(
            parse("limits.http_window_kib = 128")
                .expect("explicit default")
                .limits,
            standard.limits
        );
        assert!(parse("limits.max_queue_bytes = 8388609").is_err());
        assert!(parse("limits.max_queue_bytes = 134217728").is_err());
        let capacity = "limits.max_queue_bytes = 134217728";
        for (kib, mode) in [(512, HttpWindow::KiB512), (1024, HttpWindow::MiB1)] {
            let field = format!("limits.http_window_kib = {kib}");
            assert!(parse(&field).is_err());
            for size in [8388608, 134217727, 134217729] {
                assert!(parse(&format!("{field}\nlimits.max_queue_bytes = {size}")).is_err());
            }
            assert!(
                parse(&format!(
                    "{field}\n{capacity}\nlimits.max_queue_frames = 127"
                ))
                .is_err()
            );
            let config = parse(&format!("{field}\n{capacity}")).expect("matching limits");
            assert_eq!(config.limits.http_window_kib, mode);
            assert_eq!(config.limits.max_queue_bytes, 128 * 1024 * 1024);
            let saved = serde_json::to_value(&config).expect("serialize");
            assert_eq!(saved["limits"]["http_window_kib"], kib);
            let encoded = toml::to_string(&config).expect("round-trip configuration");
            assert_eq!(
                RuntimeConfig::parse(&encoded)
                    .expect("stored profile")
                    .limits,
                config.limits
            );
        }
        for value in ["0", "256", "513", "2048", "-1", "512.0", "true", "'512'"] {
            assert!(
                parse(&format!("limits.http_window_kib = {value}\n{capacity}")).is_err(),
                "{value}"
            );
        }
    }

    #[test]
    fn large_http_pool_is_explicit_and_requires_an_extended_window() {
        let parse = |limits: &str| RuntimeConfig::parse(&format!("{limits}\n{}", valid_toml()));
        assert!(parse("limits.http_window_large_pool = true").is_err());
        let config = parse(
            "limits.http_window_kib = 1024\nlimits.http_window_large_pool = true\nlimits.max_queue_bytes = 134217728",
        )
        .expect("large pool profile");
        assert!(config.limits.http_window_large_pool);
    }

    #[test]
    fn body_compression_is_offered_unless_the_limit_is_false() {
        let parse = |limits: &str| RuntimeConfig::parse(&format!("{limits}\n{}", valid_toml()));
        assert!(RuntimeConfig::default().limits.http_body_zstd);
        // Absent on its own, and absent beside another limit.
        for (limits, expected) in [
            ("", true),
            ("limits.max_streams = 8", true),
            ("limits.http_body_zstd = true", true),
            ("limits.http_body_zstd = false", false),
        ] {
            let config = parse(limits).expect("valid limits");
            assert_eq!(config.limits.http_body_zstd, expected, "{limits:?}");
        }
        assert!(parse("limits.http_body_zstd = \"v1\"").is_err());
    }

    #[test]
    fn the_connectors_limits_are_the_complete_wide_profile() {
        let limits = LimitsConfig::distant();
        limits.validate().expect("valid");
        assert_eq!(limits.http_open_profile, HttpOpenProfile::Small256);
        assert_eq!(limits.http_window_kib, HttpWindow::MiB1);
    }

    #[test]
    fn small_256_http_open_profile_is_explicit_and_requires_the_large_pool() {
        let parse = |limits: &str| RuntimeConfig::parse(&format!("{limits}\n{}", valid_toml()));
        let config = parse(
            "limits.http_open_profile = \"small-256\"\n\
             limits.max_streams = 256\n\
             limits.max_queue_frames = 1024\n\
             limits.max_queue_bytes = 134217728\n\
             limits.http_window_kib = 1024\n\
             limits.http_window_large_pool = true",
        )
        .expect("small-256 exit profile");
        assert_eq!(config.limits.http_open_profile, HttpOpenProfile::Small256);
        assert_eq!(config.limits.max_streams, HTTP_OPEN_SMALL_256_STREAMS);
        assert_eq!(config.limits.max_queue_frames, 1024);

        assert!(parse("limits.http_open_profile = \"small256\"").is_err());
        assert!(parse(
            "limits.http_open_profile = \"small-256\"\nlimits.max_streams = 256\nlimits.max_queue_frames = 512"
        )
        .is_err());
    }

    #[test]
    fn queue_budget_leaves_headroom_for_maximum_echo_response() {
        let mut config = RuntimeConfig::default();
        config.limits.max_queue_bytes = 256 * 1024 - 1;
        assert!(config.validate().is_err());
        config.limits.max_queue_bytes = 256 * 1024;
        assert!(config.validate().is_ok());
    }

    /// The same configuration with every quoted absolute Unix path made
    /// absolute on this host: `"/opt/x"` becomes `"C:/opt/x"` on Windows, where
    /// `/opt/x` has no drive and is rightly refused as not absolute.
    fn host(text: &str) -> String {
        if cfg!(windows) {
            text.replace("\"/", "\"C:/")
        } else {
            text.to_owned()
        }
    }

    const MCP_EXPORT: &str = r#"
[exports.22222222-2222-4222-8222-222222222222]
type = "http-forward"

[exports.22222222-2222-4222-8222-222222222222.mcp]
profile = "mcp-2026-07-28"

[exports.22222222-2222-4222-8222-222222222222.mcp.backend]
kind = "stdio"
command = "/opt/synthetic/mcp-server"
args = ["stdio"]
workspace = "/srv/synthetic-workspace"
env = { SYNTHETIC_SECRET = "synthetic-env-value" }
"#;

    #[test]
    fn mcp_exports_parse_validate_and_register_handlers() {
        let input = host(&valid_toml().replace(
            "[exports.echo]\ntype = \"echo\"\ndevice_canary = \"fixture-one\"\n",
            MCP_EXPORT,
        ));
        let config = RuntimeConfig::parse(&input).expect("mcp export");
        let export = &config.exports["22222222-2222-4222-8222-222222222222"];
        assert_eq!(export.kind, ExportKind::HttpForward);
        assert!(export.mcp.is_some());
        // Debug never prints environment values.
        assert!(!format!("{config:?}").contains("synthetic-env-value"));
        let handlers = crate::http_forward::HttpHandlers::new()
            .with_mcp_exports(&config)
            .expect("handlers");
        assert!(handlers.contains("22222222-2222-4222-8222-222222222222"));
        let counters = handlers
            .mcp_diagnostics_source()
            .get("22222222-2222-4222-8222-222222222222")
            .expect("mcp export counters");
        assert_eq!(counters.children_spawned, 0);
        assert!(handlers.mcp_diagnostics_source().get("echo").is_none());

        // An mcp table on an echo export, an unknown profile, a relative
        // command and a non-loopback backend are configuration errors.
        for broken in [
            input.replace("type = \"http-forward\"", "type = \"echo\""),
            input.replace("mcp-2026-07-28", "mcp-2024-11-05"),
            input.replace("/opt/synthetic/mcp-server", "mcp-server"),
            input.replace(
                &host("kind = \"stdio\"\ncommand = \"/opt/synthetic/mcp-server\"\nargs = [\"stdio\"]\nworkspace = \"/srv/synthetic-workspace\"\nenv = { SYNTHETIC_SECRET = \"synthetic-env-value\" }"),
                "kind = \"streamable-http\"\nurl = \"http://192.0.2.10:8080/mcp\"",
            ),
            input.replace("args = [\"stdio\"]", "args = [\"stdio\"]\nshell = \"/bin/sh\""),
        ] {
            assert!(RuntimeConfig::parse(&broken).is_err(), "{broken}");
        }
    }

    const ACP_EXPORT: &str = "[exports.33333333-3333-4333-8333-333333333333]\ntype = \"http-forward\"\n\n[exports.33333333-3333-4333-8333-333333333333.acp]\nprofile = \"acp-http-v1\"\n\n[exports.33333333-3333-4333-8333-333333333333.acp.agent]\ncommand = \"/opt/synthetic/acp-agent\"\nargs = [\"agent\"]\nworkspace = \"/srv/synthetic-workspace\"\n";

    /// The single `subscribe_ms` of v0.1.0 is refused, with its line. The error
    /// never copies a name out of the file.
    #[test]
    fn a_v0_1_acp_subscribe_ms_is_refused_with_its_line() {
        let error = RuntimeConfig::parse(&host(&valid_toml().replace(
            "[exports.echo]\ntype = \"echo\"\ndevice_canary = \"fixture-one\"\n",
            &format!(
                "{ACP_EXPORT}\n[exports.33333333-3333-4333-8333-333333333333.acp.deadlines]\nsubscribe_ms = 5000\n"
            ),
        )))
        .expect_err("the old name is refused")
        .to_string();
        assert!(error.contains("unknown field at line "), "{error}");
        assert!(!error.contains("subscribe_ms"), "{error}");
    }

    #[test]
    fn acp_exports_parse_validate_and_register_handlers() {
        let input = host(&valid_toml().replace(
            "[exports.echo]\ntype = \"echo\"\ndevice_canary = \"fixture-one\"\n",
            ACP_EXPORT,
        ));
        let config = RuntimeConfig::parse(&input).expect("acp export");
        let export = &config.exports["33333333-3333-4333-8333-333333333333"];
        assert_eq!(export.kind, ExportKind::HttpForward);
        assert!(export.acp.is_some());

        // Registration is what the binary does; a table that parsed and was
        // never registered would be an export the operator configured and the
        // connector silently refused at OPEN.
        let handlers = crate::http_forward::HttpHandlers::new()
            .with_mcp_exports(&config)
            .expect("mcp handlers")
            .with_acp_exports(&config)
            .expect("acp handlers");
        assert!(handlers.contains("33333333-3333-4333-8333-333333333333"));
        let counters = handlers
            .acp_diagnostics_source()
            .get("33333333-3333-4333-8333-333333333333")
            .expect("acp export counters");
        assert_eq!(counters.connections_opened, 0);
        assert!(handlers.acp_diagnostics_source().get("echo").is_none());
        // No child is started by registration alone: `initialize` starts one.
        assert!(
            handlers
                .acp_diagnostics_source()
                .child_pids("33333333-3333-4333-8333-333333333333")
                .is_empty()
        );

        // An acp table on an echo export, an unknown profile and a relative
        // command are configuration errors.
        for broken in [
            input.replace("type = \"http-forward\"", "type = \"echo\""),
            input.replace("acp-http-v1", "acp-http-v2"),
            input.replace("/opt/synthetic/acp-agent", "acp-agent"),
            input.replace("/srv/synthetic-workspace", "synthetic-workspace"),
        ] {
            assert!(RuntimeConfig::parse(&broken).is_err(), "{broken}");
        }
    }

    /// One handler is registered per service identifier, so two application
    /// tables on one export would mean "whichever `with_*_exports` ran last".
    #[test]
    fn an_export_carries_an_mcp_table_or_an_acp_table_and_never_both() {
        let both = valid_toml()
            .replace(
                "[exports.echo]\ntype = \"echo\"\ndevice_canary = \"fixture-one\"\n",
                MCP_EXPORT,
            )
            .replace(
                "[exports.22222222-2222-4222-8222-222222222222.mcp]\nprofile = \"mcp-2026-07-28\"\n",
                "[exports.22222222-2222-4222-8222-222222222222.acp]\nprofile = \"acp-http-v1\"\n\n[exports.22222222-2222-4222-8222-222222222222.acp.agent]\ncommand = \"/opt/synthetic/acp-agent\"\nargs = [\"agent\"]\nworkspace = \"/srv/synthetic-workspace\"\n\n[exports.22222222-2222-4222-8222-222222222222.mcp]\nprofile = \"mcp-2026-07-28\"\n",
            );
        // Not vacuous: the edit really did put both tables on one export.
        assert!(both.contains(".acp]") && both.contains(".mcp]"), "{both}");
        let both = host(&both);
        let error = RuntimeConfig::parse(&both).expect_err("both tables are refused");
        assert!(
            format!("{error}").contains("never both"),
            "refused for the wrong reason: {error}"
        );
    }

    const CUA_EXPORT: &str = "[exports.55555555-5555-4555-8555-555555555555]\ntype = \"http-forward\"\n\n[exports.55555555-5555-4555-8555-555555555555.cua]\nprofile = \"computer-v1\"\npoint_width = 1280\npoint_height = 800\noperations = [\"describe\", \"capture\", \"click\"]\n\n[exports.55555555-5555-4555-8555-555555555555.cua.backend]\ncommand = \"/opt/synthetic/cua-backend\"\nworkspace = \"/srv/synthetic-cua\"\naddress_file = \"/srv/synthetic-cua/backend.address\"\n";

    /// Through [`host`], so the fixture's Unix-absolute paths are absolute on
    /// Windows too; without it the two always-built tests below failed on
    /// Windows CI (job 108161373996) for a reason unrelated to CUA.
    fn with_cua(table: &str) -> String {
        let table = host(table);
        format!("{}\n{table}", valid_toml())
    }

    /// M5 Lane B: every build parses and validates a CUA table, so a
    /// misconfiguration is a `config check` error whatever the build.
    #[test]
    fn a_cua_export_table_is_parsed_and_validated_by_every_build() {
        let config = RuntimeConfig::parse(&with_cua(CUA_EXPORT)).expect("a valid cua export");
        let export = &config.exports["55555555-5555-4555-8555-555555555555"];
        let cua = export.cua.as_ref().expect("the cua table");
        assert_eq!((cua.point_width, cua.point_height), (Some(1280), Some(800)));
        for (broken, reason) in [
            (CUA_EXPORT.replace("computer-v1", "computer-v2"), "profile"),
            (
                CUA_EXPORT.replace("point_height = 800\n", ""),
                "point_width and point_height together",
            ),
            (
                CUA_EXPORT.replace("point_width = 1280", "point_width = 0"),
                "point_width and point_height together",
            ),
            (
                CUA_EXPORT.replace("[\"describe\", \"capture\", \"click\"]", "[]"),
                "at least one operation",
            ),
            (
                CUA_EXPORT.replace("\"/opt/synthetic/cua-backend\"", "\"cua-backend\""),
                "absolute",
            ),
            (
                CUA_EXPORT.replace("type = \"http-forward\"", "type = \"echo\""),
                "http-forward",
            ),
            (
                format!(
                    "{CUA_EXPORT}\n[exports.55555555-5555-4555-8555-555555555555.acp]\nprofile = \"acp-http-v1\"\n\n[exports.55555555-5555-4555-8555-555555555555.acp.agent]\ncommand = \"/opt/a\"\nworkspace = \"/srv/a\"\n"
                ),
                "never two",
            ),
        ] {
            let error = RuntimeConfig::parse(&with_cua(&broken)).expect_err(reason);
            assert!(error.to_string().contains(reason), "{reason}: {error}");
        }
    }

    /// **The first gate: a build without the `cua` feature refuses to serve
    /// a CUA export, opted in or not.** A configuration without one is
    /// unaffected.
    #[cfg(not(feature = "cua"))]
    #[test]
    fn a_build_without_the_cua_feature_refuses_a_cua_export() {
        let config = RuntimeConfig::parse(&with_cua(CUA_EXPORT)).expect("valid");
        let error = crate::http_forward::HttpHandlers::new()
            .with_cua_exports(&config, true)
            .expect_err("no cua feature");
        assert!(
            error.to_string().contains("without the `cua` feature"),
            "{error}"
        );
        let plain = RuntimeConfig::parse(valid_toml()).expect("valid");
        assert!(
            crate::http_forward::HttpHandlers::new()
                .with_cua_exports(&plain, false)
                .is_ok()
        );
    }

    /// **The second gate: a build with the feature still refuses without the
    /// environment opt-in**, and registers the export with it.
    #[cfg(feature = "cua")]
    #[test]
    fn a_cua_build_refuses_a_cua_export_without_the_opt_in() {
        let config = RuntimeConfig::parse(&with_cua(CUA_EXPORT)).expect("valid");
        let error = crate::http_forward::HttpHandlers::new()
            .with_cua_exports(&config, false)
            .expect_err("not opted in");
        assert!(error.to_string().contains(CUA_OPT_IN_ENV), "{error}");
        let handlers = crate::http_forward::HttpHandlers::new()
            .with_cua_exports(&config, true)
            .expect("opted in");
        assert!(handlers.contains("55555555-5555-4555-8555-555555555555"));
    }
}
