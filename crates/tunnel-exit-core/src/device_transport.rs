//! How a device socket reaches the relay and proves the device's key (task
//! row E1-06).
//!
//! Authentication profiles are chosen by `[connection] device_auth`; the
//! physical carrier is chosen independently by `[connection] transport`:
//!
//! * `mtls` (default): the TLS handshake presents the device certificate, as
//!   the relay's own device listener requires. Nothing here runs after the
//!   WebSocket upgrade.
//! * `key-proof`: the relay sits behind a TLS terminator that forwards no
//!   client certificate. TLS can optionally authenticate a separate viewer
//!   to this terminator. After the upgrade the device answers the relay's
//!   single-use challenge with its own certificate
//!   chain and a signature (`tunnel_protocol::device_proof`), on the control
//!   socket and on every data socket.
//! * `mtls-and-key-proof`: both steps use the same device identity.
//!
//! Either profile may dial through an HTTP proxy with `CONNECT`. The proxy is
//! used only when the profile names it; no environment variable is read. TLS
//! to the relay runs inside the tunnel, so the proxy sees the relay's host
//! name and port and nothing else.
//!
//! MASQUE is a separate, opt-in carrier. It always uses device mTLS and a
//! direct UDP path; key proof and HTTP proxies are rejected by configuration.

use std::{
    sync::{Arc, OnceLock},
    time::SystemTime,
};

use futures_util::{SinkExt, StreamExt};
use http::header::HeaderName;
use rustls::pki_types::CertificateDer;
use tokio::time::{Instant, timeout_at};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_tungstenite::tungstenite::{Message, protocol::frame::coding::CloseCode};
use tokio_util::sync::CancellationToken;
use tunnel_protocol::congestion::TcpCongestion;
use tunnel_protocol::device_proof::{
    CONTROL_KEY_PROOF_SUBPROTOCOL, DATA_KEY_PROOF_SUBPROTOCOL,
    DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_CODE,
    DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_REASON, DEVICE_PROOF_REJECTED_CLOSE_CODE,
    DEVICE_PROOF_REJECTED_CLOSE_REASON, DEVICE_PROOF_TIMEOUT, DeviceProof, DeviceProofMessage,
    DeviceProofRole, DeviceProofTranscript, MAX_DEVICE_PROOF_CHAIN, decode_device_proof_message,
    encode_device_proof_message, normalize_relay_hostname,
};
use tunnel_tcp_start::TcpStart;
use url::Url;

use crate::{
    CONTROL_SUBPROTOCOL, ClientError, ClientWebSocket, DATA_SUBPROTOCOL, PROTOCOL_MAJOR,
    config::{
        ConnectionTransport, DeviceAuth, SessionConfig, SessionConfigError,
        validated_attachment_ticket_header,
    },
    gateway_credential::{
        GatewayCredentialError, GatewayCredentialProvider, GatewayHandshakeRequest,
        GatewaySocketRole,
    },
    sanitize_error,
};

/// A key-proof exchange in which the other end sent something that is not
/// the exchange's. Retryable: see [`crate::DEVICE_KEY_PROOF_UNEXPECTED_SCOPE`].
fn unexpected(detail: &'static str) -> ClientError {
    ClientError::Transport {
        scope: crate::DEVICE_KEY_PROOF_UNEXPECTED_SCOPE,
        detail: detail.to_owned(),
    }
}

/// The fixed message of a proxy that answered `CONNECT` with `407`.
const PROXY_AUTHENTICATION_REQUIRED: &str =
    "connection.proxy requires proxy authentication (HTTP 407), which this client does not support";

/// Largest `CONNECT` response head accepted from a proxy.
const MAX_PROXY_RESPONSE_BYTES: usize = 8 * 1024;

/// Protocol-level key-proof material for a device behind a TLS terminator.
pub struct KeyProofMaterial {
    pub chain: Vec<CertificateDer<'static>>,
    pub signer: tunnel_identity::KeyProofSigner,
}

/// A separate TLS client identity for the WebSocket viewer connection.
///
/// This identity authenticates only the TLS connection to the configured
/// relay origin. It does not replace the device's protocol key proof.
#[derive(Clone)]
pub struct ViewerTlsIdentity {
    client_tls: Arc<rustls::ClientConfig>,
}

impl ViewerTlsIdentity {
    /// Build an identity from a rustls client configuration with client
    /// authentication configured.
    #[must_use]
    pub fn new(client_tls: Arc<rustls::ClientConfig>) -> Self {
        Self { client_tls }
    }
}

impl std::fmt::Debug for ViewerTlsIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ViewerTlsIdentity")
            .finish_non_exhaustive()
    }
}

/// Which WebSocket upgrade is requesting an optional gateway credential.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GatewayHandshakeRole {
    Control,
    Data,
}

/// Synchronous provider called for each WebSocket handshake to the configured
/// relay origin. Returning `None` refuses that handshake before its request is
/// sent. Keep the callback bounded; refresh credentials outside it.
pub type ViewerTlsIdentityProvider =
    Arc<dyn Fn(&Url, GatewayHandshakeRole) -> Option<ViewerTlsIdentity> + Send + Sync>;

/// Synchronous credential provider called once for each WebSocket handshake
/// on the configured relay origin. It returns a safe custom header name and
/// value, or `None` when the handshake needs no gateway credential.
pub type GatewayCredentialCallback =
    Arc<dyn Fn(&Url, GatewayHandshakeRole) -> Option<(String, String)> + Send + Sync>;

#[derive(Clone, Debug, Eq, PartialEq)]
struct WebSocketOrigin {
    scheme: String,
    host: String,
    port: u16,
}

impl WebSocketOrigin {
    fn from_url(url: &Url) -> Option<Self> {
        Some(Self {
            scheme: url.scheme().to_owned(),
            host: url.host_str()?.to_ascii_lowercase(),
            port: url.port_or_known_default()?,
        })
    }
}

/// Everything `open_socket` needs besides the URL: the TLS configuration,
/// the key-proof identity when that profile is in use, and the proxy.
#[derive(Clone)]
pub struct DeviceTransport {
    tls: Arc<rustls::ClientConfig>,
    viewer_tls: Option<Arc<rustls::ClientConfig>>,
    viewer_tls_provider: Option<ViewerTlsIdentityProvider>,
    client_auth_origin: Option<WebSocketOrigin>,
    gateway_origin: Option<WebSocketOrigin>,
    gateway_credential_callback: Option<GatewayCredentialCallback>,
    attachment_ticket_header: HeaderName,
    key_proof: Option<Arc<KeyProofIdentity>>,
    proxy: Option<(String, u16)>,
    transport: ConnectionTransport,
    auto_selected: Arc<OnceLock<ConnectionTransport>>,
    pub(crate) tcp_congestion: TcpCongestion,
    #[cfg(feature = "masque")]
    pub(crate) follow_network: bool,
    /// Wraps each TCP socket to the relay, whichever carrier runs on it.
    pub(crate) tcp_start: TcpStart,
    gateway_credential_provider: Option<Arc<dyn GatewayCredentialProvider>>,
    gateway_credential_scope: Option<GatewayCredentialScope>,
    #[cfg(feature = "masque")]
    pub(crate) masque_windows: tunnel_masque::WindowProfile,
    #[cfg(feature = "masque")]
    pub(crate) masque_congestion: tunnel_protocol::congestion::MasqueCongestion,
}

impl std::fmt::Debug for DeviceTransport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeviceTransport")
            .field("transport", &self.transport)
            .field("has_key_proof", &self.key_proof.is_some())
            .field("has_viewer_tls_identity", &self.viewer_tls.is_some())
            .field(
                "has_viewer_tls_identity_provider",
                &self.viewer_tls_provider.is_some(),
            )
            .field(
                "has_gateway_credential_callback",
                &self.gateway_credential_callback.is_some(),
            )
            .field("has_proxy", &self.proxy.is_some())
            .field(
                "has_gateway_credential_provider",
                &self.gateway_credential_provider.is_some(),
            )
            .finish_non_exhaustive()
    }
}

/// What the device signs with and names itself as in a key proof.
struct KeyProofIdentity {
    connector_id: String,
    relay_hostname: String,
    chain: Vec<Vec<u8>>,
    /// The device key, loaded once: neither its PEM nor its DER is kept
    /// here or re-parsed for a proof.
    signer: tunnel_identity::KeyProofSigner,
}

#[derive(Clone, Eq, PartialEq)]
struct GatewayCredentialScope {
    origin: String,
    control_path: String,
    data_path: String,
}

pub(crate) struct GatewayHandshakeCredential {
    pub(crate) name: HeaderName,
    pub(crate) value: http::HeaderValue,
}

impl GatewayCredentialScope {
    fn new(config: &SessionConfig) -> Result<Self, ClientError> {
        let control = Url::parse(&config.relay_url)
            .map_err(|_| ClientError::Invalid("relay_url is not a valid URL"))?;
        if !control.path().ends_with("/control") {
            return Err(ClientError::Invalid(
                "gateway credentials require a control endpoint",
            ));
        }
        let scope = Self {
            origin: control.origin().ascii_serialization(),
            control_path: control.path().to_owned(),
            data_path: crate::data_url_for(&control).path().to_owned(),
        };
        scope.request(&control, CONTROL_SUBPROTOCOL)?;
        Ok(scope)
    }

    fn request(
        &self,
        url: &Url,
        base_subprotocol: &str,
    ) -> Result<GatewayHandshakeRequest, ClientError> {
        if url.scheme() != "wss"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.origin().ascii_serialization() != self.origin
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(ClientError::Invalid(
                "gateway credential target is outside its configured origin",
            ));
        }
        let (path, role) = match (base_subprotocol, url.path()) {
            (CONTROL_SUBPROTOCOL, path) if path == self.control_path => {
                (path, GatewaySocketRole::Control)
            }
            (DATA_SUBPROTOCOL, path) if path == self.data_path => (path, GatewaySocketRole::Data),
            _ => {
                return Err(ClientError::Invalid(
                    "gateway credential target is outside its configured device paths",
                ));
            }
        };
        Ok(GatewayHandshakeRequest::new(
            self.origin.clone(),
            path.to_owned(),
            role,
        ))
    }
}

/// The mTLS profile over a direct connection.
impl From<Arc<rustls::ClientConfig>> for DeviceTransport {
    fn from(tls: Arc<rustls::ClientConfig>) -> Self {
        Self {
            tls,
            viewer_tls: None,
            viewer_tls_provider: None,
            client_auth_origin: None,
            gateway_origin: None,
            gateway_credential_callback: None,
            attachment_ticket_header: HeaderName::from_static("authorization"),
            key_proof: None,
            proxy: None,
            transport: ConnectionTransport::WebSocket,
            #[cfg(feature = "masque")]
            masque_windows: tunnel_masque::WindowProfile::Standard,
            #[cfg(feature = "masque")]
            masque_congestion: Default::default(),
            auto_selected: Arc::new(OnceLock::new()),
            tcp_congestion: TcpCongestion::System,
            #[cfg(feature = "masque")]
            follow_network: false,
            tcp_start: TcpStart::default(),
            gateway_credential_provider: None,
            gateway_credential_scope: None,
        }
    }
}

impl DeviceTransport {
    /// Build a transport from a validated [`SessionConfig`], a pre-built
    /// `rustls::ClientConfig`, and (for either protocol proof mode) the device's
    /// key-proof signing material. For `key-proof`, a TLS client certificate
    /// is a separate viewer identity scoped to the configured WSS endpoint.
    pub fn from_session_config(
        config: &SessionConfig,
        tls: Arc<rustls::ClientConfig>,
        key_proof: Option<KeyProofMaterial>,
    ) -> Result<Self, ClientError> {
        Self::from_session_config_with_viewer_identity(config, tls, key_proof, None)
    }

    /// Build a transport with a separate client identity for WebSocket TLS.
    /// The viewer identity is sent only to the origin of `config.relay_url`;
    /// the device key proof remains a separate, post-upgrade exchange.
    pub fn from_session_config_with_viewer_identity(
        config: &SessionConfig,
        tls: Arc<rustls::ClientConfig>,
        key_proof: Option<KeyProofMaterial>,
        viewer_identity: Option<ViewerTlsIdentity>,
    ) -> Result<Self, ClientError> {
        config
            .connection
            .validate_gateway_options()
            .map_err(ClientError::Config)?;
        if config.connection.tls_client_certificate.is_some() && viewer_identity.is_none() {
            return Err(ClientError::Config(SessionConfigError::Invalid(
                "configured connection TLS client certificate has no loaded identity",
            )));
        }
        if viewer_identity.is_some()
            && (config.connection.transport != ConnectionTransport::WebSocket
                || config.connection.device_auth != DeviceAuth::KeyProof)
        {
            return Err(ClientError::Config(SessionConfigError::Invalid(
                "a viewer TLS identity requires WebSocket device_auth = \"key-proof\"",
            )));
        }
        let device_auth = config.connection.device_auth;
        let embedded_viewer_identity = device_auth == DeviceAuth::KeyProof
            && viewer_identity.is_none()
            && tls.client_auth_cert_resolver.has_certs();
        let has_viewer_identity = viewer_identity.is_some() || embedded_viewer_identity;
        let client_auth_origin = has_viewer_identity
            .then(|| {
                Url::parse(&config.relay_url)
                    .ok()
                    .and_then(|url| WebSocketOrigin::from_url(&url))
                    .ok_or(ClientError::Invalid(
                        "relay_url has no usable origin for its TLS client certificate",
                    ))
            })
            .transpose()?;
        let gateway_origin = Url::parse(&config.relay_url)
            .ok()
            .and_then(|url| WebSocketOrigin::from_url(&url));
        let gateway_credential_scope = GatewayCredentialScope::new(config)?;
        let viewer_tls = viewer_identity.map(|identity| identity.client_tls);
        let attachment_ticket_header = config
            .connection
            .attachment_ticket_header
            .as_deref()
            .map(validated_attachment_ticket_header)
            .transpose()
            .map_err(ClientError::Config)?
            .unwrap_or_else(|| HeaderName::from_static("authorization"));
        if config.connection.transport != ConnectionTransport::WebSocket {
            if config.connection.device_auth != DeviceAuth::Mtls {
                return Err(ClientError::Config(SessionConfigError::Invalid(
                    "non-WebSocket connection.transport requires device_auth = \"mtls\"",
                )));
            }
            if config.connection.proxy.is_some() {
                return Err(ClientError::Config(SessionConfigError::Invalid(
                    "non-WebSocket connection.transport does not support connection.proxy",
                )));
            }
            #[cfg(not(feature = "masque"))]
            return Err(ClientError::Config(SessionConfigError::Invalid(
                "connection.transport requires the non-default masque feature",
            )));
        }
        let proxy = config
            .connection
            .proxy_address()
            .map_err(ClientError::Config)?;
        match config.connection.device_auth {
            DeviceAuth::Mtls => Ok(Self {
                tls,
                viewer_tls,
                viewer_tls_provider: None,
                client_auth_origin,
                gateway_origin,
                gateway_credential_callback: None,
                attachment_ticket_header,
                key_proof: None,
                proxy,
                transport: config.connection.transport,
                #[cfg(feature = "masque")]
                masque_windows: if config.limits.http_window_large_pool {
                    tunnel_masque::WindowProfile::Large
                } else {
                    tunnel_masque::WindowProfile::Standard
                },
                #[cfg(feature = "masque")]
                masque_congestion: config.connection.masque_congestion,
                auto_selected: Arc::new(OnceLock::new()),
                tcp_congestion: config.connection.tcp_congestion,
                #[cfg(feature = "masque")]
                follow_network: config.connection.follow_network,
                tcp_start: config.connection.tcp_start(),
                gateway_credential_provider: None,
                gateway_credential_scope: Some(gateway_credential_scope.clone()),
            }),
            DeviceAuth::KeyProof | DeviceAuth::MtlsAndKeyProof => {
                let has_tls_identity = tls.client_auth_cert_resolver.has_certs();
                if config.connection.device_auth == DeviceAuth::MtlsAndKeyProof && !has_tls_identity
                {
                    return Err(ClientError::Invalid(
                        "mtls-and-key-proof requires a TLS device certificate",
                    ));
                }
                let material = key_proof.ok_or(ClientError::Invalid(
                    "key-proof transport requires key-proof signing material",
                ))?;
                if material.chain.is_empty() || material.chain.len() > MAX_DEVICE_PROOF_CHAIN {
                    return Err(ClientError::Invalid(
                        "a key proof carries the device certificate and at most three intermediates",
                    ));
                }
                tunnel_identity::validate_ml_dsa_65_certificate_chain(&material.chain)
                    .map_err(|_| ClientError::Invalid("key proof requires an ML-DSA-65 chain"))?;
                let relay_hostname = Url::parse(&config.relay_url)
                    .ok()
                    .and_then(|url| url.host_str().and_then(normalize_relay_hostname))
                    .ok_or(ClientError::Invalid(
                        "relay_url has no host name a key proof can be bound to",
                    ))?;
                Ok(Self {
                    tls,
                    viewer_tls,
                    viewer_tls_provider: None,
                    client_auth_origin,
                    gateway_origin,
                    gateway_credential_callback: None,
                    attachment_ticket_header,
                    key_proof: Some(Arc::new(KeyProofIdentity {
                        connector_id: config.device_id.clone(),
                        relay_hostname,
                        chain: material
                            .chain
                            .iter()
                            .map(|der| der.as_ref().to_vec())
                            .collect(),
                        signer: material.signer,
                    })),
                    proxy,
                    transport: config.connection.transport,
                    #[cfg(feature = "masque")]
                    masque_windows: tunnel_masque::WindowProfile::Standard,
                    #[cfg(feature = "masque")]
                    masque_congestion: Default::default(),
                    auto_selected: Arc::new(OnceLock::new()),
                    tcp_congestion: config.connection.tcp_congestion,
                    #[cfg(feature = "masque")]
                    follow_network: config.connection.follow_network,
                    tcp_start: config.connection.tcp_start(),
                    gateway_credential_provider: None,
                    gateway_credential_scope: Some(gateway_credential_scope),
                })
            }
        }
    }

    /// Add an opt-in source used for each control, data, wake and replacement
    /// WebSocket handshake. The source is bound to this configuration's exact
    /// WSS origin and derived `/control` and `/data` paths.
    pub fn with_gateway_credential_provider(
        mut self,
        config: &SessionConfig,
        provider: Arc<dyn GatewayCredentialProvider>,
    ) -> Result<Self, ClientError> {
        if self.transport != ConnectionTransport::WebSocket {
            return Err(ClientError::Config(SessionConfigError::Invalid(
                "gateway credentials require WebSocket transport",
            )));
        }
        if self.gateway_credential_callback.is_some() {
            return Err(ClientError::Invalid(
                "configure one gateway credential source: callback or provider",
            ));
        }
        let scope = GatewayCredentialScope::new(config)?;
        if self
            .gateway_credential_scope
            .as_ref()
            .is_some_and(|bound| *bound != scope)
        {
            return Err(ClientError::Invalid(
                "cannot change the configured gateway credential scope",
            ));
        }
        self.gateway_credential_scope = Some(scope);
        self.gateway_credential_provider = Some(provider);
        Ok(self)
    }

    #[cfg(test)]
    pub(crate) fn has_gateway_credential_provider(&self) -> bool {
        self.gateway_credential_provider.is_some()
    }

    pub(crate) async fn gateway_credential(
        &self,
        url: &Url,
        base_subprotocol: &str,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> Result<Option<GatewayHandshakeCredential>, ClientError> {
        if self.gateway_credential_provider.is_some() && self.gateway_credential_callback.is_some()
        {
            return Err(ClientError::Invalid(
                "configure one gateway credential source: callback or provider",
            ));
        }
        // Validate a viewer certificate's destination even when no broker
        // was configured. This runs before TCP, CONNECT, DNS or TLS.
        if self.client_auth_origin.is_some() && !self.is_allowed_client_auth_origin(url) {
            return Err(ClientError::Invalid(
                "viewer TLS identity target is outside its configured origin",
            ));
        }
        let enforce_scope =
            self.gateway_credential_provider.is_some() || self.client_auth_origin.is_some();
        let request = if enforce_scope {
            self.gateway_credential_scope
                .as_ref()
                .map(|scope| scope.request(url, base_subprotocol))
                .transpose()?
        } else {
            None
        };
        if let Some(provider) = &self.gateway_credential_provider {
            let request = request.ok_or(ClientError::Invalid(
                "gateway credential provider has no configured scope",
            ))?;
            let issued = tokio::select! {
                biased;
                () = cancellation.cancelled() => return Err(ClientError::Cancelled),
                result = timeout_at(deadline, provider.issue(request)) => {
                    result.map_err(|_| ClientError::HandshakeTimeout)?
                }
            };
            let credential = issued.map_err(|error| match error {
                GatewayCredentialError::Unavailable => ClientError::Transport {
                    scope: "gateway credential source",
                    detail: "provider unavailable".to_owned(),
                },
                GatewayCredentialError::Invalid => {
                    ClientError::Invalid("gateway credential provider returned an invalid value")
                }
            })?;
            let remaining = deadline.saturating_duration_since(Instant::now());
            let valid_through =
                SystemTime::now()
                    .checked_add(remaining)
                    .ok_or(ClientError::Invalid(
                        "gateway credential expiry is out of range",
                    ))?;
            if !credential.is_valid_through(valid_through) {
                return Err(ClientError::Transport {
                    scope: "gateway credential source",
                    detail: "provider returned an expired credential".to_owned(),
                });
            }
            return Ok(Some(GatewayHandshakeCredential {
                name: HeaderName::from_static(crate::GATEWAY_CREDENTIAL_HEADER),
                value: credential.header_value(),
            }));
        }

        let Some(callback) = &self.gateway_credential_callback else {
            return Ok(None);
        };
        let Some(origin) = &self.gateway_origin else {
            return Ok(None);
        };
        if url.scheme() != "wss" || WebSocketOrigin::from_url(url).as_ref() != Some(origin) {
            return Ok(None);
        }
        let role = match base_subprotocol {
            CONTROL_SUBPROTOCOL => GatewayHandshakeRole::Control,
            DATA_SUBPROTOCOL => GatewayHandshakeRole::Data,
            _ => return Ok(None),
        };
        let Some((name, value)) = callback(url, role) else {
            return Ok(None);
        };
        let name = validated_attachment_ticket_header(&name).map_err(ClientError::Config)?;
        if value.is_empty() || value.len() > 8192 {
            return Err(ClientError::Invalid(
                "gateway credential must contain 1 to 8192 bytes",
            ));
        }
        let mut value = http::HeaderValue::from_str(&value).map_err(|_| {
            ClientError::Invalid("gateway credential callback returned an invalid header value")
        })?;
        value.set_sensitive(true);
        Ok(Some(GatewayHandshakeCredential { name, value }))
    }

    pub(crate) fn tls(&self) -> Arc<rustls::ClientConfig> {
        Arc::clone(&self.tls)
    }

    /// TLS configuration for this URL. The viewer identity is used only for
    /// the exact configured WebSocket origin, including its effective port.
    pub(crate) fn tls_for_url(
        &self,
        url: &Url,
        role: GatewayHandshakeRole,
    ) -> Result<Arc<rustls::ClientConfig>, ClientError> {
        if self.is_allowed_client_auth_origin(url) {
            if let Some(provider) = &self.viewer_tls_provider {
                return provider(url, role)
                    .map(|identity| Arc::clone(&identity.client_tls))
                    .ok_or(ClientError::Transport {
                        scope: "viewer TLS credential provider",
                        detail: "identity unavailable".to_owned(),
                    });
            }
            if let Some(tls) = &self.viewer_tls {
                return Ok(Arc::clone(tls));
            }
        }
        Ok(self.tls())
    }

    /// Add a per-handshake viewer identity provider, restricted to the exact
    /// configured WSS origin. Each returned identity is used only for that
    /// handshake, including replacement data sockets.
    pub fn with_viewer_identity_provider(
        mut self,
        provider: ViewerTlsIdentityProvider,
    ) -> Result<Self, ClientError> {
        if self.transport != ConnectionTransport::WebSocket
            || self.key_proof.is_none()
            || self.viewer_tls.is_some()
        {
            return Err(ClientError::Invalid(
                "a dynamic viewer TLS identity requires key-proof WebSocket transport",
            ));
        }
        let origin = self.gateway_origin.clone().ok_or(ClientError::Invalid(
            "relay_url has no usable origin for its TLS client certificate",
        ))?;
        if origin.scheme != "wss" {
            return Err(ClientError::Invalid(
                "a viewer TLS identity requires a wss relay_url",
            ));
        }
        self.client_auth_origin = Some(origin);
        self.viewer_tls_provider = Some(provider);
        Ok(self)
    }

    /// Whether this URL is the one origin allowed to receive the viewer
    /// client certificate configured for the device transport.
    pub(crate) fn is_allowed_client_auth_origin(&self, url: &Url) -> bool {
        self.client_auth_origin
            .as_ref()
            .is_some_and(|origin| WebSocketOrigin::from_url(url).as_ref() == Some(origin))
    }

    /// Header used to carry a data attachment ticket on a WebSocket upgrade.
    pub(crate) fn attachment_ticket_header(&self) -> &HeaderName {
        &self.attachment_ticket_header
    }

    /// Add the synchronous callback form of a per-handshake gateway
    /// credential source. Its value is requested for each control, data, or
    /// replacement socket handshake on the configured origin.
    #[must_use]
    pub fn with_gateway_credential_callback(mut self, callback: GatewayCredentialCallback) -> Self {
        self.gateway_credential_callback = Some(callback);
        self
    }

    #[cfg(all(test, feature = "masque"))]
    pub(crate) fn over(self, transport: ConnectionTransport) -> Self {
        Self { transport, ..self }
    }

    #[must_use]
    pub fn transport(&self) -> ConnectionTransport {
        self.auto_selected.get().copied().unwrap_or(self.transport)
    }

    /// Pin the successful carrier for an `auto` connection. Control and data
    /// share the decision. The session passes it on to rotation candidates.
    #[cfg(feature = "masque")]
    pub(crate) fn pin_auto_transport(&self, transport: ConnectionTransport) {
        if self.transport == ConnectionTransport::Auto {
            let _ = self.auto_selected.set(transport);
        }
    }

    /// The subprotocol to offer for `base`: itself under mTLS, its
    /// `+keyproof` form under the key-proof profile.
    pub(crate) fn subprotocol(&self, base: &'static str) -> &'static str {
        match self.proof_role(base) {
            Some(DeviceProofRole::Control) => CONTROL_KEY_PROOF_SUBPROTOCOL,
            Some(DeviceProofRole::Data) => DATA_KEY_PROOF_SUBPROTOCOL,
            None => base,
        }
    }

    /// The role a key proof on a `base` socket is for; `None` when no proof
    /// runs (the mTLS profile, or a subprotocol that is not a device one).
    fn proof_role(&self, base: &str) -> Option<DeviceProofRole> {
        self.key_proof.as_ref()?;
        if base == CONTROL_SUBPROTOCOL {
            Some(DeviceProofRole::Control)
        } else if base == DATA_SUBPROTOCOL {
            Some(DeviceProofRole::Data)
        } else {
            None
        }
    }

    /// A TCP stream to the relay through the configured proxy, or `None`
    /// when the profile dials directly.
    pub(crate) async fn dial_through_proxy(
        &self,
        url: &Url,
    ) -> Result<Option<TcpStream>, ClientError> {
        let Some((proxy_host, proxy_port)) = &self.proxy else {
            return Ok(None);
        };
        let failed = |detail: String| ClientError::Transport {
            scope: "proxy connect",
            detail,
        };
        let host = url
            .host_str()
            .ok_or(ClientError::Invalid("relay_url has no host"))?;
        let port = url
            .port_or_known_default()
            .ok_or(ClientError::Invalid("relay_url has no port"))?;
        // `host_str` already brackets an IPv6 literal.
        let authority = format!("{host}:{port}");
        let mut stream = TcpStream::connect((proxy_host.as_str(), *proxy_port))
            .await
            .map_err(|error| failed(sanitize_error(&error.to_string())))?;
        // The same TCP_NODELAY the direct dial sets (task row M6-C124).
        stream
            .set_nodelay(true)
            .map_err(|error| failed(sanitize_error(&error.to_string())))?;
        let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|error| failed(sanitize_error(&error.to_string())))?;
        // Read the response head one byte at a time: nothing after the blank
        // line may be consumed, because it belongs to the TLS handshake.
        let mut head = Vec::with_capacity(256);
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() >= MAX_PROXY_RESPONSE_BYTES {
                return Err(failed("the proxy's response head is too large".to_owned()));
            }
            let byte = stream
                .read_u8()
                .await
                .map_err(|_| failed("the proxy closed before answering CONNECT".to_owned()))?;
            head.push(byte);
        }
        match proxy_status(&head) {
            Some(status) if (200..300).contains(&status) => Ok(Some(stream)),
            // Terminal: this client sends no proxy credentials, so a retry
            // gets the same answer and only hammers the proxy.
            Some(407) => Err(ClientError::Config(SessionConfigError::Invalid(
                PROXY_AUTHENTICATION_REQUIRED,
            ))),
            Some(status) => Err(failed(format!("the proxy refused CONNECT with {status}"))),
            None => Err(failed("the proxy's answer was not HTTP".to_owned())),
        }
    }

    /// Run the key proof on a freshly upgraded socket. A no-op under mTLS.
    ///
    /// Returns once the relay has answered `DEVICE_PROOF_ACCEPTED`. A proof
    /// the relay refuses is a credential error: no retry with the same
    /// credentials and relay URL can succeed. Anything else the other end
    /// sends in place of the exchange's messages is a retryable transport
    /// error: it is not this relay's answer about this device.
    pub(crate) async fn prove(
        &self,
        socket: &mut ClientWebSocket,
        base_subprotocol: &str,
        ticket: Option<&str>,
        cancellation: &CancellationToken,
    ) -> Result<(), ClientError> {
        let (Some(identity), Some(role)) = (&self.key_proof, self.proof_role(base_subprotocol))
        else {
            return Ok(());
        };
        let exchange = async {
            let challenge = match next_proof_message(socket).await? {
                DeviceProofMessage::DeviceProofChallenge(challenge) => challenge,
                _ => {
                    return Err(unexpected(
                        "the key proof was not opened with a challenge: the connection may not have reached the relay",
                    ));
                }
            };
            let nonce = challenge
                .nonce_bytes()
                .map_err(|_| unexpected("the key proof challenge is malformed"))?;
            let transcript = DeviceProofTranscript {
                nonce: &nonce,
                connector_id: &identity.connector_id,
                relay_hostname: &identity.relay_hostname,
                role,
                protocol_major: PROTOCOL_MAJOR,
                attachment_ticket: ticket,
            }
            .to_bytes();
            let (scheme, signature) = identity
                .signer
                .sign(&transcript)
                .map_err(|error| ClientError::KeyProofSigning(error.to_string()))?;
            let proof_id = crate::message_id();
            let proof = DeviceProofMessage::DeviceProof(DeviceProof::new(
                proof_id.clone(),
                challenge.message_id,
                identity.connector_id.clone(),
                identity.relay_hostname.clone(),
                role,
                PROTOCOL_MAJOR,
                &identity.chain,
                scheme,
                &signature,
            ));
            let text = encode_device_proof_message(&proof)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .ok_or_else(|| {
                    ClientError::Protocol("the key proof could not be encoded".to_owned())
                })?;
            socket
                .send(Message::Text(text.into()))
                .await
                .map_err(|error| ClientError::Transport {
                    scope: "device key proof",
                    detail: sanitize_error(&error.to_string()),
                })?;
            match next_proof_message(socket).await? {
                DeviceProofMessage::DeviceProofAccepted(accepted)
                    if accepted.reply_to == proof_id =>
                {
                    Ok(())
                }
                _ => Err(unexpected(
                    "the answer was not the acceptance of this socket's key proof",
                )),
            }
        };
        tokio::select! {
            _ = cancellation.cancelled() => Err(ClientError::Cancelled),
            // Twice the per-message bound: the challenge, then the answer.
            result = tokio::time::timeout(DEVICE_PROOF_TIMEOUT * 2, exchange) => {
                result.map_err(|_| ClientError::HandshakeTimeout)?
            }
        }
    }
}

#[cfg(test)]
mod gateway_credential_scope_tests {
    use super::*;

    struct UnusedBroker;

    impl GatewayCredentialProvider for UnusedBroker {
        fn issue(&self, _: GatewayHandshakeRequest) -> crate::GatewayCredentialFuture<'_> {
            panic!("out-of-scope handshakes must not consult a broker");
        }
    }

    #[tokio::test]
    async fn viewer_mtls_refuses_an_alternate_origin_before_direct_or_proxy_dial() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let mut config = SessionConfig::default();
        config.connection.device_auth = DeviceAuth::KeyProof;
        let device = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        let leaf = rcgen::CertificateParams::default()
            .self_signed(&device)
            .unwrap();
        let material = KeyProofMaterial {
            chain: vec![leaf.der().clone()],
            signer: tunnel_identity::KeyProofSigner::new(&rustls::pki_types::PrivateKeyDer::Pkcs8(
                device.serialize_der().into(),
            ))
            .unwrap(),
        };
        let viewer = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::default()
            .self_signed(&viewer)
            .unwrap();
        let tls = tunnel_identity::load_client_config_from_pem_with_alpn(
            cert.pem().as_bytes(),
            viewer.serialize_pem().as_bytes(),
            cert.pem().as_bytes(),
            &[b"http/1.1"],
        )
        .unwrap();
        let transport = DeviceTransport::from_session_config(&config, tls, Some(material)).unwrap();
        assert!(!transport.has_gateway_credential_provider());
        let target = Url::parse(&format!("wss://{address}/v1/tunnel/data")).unwrap();
        let cancel = CancellationToken::new();
        let control = Url::parse(&config.relay_url).unwrap();
        for (url, role) in [
            (&control, CONTROL_SUBPROTOCOL),
            (&crate::data_url_for(&control), DATA_SUBPROTOCOL),
        ] {
            assert!(
                transport
                    .gateway_credential(url, role, Instant::now(), &cancel)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        let with_broker = transport
            .clone()
            .with_gateway_credential_provider(&config, Arc::new(UnusedBroker))
            .unwrap();
        for mut candidate in [transport.clone(), with_broker] {
            for proxy in [None, Some((address.ip().to_string(), address.port()))] {
                candidate.proxy = proxy;
                let result = crate::open_socket(
                    &target,
                    candidate.clone(),
                    Some("synthetic-ticket"),
                    DATA_SUBPROTOCOL,
                    64 * 1024,
                    &cancel,
                )
                .await;
                assert!(matches!(result, Err(ClientError::Invalid(_))));
                assert_eq!(
                    listener.accept().unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
            }
        }
        for url in [
            format!("wss://{address}/v1/tunnel/control"),
            "wss://relay.example.invalid/other/control".into(),
        ] {
            config.relay_url = url;
            assert!(
                transport
                    .clone()
                    .with_gateway_credential_provider(&config, Arc::new(UnusedBroker))
                    .is_err()
            );
        }
    }

    #[test]
    fn credential_scope_accepts_only_exact_configured_wss_origin_and_paths() {
        let scope = GatewayCredentialScope {
            origin: "wss://relay.example.test:8443".to_owned(),
            control_path: "/tenant/tunnel/control".to_owned(),
            data_path: "/tenant/tunnel/data".to_owned(),
        };
        let control = Url::parse("wss://relay.example.test:8443/tenant/tunnel/control")
            .expect("configured control URL");
        let data = Url::parse("wss://relay.example.test:8443/tenant/tunnel/data")
            .expect("configured data URL");
        assert_eq!(
            scope
                .request(&control, CONTROL_SUBPROTOCOL)
                .expect("control scope")
                .role(),
            GatewaySocketRole::Control
        );
        assert_eq!(
            scope
                .request(&data, DATA_SUBPROTOCOL)
                .expect("data scope")
                .role(),
            GatewaySocketRole::Data
        );

        for (url, subprotocol) in [
            (
                "ws://relay.example.test:8443/tenant/tunnel/control",
                CONTROL_SUBPROTOCOL,
            ),
            (
                "wss://user@relay.example.test:8443/tenant/tunnel/control",
                CONTROL_SUBPROTOCOL,
            ),
            (
                "wss://:pass@relay.example.test:8443/tenant/tunnel/control",
                CONTROL_SUBPROTOCOL,
            ),
            (
                "wss://relay.example.test:8443/tenant/tunnel/data#part",
                DATA_SUBPROTOCOL,
            ),
            (
                "wss://other.example.test:8443/tenant/tunnel/control",
                CONTROL_SUBPROTOCOL,
            ),
            (
                "wss://relay.example.test/tenant/tunnel/control",
                CONTROL_SUBPROTOCOL,
            ),
            (
                "wss://relay.example.test:8443/tenant/tunnel/export",
                CONTROL_SUBPROTOCOL,
            ),
            (
                "wss://relay.example.test:8443/tenant/tunnel/data?credential=synthetic",
                DATA_SUBPROTOCOL,
            ),
            (
                "wss://relay.example.test:8443/tenant/tunnel/data",
                CONTROL_SUBPROTOCOL,
            ),
        ] {
            assert!(
                scope
                    .request(&Url::parse(url).expect("test URL"), subprotocol)
                    .is_err(),
                "credential scope accepted {url} as {subprotocol}"
            );
        }
    }
}

/// The next key-proof message, skipping WebSocket pings. The relay's
/// `DEVICE_PROOF_REJECTED` close, and only that close, becomes the terminal
/// credential error; a frame that is not a key-proof message is retryable.
async fn next_proof_message(
    socket: &mut ClientWebSocket,
) -> Result<DeviceProofMessage, ClientError> {
    loop {
        match socket.next().await {
            Some(Ok(Message::Text(text))) => {
                return decode_device_proof_message(text.as_bytes())
                    .map_err(|_| unexpected("a message during the key proof was malformed"));
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            Some(Ok(Message::Close(Some(frame))))
                if frame.code == CloseCode::from(DEVICE_PROOF_REJECTED_CLOSE_CODE)
                    && &*frame.reason == DEVICE_PROOF_REJECTED_CLOSE_REASON =>
            {
                return Err(ClientError::RelayRefusedKeyProof);
            }
            // The key-proof form of the mTLS listener's `certificate_expired`
            // alert: the same transport scope, so the supervisor's rule for
            // that scope (retry unless the certificate is expired on this
            // device's clock too) applies identically in both profiles.
            Some(Ok(Message::Close(Some(frame))))
                if frame.code
                    == CloseCode::from(DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_CODE)
                    && &*frame.reason == DEVICE_PROOF_CERTIFICATE_NOT_CURRENT_CLOSE_REASON =>
            {
                return Err(ClientError::Transport {
                    scope: crate::DEVICE_CERTIFICATE_NOT_CURRENT_SCOPE,
                    detail: "the relay refused this device's certificate as expired or not yet valid on the relay's clock".to_owned(),
                });
            }
            // Every other close, known or not, is a transport failure the
            // supervisor retries with backoff: only the exact rejected close
            // above is terminal.
            Some(Ok(Message::Close(_))) | None => {
                return Err(ClientError::Transport {
                    scope: "device key proof",
                    detail: "the relay closed the socket during the key proof".to_owned(),
                });
            }
            Some(Ok(_)) => {
                return Err(unexpected(
                    "a frame during the key proof was not a key proof message",
                ));
            }
            Some(Err(error)) => {
                return Err(ClientError::Transport {
                    scope: "device key proof",
                    detail: sanitize_error(&error.to_string()),
                });
            }
        }
    }
}

/// The status code of an HTTP/1.x response head.
fn proxy_status(head: &[u8]) -> Option<u16> {
    let line = head.split(|byte| *byte == b'\r').next()?;
    let line = std::str::from_utf8(line).ok()?;
    let mut parts = line.split(' ');
    let version = parts.next()?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return None;
    }
    let status = parts.next()?;
    (status.len() == 3).then(|| status.parse().ok()).flatten()
}

#[cfg(test)]
mod tests {
    use super::{
        Arc, DATA_SUBPROTOCOL, DeviceTransport, GatewayHandshakeRole, KeyProofIdentity, Url,
        ViewerTlsIdentity, WebSocketOrigin, proxy_status,
    };
    use futures_util::{SinkExt as _, StreamExt as _};
    use tokio::{io::AsyncReadExt as _, io::AsyncWriteExt as _, net::TcpListener};
    use tokio_tungstenite::tungstenite::{self, Message};
    use tunnel_tcp_start::{Mode, TcpStart};

    /// A relay's end of one WebSocket: it echoes until the client leaves.
    async fn echo_socket(listener: TcpListener) {
        use tungstenite::handshake::server::{ErrorResponse, Request, Response};
        #[allow(clippy::result_large_err)]
        fn select(_: &Request, mut response: Response) -> Result<Response, ErrorResponse> {
            let name = http::HeaderValue::from_static("agent-tunnel.test.v1");
            response
                .headers_mut()
                .insert("sec-websocket-protocol", name);
            Ok(response)
        }
        let (stream, _) = listener.accept().await.expect("accept");
        let mut socket = tokio_tungstenite::accept_hdr_async(stream, select)
            .await
            .expect("upgrade");
        while let Some(Ok(message)) = socket.next().await {
            if message.is_binary() {
                socket.send(message).await.expect("echo");
            }
        }
    }

    /// An HTTP proxy that serves one CONNECT.
    async fn connect_proxy(listener: TcpListener) {
        let (mut client, _) = listener.accept().await.expect("accept");
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(client.read_u8().await.expect("CONNECT"));
        }
        let head = String::from_utf8(head).expect("text");
        let target = head.split(' ').nth(1).expect("authority");
        let mut relay = tokio::net::TcpStream::connect(target).await.expect("dial");
        client
            .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
            .await
            .expect("answer");
        let _ = tokio::io::copy_bidirectional(&mut client, &mut relay).await;
    }

    fn empty_client_tls() -> Arc<rustls::ClientConfig> {
        Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
        )
    }

    #[test]
    fn viewer_tls_is_origin_bound_and_keeps_the_device_key_proof() {
        use tunnel_protocol::device_proof::DATA_KEY_PROOF_SUBPROTOCOL;

        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("device key");
        let der = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let mut transport = DeviceTransport::from(empty_client_tls());
        transport.key_proof = Some(Arc::new(KeyProofIdentity {
            connector_id: "device-test".to_owned(),
            relay_hostname: "relay.example.test".to_owned(),
            chain: vec![vec![0x30, 0x00]],
            signer: tunnel_identity::KeyProofSigner::new(&der).expect("device signer"),
        }));
        let viewer_tls = empty_client_tls();
        transport.viewer_tls = Some(Arc::clone(&viewer_tls));
        transport.client_auth_origin = WebSocketOrigin::from_url(
            &Url::parse("wss://relay.example.test/v1/tunnel/control").expect("origin"),
        );

        let data = Url::parse("wss://relay.example.test/v1/tunnel/data").expect("data URL");
        let other_port =
            Url::parse("wss://relay.example.test:4431/v1/tunnel/data").expect("other port URL");
        let other_host =
            Url::parse("wss://other.example.test/v1/tunnel/data").expect("other host URL");
        let other_scheme =
            Url::parse("ws://relay.example.test/v1/tunnel/data").expect("other scheme URL");

        assert!(transport.is_allowed_client_auth_origin(&data));
        assert!(Arc::ptr_eq(
            &transport
                .tls_for_url(&data, GatewayHandshakeRole::Data)
                .expect("static viewer TLS"),
            &viewer_tls
        ));
        assert!(!transport.is_allowed_client_auth_origin(&other_port));
        assert!(!transport.is_allowed_client_auth_origin(&other_host));
        assert!(!transport.is_allowed_client_auth_origin(&other_scheme));
        assert!(Arc::ptr_eq(
            &transport
                .tls_for_url(&other_port, GatewayHandshakeRole::Data)
                .expect("base TLS for other origin"),
            &transport.tls
        ));
        assert_eq!(
            transport.subprotocol(DATA_SUBPROTOCOL),
            DATA_KEY_PROOF_SUBPROTOCOL
        );
    }

    #[test]
    fn dynamic_viewer_identity_is_origin_bound_and_requested_per_role() {
        use tunnel_protocol::device_proof::DATA_KEY_PROOF_SUBPROTOCOL;

        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("device key");
        let der = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let mut transport = DeviceTransport::from(empty_client_tls());
        transport.key_proof = Some(Arc::new(KeyProofIdentity {
            connector_id: "device-test".to_owned(),
            relay_hostname: "relay.example.test".to_owned(),
            chain: vec![vec![0x30, 0x00]],
            signer: tunnel_identity::KeyProofSigner::new(&der).expect("device signer"),
        }));
        let device_proof = Arc::clone(transport.key_proof.as_ref().expect("device proof"));
        let relay = Url::parse("wss://relay.example.test/v1/tunnel/control").expect("relay URL");
        transport.gateway_origin = WebSocketOrigin::from_url(&relay);
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let observed = Arc::clone(&calls);
        let transport = transport
            .with_viewer_identity_provider(Arc::new(move |url, role| {
                observed
                    .lock()
                    .expect("provider calls")
                    .push((url.path().to_owned(), role));
                Some(ViewerTlsIdentity::new(empty_client_tls()))
            }))
            .expect("dynamic viewer identity");

        let data = Url::parse("wss://relay.example.test/v1/tunnel/data").expect("data URL");
        let control =
            Url::parse("wss://relay.example.test/v1/tunnel/control").expect("control URL");
        let other = Url::parse("wss://elsewhere.example.test/v1/tunnel/data").expect("other URL");
        let initial_data_tls = transport
            .tls_for_url(&data, GatewayHandshakeRole::Data)
            .expect("data identity");
        let replacement = transport.clone();
        let replacement_data_tls = replacement
            .tls_for_url(&data, GatewayHandshakeRole::Data)
            .expect("replacement data identity");
        assert!(!Arc::ptr_eq(&initial_data_tls, &replacement_data_tls));
        assert!(Arc::ptr_eq(
            &device_proof,
            transport
                .key_proof
                .as_ref()
                .expect("device proof remains pinned")
        ));
        assert_eq!(
            transport.subprotocol(DATA_SUBPROTOCOL),
            DATA_KEY_PROOF_SUBPROTOCOL
        );
        transport
            .tls_for_url(&control, GatewayHandshakeRole::Control)
            .expect("control identity");
        assert!(Arc::ptr_eq(
            &transport
                .tls_for_url(&other, GatewayHandshakeRole::Data)
                .expect("other origin uses base TLS"),
            &transport.tls
        ));
        assert_eq!(
            *calls.lock().expect("provider calls"),
            vec![
                ("/v1/tunnel/data".to_owned(), GatewayHandshakeRole::Data),
                ("/v1/tunnel/data".to_owned(), GatewayHandshakeRole::Data),
                (
                    "/v1/tunnel/control".to_owned(),
                    GatewayHandshakeRole::Control
                ),
            ]
        );
    }

    #[test]
    fn missing_dynamic_viewer_identity_fails_closed_without_fallback() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("device key");
        let der = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let mut transport = DeviceTransport::from(empty_client_tls());
        transport.key_proof = Some(Arc::new(KeyProofIdentity {
            connector_id: "device-test".to_owned(),
            relay_hostname: "relay.example.test".to_owned(),
            chain: vec![vec![0x30, 0x00]],
            signer: tunnel_identity::KeyProofSigner::new(&der).expect("device signer"),
        }));
        let relay = Url::parse("wss://relay.example.test/v1/tunnel/control").expect("relay URL");
        transport.gateway_origin = WebSocketOrigin::from_url(&relay);
        let transport = transport
            .with_viewer_identity_provider(Arc::new(|_, _| None))
            .expect("dynamic viewer identity");
        let data = Url::parse("wss://relay.example.test/v1/tunnel/data").expect("data URL");
        let error = transport
            .tls_for_url(&data, GatewayHandshakeRole::Data)
            .expect_err("missing identity must fail closed");
        assert!(matches!(
            error,
            crate::ClientError::Transport {
                scope: "viewer TLS credential provider",
                ..
            }
        ));
    }

    /// M6-C846: a socket dialled directly or through a proxy is watched only
    /// with `until-loss`, and keeps its bytes and TCP_NODELAY either way.
    #[tokio::test]
    async fn tcp_start_default_leaves_both_websocket_dials_alone() {
        websocket_dials(Mode::System).await;
    }

    #[tokio::test]
    async fn tcp_start_opt_in_reaches_both_websocket_dials() {
        websocket_dials(Mode::UntilLoss).await;
    }

    async fn websocket_dials(mode: Mode) {
        for proxied in [false, true] {
            let relay = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
            let url = format!("ws://{}/", relay.local_addr().expect("address"));
            let mut tasks = tokio::task::JoinSet::new();
            tasks.spawn(echo_socket(relay));
            let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
            let mut transport = DeviceTransport::from(std::sync::Arc::new(tls));
            let start = TcpStart::new(mode);
            transport.tcp_start = start.clone();
            if proxied {
                let proxy = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
                let port = proxy.local_addr().expect("address").port();
                transport.proxy = Some(("127.0.0.1".to_owned(), port));
                tasks.spawn(connect_proxy(proxy));
            }
            let mut socket = crate::open_socket(
                &url::Url::parse(&url).expect("url"),
                transport,
                None,
                "agent-tunnel.test.v1",
                64 * 1024,
                &tokio_util::sync::CancellationToken::new(),
            )
            .await
            .expect("open_socket");
            {
                let tcp = crate::socket_tcp(&socket).expect("a TCP socket");
                assert!(tcp.get_ref().nodelay().expect("TCP_NODELAY"));
                if mode == Mode::System {
                    assert!(!tcp.is_watched(), "proxied={proxied}");
                }
            }
            for _ in 0..3 {
                let sent = Message::binary(vec![7; 1000]);
                socket.send(sent.clone()).await.expect("send");
                assert_eq!(socket.next().await.expect("open").expect("echo"), sent);
            }
            let decided: u64 = start
                .snapshot()
                .results
                .iter()
                .map(|(_, count)| count)
                .sum();
            assert_eq!(
                decided,
                u64::from(mode == Mode::UntilLoss),
                "proxied={proxied}"
            );
            drop(socket);
            assert_eq!(start.snapshot().active, 0);
            while let Some(result) = tasks.join_next().await {
                result.expect("fixture");
            }
        }
    }

    #[test]
    fn proxy_status_reads_only_a_well_formed_status_line() {
        assert_eq!(
            proxy_status(b"HTTP/1.1 200 Connection established\r\n\r\n"),
            Some(200)
        );
        assert_eq!(proxy_status(b"HTTP/1.0 407 Auth\r\n\r\n"), Some(407));
        assert_eq!(proxy_status(b"HTTP/1.1 200\r\n\r\n"), Some(200));
        assert_eq!(proxy_status(b"HTTP/2 200\r\n\r\n"), None);
        assert_eq!(proxy_status(b"SSH-2.0-OpenSSH\r\n\r\n"), None);
        assert_eq!(proxy_status(b"HTTP/1.1 20\r\n\r\n"), None);
        assert_eq!(proxy_status(b"HTTP/1.1 2000 OK\r\n\r\n"), None);
        assert_eq!(proxy_status(b""), None);
    }
}

#[cfg(test)]
#[path = "device_transport_close_tests.rs"]
mod close_tests;

#[cfg(all(test, feature = "masque"))]
#[path = "device_transport_masque_tests.rs"]
pub(crate) mod masque_tests;
