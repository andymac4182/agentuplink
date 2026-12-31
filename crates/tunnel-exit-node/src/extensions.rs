//! Host configuration kept outside the serializable exit profile.

use std::{collections::BTreeMap, fmt, sync::Arc};

use crate::{
    ClientError, ConnectConfig, ConnectionTransport, DeviceAuth, GatewayCredentialCallback,
    GatewayHandshakeRole, LocalExportKind, ViewerTlsIdentity, ViewerTlsIdentityProvider,
    credentials::PinnedCredentials,
    http_forward::{HttpExport, HttpHandlers},
};
use url::Url;

/// Host callback that returns a validated device credential snapshot for one
/// supervised session attempt. The snapshot remains pinned through every
/// control, data and replacement proof in that session.
pub type DeviceCredentialProvider = Arc<dyn Fn() -> Option<PinnedCredentials> + Send + Sync>;

/// Optional host integrations for a single connection or a supervised client.
///
/// A default value preserves the file-based client. None of these callbacks
/// are serialized. Keep them bounded and nonblocking. Refresh credentials
/// asynchronously outside a callback if necessary. A device credential
/// provider is called once for each new supervised attempt; its snapshot is
/// kept for the whole session. A viewer identity provider is called for each
/// exact-origin WebSocket handshake, including replacement data sockets.
///
/// ```no_run
/// use tunnel_exit_node::{ClientExtensions, GatewayCredentialCallback, ViewerTlsIdentity};
/// use tunnel_exit_node::supervisor::{
///     run_with_extensions, Observer, StopSource, SupervisorError, SupervisorOptions,
/// };
///
/// async fn run_client(
///     options: SupervisorOptions,
///     viewer: ViewerTlsIdentity,
///     gateway: GatewayCredentialCallback,
///     stop: &mut impl StopSource,
///     observer: &mut impl Observer,
/// ) -> Result<(), SupervisorError> {
///     let extensions = ClientExtensions::default()
///         .with_viewer_identity(viewer)
///         .with_gateway_credential_callback(gateway);
///     run_with_extensions(options, extensions, stop, observer).await
/// }
/// ```
#[derive(Clone, Default)]
pub struct ClientExtensions {
    pub(crate) gateway: Option<GatewayCredentialCallback>,
    pub(crate) gateway_provider: Option<Arc<dyn crate::GatewayCredentialProvider>>,
    pub(crate) viewer: Option<ViewerTlsIdentity>,
    pub(crate) viewer_provider: Option<ViewerTlsIdentityProvider>,
    pub(crate) device_credentials: Option<DeviceCredentialProvider>,
    http_observer: Option<crate::HttpObserver>,
    exports: BTreeMap<String, Arc<dyn Fn() -> Option<HttpExport> + Send + Sync>>,
}

impl fmt::Debug for ClientExtensions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientExtensions")
            .field(
                "gateway",
                &(self.gateway.is_some() || self.gateway_provider.is_some()),
            )
            .field("viewer", &self.viewer.is_some())
            .field("viewer_provider", &self.viewer_provider.is_some())
            .field("device_credentials", &self.device_credentials.is_some())
            .field("http_observer", &self.http_observer.is_some())
            .field("export_count", &self.exports.len())
            .finish()
    }
}

impl ClientExtensions {
    /// Supply the viewer's TLS client configuration in memory. The host is
    /// responsible for server trust and client authentication in this config.
    /// Requires WebSocket key proof and excludes file-based viewer credentials.
    #[must_use]
    pub fn with_viewer_identity(mut self, identity: ViewerTlsIdentity) -> Self {
        self.viewer = Some(identity);
        self
    }

    /// Supply a fresh viewer TLS identity for each exact-origin WebSocket
    /// handshake, including data socket replacements. Returning `None`
    /// refuses that handshake. The callback is synchronous and must return
    /// promptly; perform network refreshes before entering the callback.
    #[must_use]
    pub fn with_viewer_identity_provider(
        mut self,
        provider: impl Fn(&Url, GatewayHandshakeRole) -> Option<ViewerTlsIdentity>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.viewer_provider = Some(Arc::new(provider));
        self
    }

    /// Supply one pinned device credential snapshot for each fresh session
    /// attempt. A missing snapshot is treated as a retryable, redacted
    /// provider failure; retries remain subject to the supervisor's normal
    /// backoff and attempt budget.
    #[must_use]
    pub fn with_device_credential_provider(
        mut self,
        provider: impl Fn() -> Option<PinnedCredentials> + Send + Sync + 'static,
    ) -> Self {
        self.device_credentials = Some(Arc::new(provider));
        self
    }

    /// Ask the host for a dedicated header at each control, data and
    /// replacement WebSocket handshake with the configured gateway.
    #[must_use]
    pub fn with_gateway_credential_callback(mut self, callback: GatewayCredentialCallback) -> Self {
        self.gateway = Some(callback);
        self
    }

    /// Observe HTTP exchanges across reconnects, including built-in handlers.
    /// The optional operation UUID links relay and exit traces. Never accept
    /// public request headers as an authenticated parent or label metrics with
    /// identifiers. Return promptly from the factory and completion callbacks.
    #[must_use]
    pub fn with_http_observer(
        mut self,
        start: impl Fn(Option<uuid::Uuid>) -> Box<dyn crate::HttpObservation> + Send + Sync + 'static,
    ) -> Self {
        self.http_observer = Some(crate::HttpObserver::new(start));
        self
    }

    /// Supply a time-bounded credential on each handshake with the configured
    /// gateway. Use one callback or a file-based broker per client.
    #[must_use]
    pub fn with_gateway_credential_provider(
        mut self,
        provider: Arc<dyn crate::GatewayCredentialProvider>,
    ) -> Self {
        self.gateway_provider = Some(provider);
        self
    }

    /// Supply a fresh handler at each connection attempt for a declared
    /// HTTP export without a built-in handler. Returning None stops setup.
    /// The host cannot replace a built-in export or introduce a service
    /// absent from the profile.
    pub fn with_http_export(
        mut self,
        service: impl Into<String>,
        make: impl Fn() -> Option<HttpExport> + Send + Sync + 'static,
    ) -> Result<Self, ClientError> {
        let service = service.into();
        if service.is_empty() || self.exports.contains_key(&service) {
            return Err(ClientError::Invalid(
                "expected a unique HTTP service identifier",
            ));
        }
        self.exports.insert(service, Arc::new(make));
        Ok(self)
    }

    pub(crate) fn validate(&self, config: &ConnectConfig) -> Result<(), ClientError> {
        let connection = &config.connection;
        let has_host_gateway = self.gateway.is_some() || self.gateway_provider.is_some();
        if (self.gateway.is_some() && self.gateway_provider.is_some())
            || (has_host_gateway && config.gateway_credential_file.is_some())
        {
            return Err(ClientError::Config(crate::RuntimeConfigError::Invalid(
                "configure one gateway credential source: callback or gateway_credential_file",
            )));
        }
        if (has_host_gateway || self.viewer.is_some() || self.viewer_provider.is_some())
            && connection.transport != ConnectionTransport::WebSocket
        {
            return Err(ClientError::Invalid(
                "gateway extensions require WebSocket transport",
            ));
        }
        if self.viewer_provider.is_some() && self.viewer.is_some() {
            return Err(ClientError::Invalid(
                "static and dynamic viewer TLS identities cannot be combined",
            ));
        }
        if (self.viewer.is_some() || self.viewer_provider.is_some())
            && (connection.device_auth != DeviceAuth::KeyProof
                || config.viewer_mtls.is_some()
                || connection.tls_client_certificate.is_some()
                || connection.tls_client_key.is_some())
        {
            return Err(ClientError::Invalid(
                "viewer TLS extensions require key proof without viewer credential files",
            ));
        }
        if self.device_credentials.is_some()
            && (config.viewer_mtls.is_some()
                || connection.tls_client_certificate.is_some()
                || connection.tls_client_key.is_some())
        {
            return Err(ClientError::Invalid(
                "use a host viewer identity when rotating device credentials",
            ));
        }
        if self.device_credentials.is_some()
            && (connection.device_auth != DeviceAuth::KeyProof
                || connection.transport != ConnectionTransport::WebSocket)
        {
            return Err(ClientError::Invalid(
                "a device credential provider requires key-proof authentication over WebSocket",
            ));
        }
        for id in self.exports.keys() {
            let Some(export) = config.exports.get(id) else {
                return Err(ClientError::Invalid(
                    "host HTTP export is absent from the client profile",
                ));
            };
            if export.kind != LocalExportKind::HttpForward
                || export.proxy.is_some()
                || export.mcp.is_some()
                || export.acp.is_some()
                || export.cua.is_some()
                || export.fs.is_some()
            {
                return Err(ClientError::Invalid(
                    "host HTTP export conflicts with a configured handler",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn without_device_credential_provider(&self) -> Self {
        let mut extensions = self.clone();
        extensions.device_credentials = None;
        extensions
    }

    pub(crate) fn handlers(&self, mut handlers: HttpHandlers) -> Result<HttpHandlers, ClientError> {
        if let Some(observer) = &self.http_observer {
            handlers = handlers.with_http_observer(observer.clone());
        }
        for (id, make) in &self.exports {
            if handlers.contains(id) {
                return Err(ClientError::Invalid("duplicate host HTTP handler"));
            }
            let export = make().ok_or(ClientError::Invalid("host HTTP handler unavailable"))?;
            handlers = handlers.with_export(id, export);
        }
        Ok(handlers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_proof_config() -> ConnectConfig {
        let mut config = ConnectConfig::default();
        config.connection.device_auth = DeviceAuth::KeyProof;
        config
    }

    #[test]
    fn dynamic_device_credentials_require_key_proof() {
        let extensions = ClientExtensions::default().with_device_credential_provider(|| None);
        let error = extensions
            .validate(&ConnectConfig::default())
            .expect_err("device provider must not override mTLS identity");
        assert!(matches!(error, ClientError::Invalid(_)));
        extensions
            .validate(&key_proof_config())
            .expect("provider is valid for key proof");
    }

    #[test]
    fn dynamic_viewer_identity_rejects_static_or_file_identity_sources() {
        let config = key_proof_config();
        let identity = ViewerTlsIdentity::new(Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
        ));
        let static_and_dynamic = ClientExtensions::default()
            .with_viewer_identity(identity)
            .with_viewer_identity_provider(|_, _| None);
        assert!(static_and_dynamic.validate(&config).is_err());

        let dynamic = ClientExtensions::default().with_viewer_identity_provider(|_, _| None);
        assert!(dynamic.validate(&ConnectConfig::default()).is_err());
        let mut file_config = config;
        file_config.connection.tls_client_certificate = Some("viewer.pem".into());
        file_config.connection.tls_client_key = Some("viewer-key.pem".into());
        assert!(dynamic.validate(&file_config).is_err());
    }
}
