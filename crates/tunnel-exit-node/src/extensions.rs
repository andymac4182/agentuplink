//! Host configuration kept outside the serializable exit profile.

use std::{collections::BTreeMap, fmt, sync::Arc};

use crate::{
    ClientError, ConnectConfig, ConnectionTransport, DeviceAuth, GatewayCredentialCallback,
    LocalExportKind, ViewerTlsIdentity,
    http_forward::{HttpExport, HttpHandlers},
};

/// Optional host integrations for a single connection or a supervised client.
///
/// A default value preserves the file-based client. None of these callbacks
/// are serialized. Keep them bounded and nonblocking. Refresh credentials
/// asynchronously outside the callback if necessary.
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
        if (has_host_gateway || self.viewer.is_some())
            && connection.transport != ConnectionTransport::WebSocket
        {
            return Err(ClientError::Invalid(
                "gateway extensions require WebSocket transport",
            ));
        }
        if self.viewer.is_some()
            && (connection.device_auth != DeviceAuth::KeyProof
                || config.viewer_mtls.is_some()
                || connection.tls_client_certificate.is_some()
                || connection.tls_client_key.is_some())
        {
            return Err(ClientError::Invalid(
                "in-memory viewer TLS requires key proof without viewer credential files",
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
