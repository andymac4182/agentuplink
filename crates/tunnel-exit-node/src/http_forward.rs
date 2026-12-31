//! Device-side `http-forward/1` exports and built-in exporter registry
//! (implementation gate 3 of docs/http-forwarding.md).
//!
//! Core handler traits, bodies, and bounded diagnostics live in
//! [`tunnel_exit_core::http_forward`] and are re-exported here for full source
//! compatibility. This module owns the concrete built-in exporter registry
//! ([`HttpHandlers`]) for fixed-destination HTTP proxies, MCP, ACP, and
//! opt-in CUA backends.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use http::Request;
use tunnel_http_bridge::{BridgeConfig, ChannelBody};

pub use tunnel_exit_core::http_forward::{
    DeviceHttpDiagnostics, DeviceHttpExchangeRecord, HttpBody, HttpExport, HttpHandler,
    HttpHandlerError, HttpHandlerFuture, MAX_DEVICE_HTTP_RECORDS, StreamBodyZstd,
};

/// Read access to the payload-free counters of registered ACP exports.
#[derive(Clone, Debug, Default)]
pub struct AcpExportDiagnostics {
    exports: BTreeMap<String, tunnel_acp_export::AcpExport>,
}

impl AcpExportDiagnostics {
    /// The counters of the export registered for `service_id`.
    #[must_use]
    pub fn get(&self, service_id: &str) -> Option<tunnel_acp_export::AcpDiagnostics> {
        self.exports
            .get(service_id)
            .map(tunnel_acp_export::AcpExport::diagnostics)
    }

    /// The child process ids of the export's live ACP connections, so a test
    /// reads the process table rather than a counter.
    #[must_use]
    pub fn child_pids(&self, service_id: &str) -> Vec<u32> {
        self.exports
            .get(service_id)
            .map(tunnel_acp_export::AcpExport::child_pids)
            .unwrap_or_default()
    }
}

/// Read access to the payload-free counters of registered MCP exports.
#[derive(Clone, Debug, Default)]
pub struct McpExportDiagnostics {
    exports: BTreeMap<String, tunnel_mcp_export::McpExport>,
}

impl McpExportDiagnostics {
    /// The counters of the export registered for `service_id`.
    #[must_use]
    pub fn get(&self, service_id: &str) -> Option<tunnel_mcp_export::ExportDiagnostics> {
        self.exports
            .get(service_id)
            .map(tunnel_mcp_export::McpExport::diagnostics)
    }

    /// Supervised session children not yet killed **and reaped**, across
    /// every registered MCP export. A child leaves this count only after its
    /// supervisor has signalled its process group and reaped its leader, so
    /// zero means the group kill has actually been sent (M6-C29).
    #[must_use]
    pub fn children_running(&self) -> u64 {
        self.exports
            .values()
            .map(|export| export.diagnostics().children_running)
            .sum()
    }
}

/// The handler registry passed to [`crate::connect_with_http_handlers`].
///
/// Deliberately **not** `Clone`. Its `Drop` ends the protocol sessions its
/// MCP exports still hold, which is a process-wide effect; a second copy
/// would end every live session as soon as the first one went away. A caller
/// that needs the registry's observations after handing it over takes
/// [`HttpHandlers::diagnostics`] or [`HttpHandlers::mcp_diagnostics_source`],
/// which are cheap read-only handles and carry no teardown.
#[derive(Debug, Default)]
pub struct HttpHandlers {
    observer: Option<crate::HttpObserver>,
    exports: BTreeMap<String, HttpExport>,
    /// Of the proxy exports, together: a device has one limit.
    connections: crate::connect::Places,
    diagnostics: OnceLock<DeviceHttpDiagnostics>,
    /// The registered MCP exports, kept only for their payload-free counters.
    mcp: BTreeMap<String, tunnel_mcp_export::McpExport>,
    /// The registered ACP exports, kept for their counters **and** for the
    /// teardown below: an ACP export owns a supervised child per live
    /// connection, so nobody may rely on its `Drop` running.
    acp: BTreeMap<String, tunnel_acp_export::AcpExport>,
    /// The registered CUA exports (M5 Lane B), kept for their counters. Each
    /// owns a supervised backend whose process group is killed when the last
    /// clone of the export is dropped.
    #[cfg(feature = "cua")]
    cua: BTreeMap<String, crate::cua_export::CuaExport>,
}

/// Why a CUA export was not registered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CuaRegistrationError(pub &'static str);

impl std::fmt::Display for CuaRegistrationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for CuaRegistrationError {}

/// Ending the registry ends the protocol sessions it served.
impl Drop for HttpHandlers {
    fn drop(&mut self) {
        for export in self.mcp.values() {
            export.shutdown();
        }
        for export in self.acp.values() {
            export.shutdown();
        }
    }
}

impl HttpHandlers {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Route the relay's `PRINCIPAL_SESSIONS_END` to the export registered for
    /// `service_id`. MCP keeps its existing synchronous behavior; CUA seals
    /// matching sessions without waiting for its owner queue. Returns the
    /// number of matching sessions newly marked ended.
    #[must_use]
    pub fn end_principal_sessions(&self, service_id: &str, binding: &str) -> u64 {
        if let Some(export) = self.mcp.get(service_id) {
            return export.end_principal_sessions(binding);
        }
        #[cfg(feature = "cua")]
        if let Some(export) = self.cua.get(service_id) {
            return export.end_principal_sessions(binding);
        }
        0
    }

    /// Attach the same observation hook available through
    /// [`crate::ClientExtensions::with_http_observer`] when using
    /// [`crate::connect_with_http_handlers`] directly.
    #[must_use]
    pub fn with_http_observer(mut self, observer: crate::HttpObserver) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Register the handler for the export whose catalog service identifier
    /// is `service_id`.
    #[must_use]
    pub fn with_export(mut self, service_id: impl Into<String>, export: HttpExport) -> Self {
        self.exports.insert(service_id.into(), export);
        self
    }

    /// Register every configured fixed-destination HTTP proxy export.
    pub fn with_proxy_exports(
        mut self,
        config: &crate::RuntimeConfig,
    ) -> Result<Self, &'static str> {
        for (service_id, export) in &config.exports {
            let Some(proxy) = &export.proxy else { continue };
            if export.kind != crate::ExportKind::HttpForward {
                return Err("a proxy table is only valid on an http-forward export");
            }
            if export.mcp.is_some()
                || export.acp.is_some()
                || export.cua.is_some()
                || export.fs.is_some()
            {
                return Err("an export carries one of a proxy, mcp, acp or cua table, never two");
            }
            let export = proxy.export_among(self.connections.clone())?;
            self.exports.insert(service_id.clone(), export);
        }
        Ok(self)
    }

    pub(crate) fn export(&self, service_id: &str) -> Option<&HttpExport> {
        self.exports.get(service_id)
    }

    /// Whether a handler is registered for `service_id`.
    #[must_use]
    pub fn contains(&self, service_id: &str) -> bool {
        self.exports.contains_key(service_id)
    }

    /// Register every `[exports.<service>.mcp]` export of a validated
    /// runtime configuration (M3-02).
    pub fn with_mcp_exports(
        mut self,
        config: &crate::RuntimeConfig,
    ) -> Result<Self, tunnel_mcp_export::McpConfigError> {
        for (service_id, export) in &config.exports {
            let Some(mcp) = &export.mcp else { continue };
            if export.kind != crate::ExportKind::HttpForward {
                return Err(tunnel_mcp_export::McpConfigError(
                    "an mcp table is only valid on an http-forward export",
                ));
            }
            let mcp_export = tunnel_mcp_export::McpExport::from_config(mcp)?;
            let profile = mcp_export.profile_policies().map_err(|_| {
                tunnel_mcp_export::McpConfigError("the pinned MCP profile tables are inconsistent")
            })?;
            self.mcp.insert(service_id.clone(), mcp_export.clone());
            let handler_export = mcp_export.clone();
            let handler = move |request: Request<ChannelBody>| -> HttpHandlerFuture {
                let export = handler_export.clone();
                Box::pin(async move { export.handle(request).await.map_err(|_| HttpHandlerError) })
            };
            self.exports.insert(
                service_id.clone(),
                HttpExport {
                    profile: Arc::new(profile),
                    config: BridgeConfig::default(),
                    handler: Arc::new(handler),
                },
            );
        }
        Ok(self)
    }

    /// Register every `[exports.<service>.acp]` export of a validated runtime
    /// configuration (M8 chunk 3, the bridge half of M8-02).
    pub fn with_acp_exports(
        mut self,
        config: &crate::RuntimeConfig,
    ) -> Result<Self, tunnel_acp_export::AcpConfigError> {
        for (service_id, export) in &config.exports {
            let Some(acp) = &export.acp else { continue };
            if export.kind != crate::ExportKind::HttpForward {
                return Err(tunnel_acp_export::AcpConfigError(
                    "an acp table is only valid on an http-forward export",
                ));
            }
            let acp_export = tunnel_acp_export::AcpExport::from_config(acp)?;
            let profile = acp_export.profile_policies().map_err(|_| {
                tunnel_acp_export::AcpConfigError("the pinned ACP profile tables are inconsistent")
            })?;
            self.acp.insert(service_id.clone(), acp_export.clone());
            let handler_export = acp_export.clone();
            let handler = move |request: Request<ChannelBody>| -> HttpHandlerFuture {
                let export = handler_export.clone();
                Box::pin(async move { export.handle(request).await.map_err(|_| HttpHandlerError) })
            };
            self.exports.insert(
                service_id.clone(),
                HttpExport {
                    profile: Arc::new(profile),
                    config: BridgeConfig::default(),
                    handler: Arc::new(handler),
                },
            );
        }
        Ok(self)
    }

    /// Register every `[exports.<service>.cua]` export of a validated runtime
    /// configuration (M5 Lane B).
    pub fn with_cua_exports(
        mut self,
        config: &crate::RuntimeConfig,
        opted_in: bool,
    ) -> Result<Self, CuaRegistrationError> {
        for (service_id, export) in &config.exports {
            let Some(cua) = &export.cua else { continue };
            if export.kind != crate::ExportKind::HttpForward {
                return Err(CuaRegistrationError(
                    "a cua table is only valid on an http-forward export",
                ));
            }
            #[cfg(not(feature = "cua"))]
            {
                let _ = (cua, service_id, opted_in, &mut self);
                return Err(CuaRegistrationError(
                    "this tunnel-exit-node was built without the `cua` feature, so it cannot serve a cua export",
                ));
            }
            #[cfg(feature = "cua")]
            {
                if !opted_in {
                    return Err(CuaRegistrationError(
                        "a cua export drives a real pointer and keyboard; set AGENT_TUNNEL_CUA_LANE_B=1, and only on a dedicated disposable machine",
                    ));
                }
                let cua_export = crate::cua_export::CuaExport::from_settings(cua)
                    .map_err(|error| CuaRegistrationError(error.0))?;
                let profile = cua_export
                    .profile_policies()
                    .map_err(|error| CuaRegistrationError(error.0))?;
                self.cua.insert(service_id.clone(), cua_export.clone());
                let handler = move |request: Request<ChannelBody>| -> HttpHandlerFuture {
                    let export = cua_export.clone();
                    Box::pin(async move { Ok(export.handle(request).await) })
                };
                self.exports.insert(
                    service_id.clone(),
                    HttpExport {
                        profile: Arc::new(profile),
                        config: BridgeConfig::default(),
                        handler: Arc::new(handler),
                    },
                );
            }
        }
        Ok(self)
    }

    /// A shareable view of every registered ACP export's payload-free
    /// counters. It stays valid after the handlers move into
    /// [`crate::connect_with_http_handlers`].
    #[must_use]
    pub fn acp_diagnostics_source(&self) -> AcpExportDiagnostics {
        AcpExportDiagnostics {
            exports: self.acp.clone(),
        }
    }

    /// A shareable view of every registered MCP export's payload-free
    /// counters. It stays valid after the handlers move into
    /// [`crate::connect_with_http_handlers`].
    #[must_use]
    pub fn mcp_diagnostics_source(&self) -> McpExportDiagnostics {
        McpExportDiagnostics {
            exports: self.mcp.clone(),
        }
    }

    /// The bounded device-side exchange records. Obtain a handle before
    /// passing the handlers to the SDK to retain this history.
    #[must_use]
    pub fn diagnostics(&self) -> DeviceHttpDiagnostics {
        self.diagnostics
            .get_or_init(DeviceHttpDiagnostics::default)
            .clone()
    }
}

impl tunnel_exit_core::ServiceRegistry for HttpHandlers {
    fn http_observer(&self) -> Option<&crate::HttpObserver> {
        self.observer.as_ref()
    }

    fn http_export(&self, service_id: &str) -> Option<HttpExport> {
        self.exports.get(service_id).cloned()
    }

    fn end_principal_sessions(&self, service_id: &str, binding: &str) -> u64 {
        HttpHandlers::end_principal_sessions(self, service_id, binding)
    }

    fn diagnostics(&self) -> DeviceHttpDiagnostics {
        HttpHandlers::diagnostics(self)
    }
}

/// Combines caller-supplied [`HttpHandlers`] with any filesystem stream
/// exporters configured in [`crate::RuntimeConfig`], keeping `HttpHandlers` as
/// the single teardown owner when the session actor drops this value.
#[derive(Debug)]
pub(crate) struct SessionServiceRegistry {
    http: HttpHandlers,
    streams: BTreeMap<String, Arc<dyn tunnel_exit_core::StreamExporter>>,
}

impl SessionServiceRegistry {
    pub(crate) fn from_config(config: &crate::RuntimeConfig, http: HttpHandlers) -> Self {
        let mut streams: BTreeMap<String, Arc<dyn tunnel_exit_core::StreamExporter>> =
            BTreeMap::new();
        for (service_id, export) in &config.exports {
            if export.kind == crate::ExportKind::Fs
                && let Some(settings) = &export.fs
            {
                streams.insert(
                    service_id.clone(),
                    Arc::new(crate::fs_export::FsStreamExporter::from_settings(settings)),
                );
            }
        }
        Self { http, streams }
    }
}

impl tunnel_exit_core::ServiceRegistry for SessionServiceRegistry {
    fn http_observer(&self) -> Option<&crate::HttpObserver> {
        self.http.observer.as_ref()
    }

    fn http_export(&self, service_id: &str) -> Option<HttpExport> {
        self.http.export(service_id).cloned()
    }

    fn stream_exporter(
        &self,
        service_id: &str,
        operation: &str,
    ) -> Option<Arc<dyn tunnel_exit_core::StreamExporter>> {
        self.streams
            .get(service_id)
            .filter(|exporter| exporter.operation() == operation)
            .cloned()
    }

    fn end_principal_sessions(&self, service_id: &str, binding: &str) -> u64 {
        self.http.end_principal_sessions(service_id, binding)
    }

    fn diagnostics(&self) -> DeviceHttpDiagnostics {
        self.http.diagnostics()
    }

    fn exchange_diagnostics(&self) -> Option<DeviceHttpDiagnostics> {
        // This private registry exclusively owns the non-cloneable handlers.
        // Only a handle taken before handoff could ever read the history.
        self.http.diagnostics.get().cloned()
    }

    fn may_record_http_exchanges(&self) -> bool {
        self.http.diagnostics.get().is_some()
    }
}

#[cfg(test)]
mod proxy_registration_tests {
    use super::HttpHandlers;
    use crate::config::ExportConfig;

    #[cfg(feature = "cua")]
    fn cua_settings(
        workspace: &std::path::Path,
        backend: &tunnel_cua_fixture::FixtureBackend,
    ) -> crate::config::CuaExportSettings {
        let address_file = workspace.join("backend.address");
        crate::config::CuaExportSettings {
            profile: crate::config::CUA_PROFILE_ID.to_owned(),
            target: None,
            point_width: None,
            point_height: None,
            operations: vec!["describe".to_owned()],
            backend: crate::config::CuaBackendSettings {
                command: std::path::PathBuf::from("/bin/sh"),
                args: vec![
                    "-c".to_owned(),
                    "printf %s \"$0\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\" && exec cat >/dev/null"
                        .to_owned(),
                    backend.address().to_string(),
                    address_file.display().to_string(),
                ],
                workspace: workspace.to_path_buf(),
                address_file,
                inherit_env: Vec::new(),
                env: [("PATH".to_owned(), "/usr/bin:/bin".to_owned())].into(),
                startup_seconds: Some(10),
            },
        }
    }

    #[cfg(feature = "cua")]
    async fn open_cua(export: &crate::cua_export::CuaExport, binding: &str) -> serde_json::Value {
        use http_body_util::BodyExt;

        let request = http::Request::post("/computer")
            .header("content-type", "application/json")
            .header(tunnel_cua::headers::TUNNEL_PRINCIPAL_BINDING, binding)
            .body(tunnel_http_bridge::ChannelBody::full(
                bytes::Bytes::from_static(
                    br#"{"version":"computer.v1","operation":"describe","params":{}}"#,
                ),
            ))
            .expect("CUA request");
        let response = export.handle(request).await;
        assert_eq!(response.status(), http::StatusCode::OK);
        let body = response
            .into_body()
            .collect()
            .await
            .expect("CUA response body")
            .to_bytes();
        serde_json::from_slice(&body).expect("CUA response JSON")
    }

    #[test]
    fn only_the_exclusive_session_can_skip_unobserved_exchange_history() {
        use super::SessionServiceRegistry;
        use tunnel_exit_core::ServiceRegistry;

        let registry = |http| SessionServiceRegistry {
            http,
            streams: Default::default(),
        };
        let silent = registry(HttpHandlers::new());
        assert!(!silent.may_record_http_exchanges());
        assert!(silent.exchange_diagnostics().is_none());
        assert!(silent.http.diagnostics.get().is_none());

        let handlers = HttpHandlers::new();
        let observer = handlers.diagnostics();
        let observed = registry(handlers);
        assert!(observed.may_record_http_exchanges());
        assert!(observed.exchange_diagnostics().is_some());
        assert!(observer.snapshot().is_empty());
        // A directly used public registry keeps its historical behaviour.
        let public = HttpHandlers::new();
        assert!(public.may_record_http_exchanges());
        assert!(public.exchange_diagnostics().is_some());
    }

    #[test]
    fn registers_a_configured_http_proxy_export() {
        let mut config = crate::RuntimeConfig::default();
        config.exports.insert(
            "44444444-4444-4444-8444-444444444444".to_owned(),
            ExportConfig {
                kind: crate::ExportKind::HttpForward,
                device_canary: None,
                mcp: None,
                acp: None,
                fs: None,
                cua: None,
                proxy: Some(crate::HttpProxyConfig {
                    upstream: "https://api.example.com".to_owned(),
                    ..Default::default()
                }),
            },
        );
        let handlers = HttpHandlers::new()
            .with_proxy_exports(&config)
            .expect("proxy export registration");
        assert!(handlers.contains("44444444-4444-4444-8444-444444444444"));
    }

    /// However many of its services connect, a device opens no more than one
    /// device may, and a place is free again once its connection has ended.
    #[tokio::test]
    async fn the_proxy_exports_of_a_device_share_its_connections() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("address").port();
        let mut config = crate::RuntimeConfig::default();
        let services = ["connects", "connects-too", "serves-as-well"];
        for (service, upstream) in services.iter().zip(["", "", "http://127.0.0.1:9"]) {
            let proxy = crate::HttpProxyConfig {
                upstream: upstream.to_owned(),
                connect_allow: vec![format!("tcp:{port}")],
                options: tunnel_http_forward::proxy::Options {
                    connect: true,
                    ..Default::default()
                },
                ..Default::default()
            };
            config.exports.insert(
                (*service).to_owned(),
                ExportConfig {
                    kind: crate::ExportKind::HttpForward,
                    device_canary: None,
                    mcp: None,
                    acp: None,
                    fs: None,
                    cua: None,
                    proxy: Some(proxy),
                },
            );
        }
        let handlers = HttpHandlers::new()
            .with_proxy_exports(&config)
            .expect("proxy exports");
        let open = async |service: &str| {
            let request =
                http::Request::connect(format!("/.well-known/masque/tcp/127.0.0.1/{port}/"))
                    .body(tunnel_http_bridge::ChannelBody::full(bytes::Bytes::new()))
                    .expect("request");
            let export = handlers.export(service).expect("export");
            export.handler.call(request).await.expect("an answer")
        };
        let mut connections = Vec::new();
        for service in services.iter().cycle().take(40) {
            let opened = open(service).await;
            assert_eq!(opened.status(), http::StatusCode::OK);
            connections.push(opened);
        }
        for service in services {
            let refused = open(service).await;
            assert_eq!(refused.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        }
        connections.pop();
        let freed = async {
            while open(services[1]).await.status() != http::StatusCode::OK {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), freed)
            .await
            .expect("a place is free again");
    }

    #[test]
    fn refuses_a_proxy_table_on_a_non_http_export() {
        let mut config = crate::RuntimeConfig::default();
        config.exports.insert(
            "echo-proxy".to_owned(),
            ExportConfig {
                kind: crate::ExportKind::Echo,
                device_canary: Some("fixture".to_owned()),
                mcp: None,
                acp: None,
                fs: None,
                cua: None,
                proxy: Some(crate::HttpProxyConfig {
                    upstream: "https://api.example.com".to_owned(),
                    ..Default::default()
                }),
            },
        );
        let error = HttpHandlers::new()
            .with_proxy_exports(&config)
            .expect_err("proxy table on echo export");
        assert!(error.contains("only valid on an http-forward export"));
    }

    #[cfg(feature = "cua")]
    #[tokio::test]
    async fn principal_sessions_end_routes_only_to_the_matching_cua_service() {
        let backend = tunnel_cua_fixture::FixtureBackend::start()
            .await
            .expect("fixture");
        let first_workspace = tempfile::tempdir().expect("first workspace");
        let second_workspace = tempfile::tempdir().expect("second workspace");
        let mut config = crate::RuntimeConfig::default();
        for (service, workspace) in [
            ("service-a", first_workspace.path()),
            ("service-b", second_workspace.path()),
        ] {
            config.exports.insert(
                service.to_owned(),
                ExportConfig {
                    kind: crate::ExportKind::HttpForward,
                    device_canary: None,
                    mcp: None,
                    acp: None,
                    fs: None,
                    cua: Some(cua_settings(workspace, &backend)),
                    proxy: None,
                },
            );
        }
        let handlers = HttpHandlers::new()
            .with_cua_exports(&config, true)
            .expect("CUA export registration");
        let service_a = handlers.cua.get("service-a").expect("service A").clone();
        let service_b = handlers.cua.get("service-b").expect("service B").clone();

        for answer in [
            open_cua(&service_a, "agent-a").await,
            open_cua(&service_a, "agent-b").await,
            open_cua(&service_b, "agent-a").await,
        ] {
            assert_eq!(answer["outcome"], "answered_locally", "{answer}");
        }

        assert_eq!(
            handlers.end_principal_sessions("missing-service", "agent-a"),
            0
        );
        assert_eq!(handlers.end_principal_sessions("service-a", "agent-a"), 1);
        assert_eq!(handlers.end_principal_sessions("service-a", "agent-a"), 0);

        let sibling = open_cua(&service_a, "agent-b").await;
        assert_eq!(sibling["outcome"], "answered_locally", "{sibling}");
        let other_service = open_cua(&service_b, "agent-a").await;
        assert_eq!(
            other_service["outcome"], "answered_locally",
            "{other_service}"
        );

        assert_eq!(handlers.end_principal_sessions("service-a", "agent-b"), 1);
        assert_eq!(handlers.end_principal_sessions("service-b", "agent-a"), 1);

        service_a.shutdown().await;
        service_b.shutdown().await;
        backend.stop();
    }
}
