use super::*;

/// One `http-forward/1` application profile a relay can serve: the
/// profile's policies and the bridge limits.
#[derive(Clone)]
pub struct HttpForwardExport {
    pub profile: Arc<Profile>,
    pub config: BridgeConfig,
    /// Set only when selected from [`HttpForwardExports`] that carry a
    /// fixture interposer.
    pub(super) interposer: Option<Arc<dyn HttpRelayInterposer>>,
    /// The service opted in to compressed bodies. Only
    /// [`HttpForwardExports::select`] sets it, for `http-proxy-v1`.
    pub(super) body_zstd: bool,
}

impl HttpForwardExport {
    #[must_use]
    pub fn new(profile: Arc<Profile>, config: BridgeConfig) -> Self {
        Self {
            profile,
            config,
            interposer: None,
            body_zstd: false,
        }
    }

    /// Whether a fixture interposer is attached (test evidence only).
    #[must_use]
    pub fn has_interposer(&self) -> bool {
        self.interposer.is_some()
    }
}

impl core::fmt::Debug for HttpForwardExport {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("HttpForwardExport")
            .field("config", &self.config)
            .field("interposer", &self.interposer.is_some())
            .field("body_zstd", &self.body_zstd)
            .finish_non_exhaustive()
    }
}

/// The catalog service capability naming a service's `http-forward/1`
/// profile: `{"http_forward_profile": "mcp-2026-07-28"}`.  The capability is
/// part of the Redis service record, written by the operator's catalog
/// provisioning, never by a consumer.
pub const HTTP_FORWARD_PROFILE_CAPABILITY: &str = "http_forward_profile";

/// The longest profile identifier.
pub const MAX_PROFILE_ID_LEN: usize = 64;

/// The profiles a relay serves, keyed by profile identifier (gate 5).
///
/// Every public request and every owner-side peer stream selects its profile
/// from the resolved catalog service record's
/// [`HTTP_FORWARD_PROFILE_CAPABILITY`].  A service without the capability,
/// or naming a profile this relay does not serve, is refused as not found
/// before its head is normalized, a route is resolved or any stream opens.
#[derive(Clone, Default)]
pub struct HttpForwardExports {
    exports: std::collections::BTreeMap<String, HttpForwardExport>,
    embedded_http_mounts: Vec<EmbeddedHttpMount>,
    pub(super) interposer: Option<Arc<dyn HttpRelayInterposer>>,
    /// M3-11: the public origin protected-resource identifiers are built
    /// from.  Absent, a request's own authority is used.
    public_url: Option<String>,
    /// E1-12: the path prefix an embedding host mounts the relay under.  The
    /// router sees paths with it stripped; resource identifiers need it back.
    mount_prefix: Option<String>,
}

impl core::fmt::Debug for HttpForwardExports {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("HttpForwardExports")
            .field("profiles", &self.exports.keys().collect::<Vec<_>>())
            .field(
                "embedded_http_mounts",
                &self
                    .embedded_http_mounts
                    .iter()
                    .map(EmbeddedHttpMount::path)
                    .collect::<Vec<_>>(),
            )
            .field("interposer", &self.interposer.is_some())
            .field("public_url", &self.public_url)
            .field("mount_prefix", &self.mount_prefix)
            .finish()
    }
}

impl HttpForwardExports {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The HTTP proxy with its usual limits, as a relay's configuration file
    /// builds it from `profiles = ["http-proxy-v1"]`.
    #[cfg(test)]
    pub(crate) fn proxy_for_tests(deadline_seconds: u64) -> Self {
        let policies = proxy::policies(proxy::DEFAULT_REQUEST_BYTES, proxy::DEFAULT_RESPONSE_BYTES)
            .expect("the proxy's usual limits");
        let bridge = tunnel_http_bridge::BridgeConfig::default()
            .with_deadline(Duration::from_secs(deadline_seconds))
            .expect("a bounded deadline");
        Self::new()
            .with_profile(
                proxy::PROFILE_ID,
                HttpForwardExport::new(Arc::new(policies), bridge),
            )
            .expect("the proxy profile")
    }

    /// Build protected-resource identifiers (task row M3-11) from `url`, an
    /// `https://host[:port]` origin, instead of each request's authority.
    ///
    /// # Errors
    /// Anything but a bare HTTPS origin.
    pub fn with_public_url(mut self, url: &str) -> Result<Self, &'static str> {
        self.public_url = Some(authorization::validate_public_url(url)?);
        Ok(self)
    }

    /// Opt in to a disjoint set of literal fixed-target HTTP mounts for an
    /// embedded relay. Every mount has its own OIDC verifier and fixed device
    /// and service identifiers. This option is accepted only for embedded
    /// relays and only when `http-proxy-v1` is the sole served profile.
    ///
    /// # Errors
    /// The mount set is empty, overlaps a reserved relay path, overlaps
    /// another mount, or was already configured.
    pub fn with_embedded_http_mounts(
        mut self,
        mounts: Vec<EmbeddedHttpMount>,
    ) -> Result<Self, &'static str> {
        if !self.embedded_http_mounts.is_empty() {
            return Err("embedded HTTP mounts are already configured");
        }
        crate::http::embedded_mount::validate_mounts(&mounts)?;
        self.embedded_http_mounts = mounts;
        Ok(self)
    }

    /// The fixed-target mounts configured for an embedded relay.
    #[must_use]
    pub fn embedded_http_mounts(&self) -> &[EmbeddedHttpMount] {
        &self.embedded_http_mounts
    }

    /// The configured public origin, if any.
    #[must_use]
    pub fn public_url(&self) -> Option<&str> {
        self.public_url.as_deref()
    }

    /// Name resources under `prefix`, the validated path prefix an embedded
    /// relay is mounted under (task row E1-12).
    pub(crate) fn with_mount_prefix(mut self, prefix: &str) -> Self {
        self.mount_prefix = Some(prefix.to_owned());
        self
    }

    /// The path prefix resource identifiers carry; empty at the root.
    pub(crate) fn mount_prefix(&self) -> &str {
        self.mount_prefix.as_deref().unwrap_or("")
    }

    /// Serve `export` for services whose capability names `id`.
    ///
    /// # Errors
    /// An identifier that is empty, longer than [`MAX_PROFILE_ID_LEN`], not
    /// lowercase ASCII letters, digits, `-`, `.` or `_`, or already present.
    pub fn with_profile(
        mut self,
        id: impl Into<String>,
        export: HttpForwardExport,
    ) -> Result<Self, &'static str> {
        let id = id.into();
        if id.is_empty()
            || id.len() > MAX_PROFILE_ID_LEN
            || !id.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'-' | b'.' | b'_')
            })
        {
            return Err(
                "http-forward profile identifiers are 1..=64 lowercase letters, digits, '-', '.' or '_'",
            );
        }
        if self.exports.contains_key(&id) {
            return Err("an http-forward profile is configured twice");
        }
        self.exports.insert(id, export);
        Ok(self)
    }

    /// Attach a fixture interposer to the owner relay of every profile.
    /// Test infrastructure only: no implementation exists in this crate and
    /// the `serve` binary never calls this.
    #[doc(hidden)]
    #[must_use]
    pub fn with_fixture_interposer(mut self, interposer: Arc<dyn HttpRelayInterposer>) -> Self {
        self.interposer = Some(interposer);
        self
    }

    /// Whether any profile is served.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.exports.is_empty()
    }

    /// The served profile identifiers.
    pub fn profile_ids(&self) -> impl Iterator<Item = &str> {
        self.exports.keys().map(String::as_str)
    }

    /// Whether a fixture interposer is attached.
    #[must_use]
    pub fn has_fixture_interposer(&self) -> bool {
        self.interposer.is_some()
    }

    /// The export for connections, if a service record allows them.  It takes
    /// a CONNECT and nothing else, so what was checked for one never lets an
    /// HTTP request through.
    #[must_use]
    pub fn select_connect(&self, capabilities: &serde_json::Value) -> Option<HttpForwardExport> {
        let export = self
            .select(capabilities)
            .filter(|_| connects(capabilities))?;
        let config = tunnel_http_bridge::websocket::bridge_config(export.config).ok()?;
        Some(HttpForwardExport {
            profile: Arc::new(proxy::connect_policies().ok()?),
            config,
            interposer: export.interposer,
            body_zstd: false,
        })
    }

    /// The export selected by a service record's capabilities, for HTTP
    /// requests.
    #[must_use]
    pub fn select(&self, capabilities: &serde_json::Value) -> Option<HttpForwardExport> {
        let id = capabilities
            .get(HTTP_FORWARD_PROFILE_CAPABILITY)?
            .as_str()?;
        let mut export = self.exports.get(id)?.clone();
        // A remote owner repeats this selection against its own catalog
        // before decoding the peer's request. Never widen the shared profile.
        if id == tunnel_http_forward::proxy::PROFILE_ID {
            if let Some(options) =
                capabilities.get(crate::service_capabilities::PROXY_OPTIONS_CAPABILITY)
            {
                // The record is the operator's, and is refused whole when this
                // relay does not know all of it.
                let mut options: proxy::Options = serde::Deserialize::deserialize(options).ok()?;
                // That takes another grant: see `select_connect`.
                options.connect = false;
                options.validate().ok()?;
                options.widen(Arc::make_mut(&mut export.profile)).ok()?;
                if options.pass_through {
                    export.config =
                        tunnel_http_bridge::websocket::bridge_config(export.config).ok()?;
                }
                if let Some(seconds) = options.timeout_seconds {
                    let deadline = Duration::from_secs(seconds.into());
                    export.config = export.config.with_deadline(deadline).ok()?;
                }
            }
            if forwards_workload(capabilities) {
                proxy::allow_workload_authorization(
                    &mut Arc::make_mut(&mut export.profile).request,
                )
                .ok()?;
            }
        }
        // No other profile can turn this on, whatever its record says: T3
        // Connect bodies, for one, carry whole requests with credentials.
        export.body_zstd = id == tunnel_http_forward::proxy::PROFILE_ID
            && crate::service_capabilities::allows_body_zstd(capabilities);
        export.interposer = self.interposer.clone();
        Some(export)
    }
}
