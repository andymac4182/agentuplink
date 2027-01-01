use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

mod descriptors;

use serde::Deserialize;
use tokio::net::TcpListener;
use tunnel_catalog::{
    RedisCatalog, RedisClusterConfig, RedisClusterNamespaceConfig, validate_redis_namespace,
};
use tunnel_core::{ConfigError as CoreConfigError, RotationConfig};
use tunnel_protocol::{
    HttpWindow,
    congestion::{MasqueCongestion, TcpCongestion},
};
use tunnel_relay_engine::{
    ClusterConfig, DEFAULT_HTTP_WIDE_CREDIT_MIB, DEFAULT_MAX_PENDING_OPERATIONS_PER_OWNER,
    ExitGroups, HttpOpenProfile, HttpProxyMount, OptionsError, RelayLimits, RelayOptions,
    composition::{
        DEFAULT_HTTP_BODY_ZSTD_MAX_BUSY_PERCENT, DEFAULT_HTTP_BODY_ZSTD_MIN_RTT,
        DEFAULT_MAX_WAITING_CALLS, PublicListeners, embedded_drop_request_headers_refusal,
        embedded_path_prefix_is_valid, scheduled_rotations_preparing,
    },
};
use tunnel_tcp_start::{Mode, TcpStart};
use tunnel_transport::{PeerCarrier, PeerTunnelConnector};

use crate::redis_connection::RedisTlsMaterialPaths;

/// Optional operator-controlled recovery inputs.
///
/// Recovery deliberately has its own control-file paths and may select a
/// separately provisioned Redis TLS profile.  The authority identity and
/// candidate incarnation default to the checked serving configuration; an
/// explicit recovery override is available for an operator preparing a
/// replacement incarnation without changing the ordinary `serve` profile.
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RecoveryConfig {
    /// For a single relay with a Redis Cluster partition, the independent
    /// deployment identity used by the recovery approver. Peer clusters use
    /// their existing `cluster.deployment_id` instead.
    #[serde(default)]
    pub deployment_id: Option<String>,
    /// Durable approval-version fence used only by `recovery-initialize` and
    /// `recover`.
    pub fence_path: PathBuf,
    /// Owner-provisioned public recovery-key document.
    pub trusted_keys_path: PathBuf,
    /// Optional recovery-only Redis authority URL.  When absent, the checked
    /// top-level `redis_url` is used.
    #[serde(default)]
    pub redis_url: Option<String>,
    /// Optional recovery-only candidate deployment incarnation.  When absent,
    /// the checked top-level `deployment_incarnation` is used.
    #[serde(default)]
    pub deployment_incarnation: Option<String>,
    /// Optional recovery-only Redis TLS material.  Each absent field falls
    /// back to the corresponding checked top-level serving field.
    #[serde(default)]
    pub redis_tls_root_ca_path: Option<PathBuf>,
    #[serde(default)]
    pub redis_tls_client_cert_path: Option<PathBuf>,
    #[serde(default)]
    pub redis_tls_client_key_path: Option<PathBuf>,
}

impl std::fmt::Debug for RecoveryConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RecoveryConfig")
            .field("fence_path", &"<redacted>")
            .field("trusted_keys_path", &"<redacted>")
            .field("has_redis_url", &self.redis_url.is_some())
            .field("deployment_incarnation", &self.deployment_incarnation)
            .field(
                "has_redis_tls_root_ca_path",
                &self.redis_tls_root_ca_path.is_some(),
            )
            .field(
                "has_redis_tls_client_cert_path",
                &self.redis_tls_client_cert_path.is_some(),
            )
            .field(
                "has_redis_tls_client_key_path",
                &self.redis_tls_client_key_path.is_some(),
            )
            .finish()
    }
}

impl RecoveryConfig {
    fn validate(&self, cluster: Option<&RedisClusterConfig>) -> Result<(), ConfigError> {
        validate_config_path(&self.fence_path, "recovery.fence_path")?;
        validate_config_path(&self.trusted_keys_path, "recovery.trusted_keys_path")?;
        if let Some(redis_url) = &self.redis_url {
            validate_redis_endpoint(redis_url, cluster)?;
        }
        if let Some(incarnation) = &self.deployment_incarnation {
            validate_cluster_identifier(incarnation, "recovery.deployment_incarnation")?;
        }
        let tls_material = RedisTlsMaterialPaths {
            root_ca_path: self.redis_tls_root_ca_path.clone(),
            client_cert_path: self.redis_tls_client_cert_path.clone(),
            client_key_path: self.redis_tls_client_key_path.clone(),
        };
        tls_material
            .validate_shape()
            .map_err(ConfigError::Invalid)?;
        if tls_material.is_configured()
            && self
                .redis_url
                .as_deref()
                .is_some_and(|url| !url.starts_with("rediss://"))
        {
            return Err(ConfigError::Invalid(
                "recovery Redis TLS material requires a rediss:// URL",
            ));
        }
        Ok(())
    }
}

/// One local JWKS file, one HTTPS URL or an array of HTTPS endpoints.
/// All sources belong to the single issuer configured on this relay.
#[derive(Clone, Deserialize)]
#[serde(untagged)]
pub enum OidcJwksSource {
    One(PathBuf),
    Urls(Vec<String>),
}

impl Default for OidcJwksSource {
    fn default() -> Self {
        Self::One(PathBuf::new())
    }
}

impl From<PathBuf> for OidcJwksSource {
    fn from(path: PathBuf) -> Self {
        Self::One(path)
    }
}

impl std::fmt::Debug for OidcJwksSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OidcJwksSource(<redacted>)")
    }
}

/// The on-disk `serve` configuration. Use `redis_url_path` for a password
/// or ACL credential. The legacy inline URL is also treated as sensitive.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServeConfig {
    #[serde(default = "default_consumer_bind")]
    pub consumer_bind: SocketAddr,
    #[serde(default = "default_device_bind")]
    pub device_bind: SocketAddr,
    /// Also admit device CONNECT-UDP on this port, via H3/UDP and H2/TCP.
    /// Requires the relay's own mTLS listener.
    #[serde(default)]
    pub device_masque: bool,
    /// How the relay paces HTTP/3 MASQUE replies to exits: `"cubic"`
    /// (default) or the opt-in `"bbr"`.
    #[serde(default)]
    pub device_masque_congestion: MasqueCongestion,
    /// How the relay's operating system paces WebSocket and HTTP/2 replies to
    /// exits on the relay's own device listener: `"system"` (default),
    /// `"cubic"` or the opt-in `"bbr"`. Linux only.
    #[serde(default)]
    pub device_tcp_congestion: TcpCongestion,
    /// Keep up with a device that changes network. An HTTP/3 connection may
    /// move to the device's new address. A device that has to connect again is
    /// let in as soon as its old session fails to answer for three seconds,
    /// instead of after 30 seconds of silence. Off by default.
    #[serde(default)]
    pub device_follow_network: bool,
    /// How accepted TCP device sockets start: `"system"` (default) or the
    /// opt-in `"until-loss"`, which keeps a socket of a long link on Reno
    /// until its first confirmed loss. Linux only
    /// (docs/long-distance-links.md).
    #[serde(default)]
    pub device_tcp_slow_start: Mode,
    /// Opt in to CloudFront viewer mTLS passthrough on the device listener.
    /// The origin connection uses a second, pinned client identity.
    #[serde(default)]
    pub cloudfront: Option<crate::CloudFrontConfig>,
    /// Opt in to a generic protected final proxy hop that carries viewer
    /// certificates in `Client-Cert` request headers.
    #[serde(default)]
    pub protected_proxy: Option<crate::ProtectedProxyConfig>,
    /// Required for a consumer listener with any OIDC routes. An exclusively
    /// external verifier does not need an OIDC issuer, audience or keys.
    #[serde(default)]
    pub oidc_issuer: String,
    #[serde(default)]
    pub oidc_audience: Vec<String>,
    #[serde(default, alias = "oidc_jwks_urls", alias = "jwks_path")]
    pub oidc_jwks_path: OidcJwksSource,
    /// Optional verification of service, delegated and staff credentials.
    /// The default consumer authentication policy remains bearer OIDC.
    #[serde(default)]
    pub caller_verification: Option<crate::caller_verification::VerifierConfig>,
    #[serde(default)]
    pub redis_url: String,
    /// A single owner-only line, instead of an inline `redis_url`.
    #[serde(default)]
    pub redis_url_path: Option<PathBuf>,
    pub redis_namespace: String,
    /// Explicitly select one operator-provisioned Redis Cluster catalog
    /// partition. Absent, the existing standalone Redis profile is used.
    #[serde(default)]
    pub redis_cluster: Option<RedisClusterConfig>,
    /// Only the typed embedded builder can supply a preconnected namespace
    /// cluster. This profile cannot be selected from a standalone file.
    #[serde(skip)]
    pub(crate) embedded_namespace_cluster: Option<RedisClusterNamespaceConfig>,
    /// A host-owned connector for outgoing embedded-cluster peer connections.
    /// It is never accepted from a file and is installed before peer
    /// membership/readiness starts.
    #[serde(skip)]
    pub(crate) embedded_peer_tunnel_connector: Option<Arc<dyn PeerTunnelConnector>>,
    /// Opt-in readiness policy for additive joins in embedded clusters.
    #[serde(skip)]
    pub(crate) embedded_peer_join_grace: bool,
    #[serde(default)]
    pub redis_tls_root_ca_path: Option<PathBuf>,
    #[serde(default)]
    pub redis_tls_client_cert_path: Option<PathBuf>,
    #[serde(default)]
    pub redis_tls_client_key_path: Option<PathBuf>,
    /// The device listener's certificate chain.  Required unless
    /// `[embedded]` is present, which opens no listener and must omit it.
    #[serde(default)]
    pub device_tls_cert_chain: PathBuf,
    /// The device listener's private key; as `device_tls_cert_chain`.
    #[serde(default)]
    pub device_tls_private_key: PathBuf,
    /// The device certificate authority: a direct mTLS listener uses it as
    /// its client CA, and an embedded relay verifies key proofs against it.
    /// `[cloudfront]` and `[protected_proxy]` use it to verify each viewer
    /// chain.
    #[serde(default)]
    pub device_tls_client_ca: PathBuf,
    /// The consumer listener's certificate chain; as `device_tls_cert_chain`.
    #[serde(default)]
    pub consumer_tls_cert_chain: PathBuf,
    /// The consumer listener's private key; as `device_tls_cert_chain`.
    #[serde(default)]
    pub consumer_tls_private_key: PathBuf,
    #[serde(default)]
    pub consumer_tls_client_ca: Option<PathBuf>,
    /// Task row E1-05: run inside a host web server.  Present, the relay
    /// opens no consumer or device listener; the host terminates TLS and
    /// hands connections in, and device sockets authenticate with the key
    /// proof in protocol.  Requires `[cluster]`.
    #[serde(default)]
    pub embedded: Option<EmbeddedConfig>,
    /// Opt-in stock process behind an HTTPS-terminating reverse proxy. The
    /// relay opens one plain HTTP/1.1 origin listener and authenticates the
    /// proxy by its configured source CIDRs; device sockets use key proof.
    #[serde(default)]
    pub proxy_terminated: Option<ProxyTerminatedConfig>,
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub boot_id: String,
    #[serde(default)]
    pub deployment_incarnation: String,
    /// Maximum number of connected device sessions this relay admits.  Each
    /// session owns one control and one data WebSocket in steady state; the
    /// bounded rotation overlap is accounted for separately by the
    /// descriptor projection below.
    #[serde(default = "default_max_devices")]
    pub max_devices: usize,
    #[serde(default = "default_max_devices_per_user")]
    pub max_devices_per_user: usize,
    /// Maximum live streams for the ordinary profile, or exactly 256 for the
    /// explicit `small-256` owner-local HTTP profile.
    #[serde(default = "default_max_streams_per_device")]
    pub max_streams_per_device: usize,
    /// Relay-global consumer admission permits, `1..=8192`, default 128. The
    /// `small-256` profile needs 512 or more, so two busy exits can each reach
    /// their owner-local 256-stream cap.
    #[serde(default = "default_max_pending_operations")]
    pub max_pending_operations: usize,
    /// Per-`(tenant, device)` consumer admission permits, layered under the
    /// relay-global bound.  Absence keeps the documented default so existing
    /// M1/M2 configuration files stay valid.
    #[serde(default = "default_max_pending_operations_per_owner")]
    pub max_pending_operations_per_owner: usize,
    /// Calls that may wait up to 2 seconds for one of the relay's own
    /// `max_pending_operations` places, `0..=8192`. Absent, 1,024. Zero
    /// refuses them at once.
    #[serde(default = "default_max_waiting_calls")]
    pub max_waiting_calls: usize,
    /// HTTP proxy calls that may wait for one full exit, `0..=4096`. A tenant
    /// gets twice this and the relay four times this. Absent, 32, or 1,024
    /// for `small-256`. Zero turns the wait off.
    #[serde(default)]
    pub max_waiting_per_exit: Option<usize>,
    /// How long such a call waits in milliseconds, `0..=5000`. Absent, 1,000,
    /// or 2,000 for `small-256`. Zero turns the wait off.
    #[serde(default)]
    pub exit_wait_ms: Option<u64>,
    /// Relay-wide permits that calls which waited for a full exit may not
    /// take, below `max_pending_operations`. Absent, one eighth of it. Zero
    /// turns this off.
    #[serde(default)]
    pub new_call_reserve: Option<usize>,
    /// Keep places on an exit free for callers with few calls open there. One
    /// caller alone then gets three quarters of them. Absent, on for
    /// `small-256` and off otherwise. Turn it off where one account makes the
    /// calls of many people.
    #[serde(default)]
    pub share_exit_between_callers: Option<bool>,
    /// Which exit of a group a call goes to: `"even"`, all in turn wherever
    /// they are, or `"local-first"`, one of this relay unless it is
    /// overloaded beside another. Default `"even"`.
    #[serde(default)]
    pub exit_groups: ExitGroups,
    /// How long in milliseconds, `0..=1000`, the relay may choose from what
    /// it last read of a group. The chosen exit is always checked afresh; an
    /// exit that joins gets its first call that much later. Default 0: read
    /// the whole group for each call.
    #[serde(default)]
    pub exit_group_list_ms: u64,
    /// Whether a group's call may go to another exit, once, when the way to
    /// its exit's relay failed before anything of the request was sent.
    /// Default false.
    #[serde(default)]
    pub exit_group_move: bool,
    /// Bounded control/data queue slots per device session.
    #[serde(default = "default_max_queue_messages")]
    pub max_queue_messages: usize,
    #[serde(default = "default_max_queue_bytes")]
    pub max_queue_bytes: usize,
    /// Optional per-stream HTTP ceiling in KiB. Standard is 128.
    #[serde(default)]
    pub http_window_kib: HttpWindow,
    /// Opt in to the separately negotiated 32 MiB aggregate HTTP pool.
    #[serde(default)]
    pub http_window_large_pool: bool,
    /// What the relay may promise all HTTP streams together above 128 KiB each
    /// way, in MiB ([`RelayLimits::http_wide_credit_mib`]).
    #[serde(default = "default_http_wide_credit_mib")]
    pub http_wide_credit_mib: usize,
    /// On by default, for new sessions only. Old exits retain their ordinary
    /// challenge, and `false` gives it to every exit.
    #[serde(default = "default_http_open_reservations")]
    pub http_open_reservations: bool,
    /// Keep an offer fresh for the exits in use. Requires the setting above.
    #[serde(default)]
    pub http_open_renew: bool,
    /// `standard` preserves the existing 64-stream session shape. `small-256`
    /// is an explicit owner-local profile and requires the matching 256/512
    /// stream and admission limits below.
    #[serde(default)]
    pub http_open_profile: HttpOpenProfile,
    /// Compress HTTP bodies between this relay and its exits, for
    /// `http-proxy-v1` services whose record does not refuse it. On by
    /// default. Setting it to false and restarting takes the decoder out of
    /// use.
    #[serde(default = "default_http_body_zstd")]
    pub http_body_zstd: bool,
    /// Leave bodies plain for an exit with a shorter round trip than this, in
    /// milliseconds, `0..=1000`. Absent, 2. Zero compresses at any distance.
    #[serde(default = "default_http_body_zstd_min_rtt_ms")]
    pub http_body_zstd_min_rtt_ms: u64,
    /// Leave the bodies of new calls plain while this relay's threads are at
    /// least this busy, in percent, `1..=100`. Absent, 85. 100 never stops.
    #[serde(default = "default_http_body_zstd_max_busy_percent")]
    pub http_body_zstd_max_busy_percent: u8,
    #[serde(default)]
    pub rotation: RotationConfig,
    /// M7 is opt-in.  Absence preserves the existing M1/M2 configuration
    /// shape and behavior.
    #[serde(default)]
    pub cluster: Option<ClusterConfig>,
    /// Recovery is opt-in and is never opened by ordinary `serve`.
    #[serde(default)]
    pub recovery: Option<RecoveryConfig>,
    /// Gate 5: the `http-forward/1` application profiles this relay serves.
    /// Absent, the public HTTP route answers 404 as before.
    #[serde(default)]
    pub http_forward: Option<HttpForwardServeConfig>,
    /// Public addresses for the tenants in its directory, on a listener of
    /// its own (docs/public-services.md).  Absent, nothing of it runs.
    #[cfg(feature = "public")]
    #[serde(default)]
    pub public: Option<tunnel_public::ServiceConfig>,
    /// Task row M6-C65: seconds between a single relay's Redis continuity
    /// tokens, `1..=60`.  Absent, a Redis restart leaves the namespace
    /// refused until an operator runs `tunnel-relay rebind-redis-run`.
    /// Present, a serving relay re-binds to a restarted Redis by itself when
    /// Redis still holds its last acknowledged token.  Sound only with a
    /// Redis that makes every acknowledged write durable before replying
    /// (`appendonly yes`, `appendfsync always`), and only for one relay, so
    /// it is refused together with `[cluster]`.
    #[serde(default)]
    pub redis_restart_continuity_seconds: Option<u64>,
    /// Task row T3C-47: the file in which that token is kept on this machine
    /// too, so that a relay that starts after Redis restarted re-binds by
    /// itself as one that kept running does.  Its directory must exist.  With
    /// `[public]` it is `redis-restart-witness` in `state_dir` by default.
    #[serde(default)]
    pub redis_restart_witness_path: Option<PathBuf>,
    /// Legacy configuration accepted for upgrades. All Redis connections use
    /// redis-transport.
    #[serde(default)]
    pub redis_transport: Option<tunnel_catalog::RedisTransport>,
    /// Task row M6-C24: the address of the private metrics listener, plain
    /// HTTP serving only `GET /metrics` (aggregate, payload-free series).
    /// Absent, no metrics listener is opened.  It has no authentication, so
    /// only a loopback or private address is accepted (`127.0.0.0/8`, `::1`,
    /// `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), never an
    /// unspecified one and never a public listener's address.
    #[serde(default)]
    pub metrics_bind: Option<SocketAddr>,
    /// Task row M6-C153: concurrent connections each public listener
    /// (consumer and device, separately) serves, `1..=4096`, default 64.
    #[serde(default = "default_listener_max_connections")]
    pub listener_max_connections: usize,
    /// Task row M6-C153: extra connections each public listener accepts over
    /// `listener_max_connections` only to answer `503 CONNECTION_LIMIT` with
    /// `Retry-After`, `0..=256`, default 16.  While these are also in use the
    /// listener stops accepting and further connections wait in the kernel
    /// listen backlog; none is accepted and reset.  `0` does no TLS work over
    /// the limit.
    #[serde(default = "default_listener_refusal_margin")]
    pub listener_refusal_margin: usize,
    /// Task row M6-C193: while the public consumer listener is full (it
    /// refused a connection for capacity within the last second), a served
    /// keep-alive connection is closed after its current response once it
    /// has lived, since that pressure began, an age drawn per connection
    /// uniformly between 50% and 100% of this many seconds (so 5 -- 10 s by
    /// default), so waiting clients get a permit.  `1..=3600`, default 10.
    /// Not applied to the device listener.
    #[serde(default = "default_listener_turnover_max_age_seconds")]
    pub listener_turnover_max_age_seconds: u64,
    /// Task row M6-C193: the same turnover after this many requests served
    /// since the pressure began.  `1..=1000000`, default 1000.
    #[serde(default = "default_listener_turnover_max_requests")]
    pub listener_turnover_max_requests: u64,
}

/// A validated relay file, including the opt-in device listener setting.
/// Keeping that setting separate preserves complete [`ServeConfig`] literals.
#[derive(Debug)]
pub struct ServeFile {
    /// Base configuration for catalog, credential and other administrative use.
    pub config: ServeConfig,
    device_quiet_tls: bool,
    idle_data_park_seconds: u64,
}

impl ServeFile {
    /// Parse the same file for validation, startup and administrative commands.
    pub fn parse(input: &str) -> Result<Self, ConfigError> {
        // Keep the original deserializer and error locations for existing files.
        // On failure, extract only the extra top-level key from a parsed table.
        let (config, device_quiet_tls, idle_data_park_seconds) =
            match toml::from_str::<ServeConfig>(input) {
                Ok(config) => (config, false, 0),
                Err(error) => {
                    let original = ConfigError::Toml(toml_error_summary(&error, input));
                    let Ok(mut fields) = toml::from_str::<toml::Table>(input) else {
                        return Err(original);
                    };
                    let quiet_value = fields.remove("device_quiet_tls");
                    let park_value = fields.remove("idle_data_park_seconds");
                    if quiet_value.is_none() && park_value.is_none() {
                        return Err(original);
                    }
                    let quiet = match quiet_value {
                        Some(value) => value
                            .as_bool()
                            .ok_or(ConfigError::Invalid("device_quiet_tls must be a boolean"))?,
                        None => false,
                    };
                    let park = match park_value {
                        Some(value) => {
                            let seconds = value.as_integer().ok_or(ConfigError::Invalid(
                                "idle_data_park_seconds must be an integer",
                            ))?;
                            u64::try_from(seconds).map_err(|_| {
                                ConfigError::Invalid("idle_data_park_seconds must be 0..=86400")
                            })?
                        }
                        None => 0,
                    };
                    // Deserialize every other key through the original strict schema.
                    let config: ServeConfig = toml::Value::Table(fields)
                        .try_into()
                        .map_err(|error| ConfigError::Toml(toml_error_summary(&error, input)))?;
                    (config, quiet, park)
                }
            };
        config.validate()?;
        if device_quiet_tls
            && (config.embedded.is_some()
                || config.proxy_terminated.is_some()
                || !config.has_own_listeners())
        {
            return Err(ConfigError::Invalid(
                "device_quiet_tls requires the relay's own device listener",
            ));
        }
        if idle_data_park_seconds > 86_400 {
            return Err(ConfigError::Invalid(
                "idle_data_park_seconds must be 0..=86400",
            ));
        }
        Ok(Self {
            config,
            device_quiet_tls,
            idle_data_park_seconds,
        })
    }

    /// Whether this file explicitly selects unbuffered TLS for the device listener.
    #[must_use]
    pub fn device_quiet_tls(&self) -> bool {
        self.device_quiet_tls
    }

    /// Seconds an opted-in idle exit may keep only its control socket.
    #[must_use]
    pub fn idle_data_park_seconds(&self) -> u64 {
        self.idle_data_park_seconds
    }

    /// Start the standalone relay with the file's device listener setting.
    pub async fn start(
        &self,
        options: RelayOptions,
        catalog: tunnel_catalog::SharedCatalog,
        consumer_listener: TcpListener,
        device_listener: TcpListener,
        consumer_tls: Arc<rustls::ServerConfig>,
        device_tls: Arc<rustls::ServerConfig>,
    ) -> Result<crate::RunningRelay, crate::RelayError> {
        let mut options = options;
        options.idle_data_park_seconds = self.idle_data_park_seconds;
        self.config
            .start_on(
                options,
                catalog,
                PublicListeners::Sockets {
                    consumer_listener,
                    device_listener,
                    consumer_tls,
                    device_tls,
                    device_quiet_tls: self.device_quiet_tls,
                },
            )
            .await
    }

    /// Start the stock single-node profile behind an HTTPS terminator. The
    /// returned ingress is served by `tunnel-relay serve` on the profile's
    /// one HTTP/1.1 origin listener.
    pub async fn start_proxy_terminated(
        &self,
        mut options: RelayOptions,
        catalog: tunnel_catalog::SharedCatalog,
        device_ca_pem: &[u8],
    ) -> Result<crate::RunningRelay, crate::RelayError> {
        options.idle_data_park_seconds = self.idle_data_park_seconds;
        self.config
            .start_proxy_terminated(options, catalog, device_ca_pem)
            .await
    }
}

/// The `[embedded]` table (task row E1-05).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EmbeddedConfig {
    /// The public host names devices dial this deployment by, without a
    /// port, `1..=16` of them.  A device's key proof is bound to the host
    /// name in its relay URL and is refused unless that name is listed here.
    /// The relay never takes this from a request's `Host` header.
    pub relay_hostnames: Vec<String>,
    /// Mount every relay route under this path, for example `/tunnel`.
    /// Absent, routes are at the root as they are on the relay's own
    /// listeners.
    #[serde(default)]
    pub path_prefix: Option<String>,
    /// Request headers the host's own infrastructure adds (a load balancer's
    /// `x-forwarded-for`, a tracing `traceparent`), removed from every
    /// request before the relay's router sees it.  An `http-forward` route
    /// refuses a request header its profile does not list
    /// (`400 HTTP_INVALID_HEAD`), and only a name in this list is dropped
    /// instead.  **Absent, the list is
    /// `DEFAULT_EMBEDDED_DROP_REQUEST_HEADERS`**, the names proxies and
    /// tracing commonly add, so that an embedded relay behind a load
    /// balancer serves MCP and ACP without configuration; a list written
    /// here replaces it, and `[]` drops nothing.  At most 32 lower-case
    /// names; a name the relay reads or decides on itself is refused at
    /// load.
    #[serde(default = "default_embedded_drop_request_headers")]
    pub drop_request_headers: Vec<String>,
}

/// The stock `tunnel-relay serve` profile for a trusted HTTPS terminator.
/// Unlike `[embedded]`, this profile owns its HTTP/1.1 listener and runs as
/// one ordinary, non-cluster relay process.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProxyTerminatedConfig {
    /// Plain HTTP origin socket. Restrict it at the network layer to the
    /// proxy; `trusted_proxy_cidrs` is checked on every accepted TCP socket.
    #[serde(default = "default_proxy_terminated_bind")]
    pub bind: SocketAddr,
    /// Public names devices use, without ports. These names configure key
    /// proof independently of the request's `Host` header.
    pub relay_hostnames: Vec<String>,
    /// Source networks allowed to reach the origin. A `/0` network is refused.
    pub trusted_proxy_cidrs: Vec<String>,
    /// Mount every relay route under this path; absent, routes are at root.
    #[serde(default)]
    pub path_prefix: Option<String>,
    /// Headers added by the trusted proxy, removed before relay routes see
    /// them. An explicit list replaces the defaults.
    #[serde(default = "default_embedded_drop_request_headers")]
    pub drop_request_headers: Vec<String>,
}

/// One parsed, bounded source network for the proxy origin listener.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrustedProxyCidr {
    network: std::net::IpAddr,
    prefix: u8,
}

impl TrustedProxyCidr {
    fn parse(value: &str) -> Option<Self> {
        let (network, prefix) = value.split_once('/')?;
        let network = network.parse().ok()?;
        if matches!(network, std::net::IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some()) {
            return None;
        }
        let prefix = prefix.parse::<u8>().ok()?;
        let bits = match network {
            std::net::IpAddr::V4(_) => 32,
            std::net::IpAddr::V6(_) => 128,
        };
        (prefix > 0 && prefix <= bits).then_some(Self { network, prefix })
    }

    /// Whether `address` belongs to this configured proxy source network.
    #[must_use]
    pub fn contains(self, address: std::net::IpAddr) -> bool {
        use std::net::IpAddr;

        let normalize = |address: IpAddr| match address {
            IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(address, IpAddr::V4),
            _ => address,
        };
        match (normalize(self.network), normalize(address)) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let shift = 32_u32 - u32::from(self.prefix);
                (u32::from(network) >> shift) == (u32::from(address) >> shift)
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let shift = 128_u32 - u32::from(self.prefix);
                (u128::from(network) >> shift) == (u128::from(address) >> shift)
            }
            _ => false,
        }
    }
}

impl ProxyTerminatedConfig {
    /// Parse source CIDRs after configuration validation. The result can be
    /// shared by the accept loop without parsing text for every connection.
    pub fn trusted_proxy_networks(&self) -> Vec<TrustedProxyCidr> {
        self.trusted_proxy_cidrs
            .iter()
            .filter_map(|value| TrustedProxyCidr::parse(value))
            .collect()
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.bind.port() == 0 {
            return Err(ConfigError::Invalid(
                "proxy_terminated.bind must use a nonzero port",
            ));
        }
        if self.relay_hostnames.is_empty()
            || self.relay_hostnames.len() > crate::MAX_KEY_PROOF_HOSTNAMES
            || self.relay_hostnames.iter().any(|hostname| {
                tunnel_protocol::device_proof::normalize_relay_hostname(hostname).is_none()
            })
        {
            return Err(ConfigError::Invalid(
                "proxy_terminated.relay_hostnames must list 1..=16 host names without a port",
            ));
        }
        if self.trusted_proxy_cidrs.is_empty()
            || self.trusted_proxy_cidrs.len() > 64
            || self
                .trusted_proxy_cidrs
                .iter()
                .any(|value| TrustedProxyCidr::parse(value).is_none())
        {
            return Err(ConfigError::Invalid(
                "proxy_terminated.trusted_proxy_cidrs must list 1..=64 valid non-global CIDRs",
            ));
        }
        if let Some(refusal) = embedded_drop_request_headers_refusal(&self.drop_request_headers) {
            return Err(ConfigError::Invalid(refusal));
        }
        if let Some(prefix) = &self.path_prefix
            && !embedded_path_prefix_is_valid(prefix)
        {
            return Err(ConfigError::Invalid(
                "proxy_terminated.path_prefix must be 1..=128 bytes of `/segment` parts using ASCII letters, digits, `.`, `-`, `_` or `~`",
            ));
        }
        Ok(())
    }
}

/// What `embedded.drop_request_headers` is when the key is absent (task row
/// E1-72): hop and tracing headers that load balancers add to every
/// request.  None of them is read by the relay or listed by an
/// `http-forward` profile, so without this each would refuse the request;
/// dropping one can only keep it from a device.
pub const DEFAULT_EMBEDDED_DROP_REQUEST_HEADERS: [&str; 10] = [
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-port",
    "x-forwarded-host",
    "forwarded",
    "via",
    "x-request-id",
    "traceparent",
    "tracestate",
    "baggage",
];

fn default_embedded_drop_request_headers() -> Vec<String> {
    DEFAULT_EMBEDDED_DROP_REQUEST_HEADERS
        .iter()
        .map(|name| (*name).to_owned())
        .collect()
}

impl EmbeddedConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if let Some(refusal) = embedded_drop_request_headers_refusal(&self.drop_request_headers) {
            return Err(ConfigError::Invalid(refusal));
        }
        if self.relay_hostnames.is_empty()
            || self.relay_hostnames.len() > crate::MAX_KEY_PROOF_HOSTNAMES
            || self.relay_hostnames.iter().any(|hostname| {
                tunnel_protocol::device_proof::normalize_relay_hostname(hostname).is_none()
            })
        {
            return Err(ConfigError::Invalid(
                "embedded.relay_hostnames must list 1..=16 host names without a port",
            ));
        }
        if let Some(prefix) = &self.path_prefix
            && !embedded_path_prefix_is_valid(prefix)
        {
            return Err(ConfigError::Invalid(
                "embedded.path_prefix must be 1..=128 bytes of `/segment` parts using ASCII letters, digits, `.`, `-`, `_` or `~`",
            ));
        }
        Ok(())
    }
}

/// Build a typed [`ServeConfig`] for an embedded relay that registers its
/// peer identity in the already connected Redis catalog.
///
/// This profile always uses TCP HTTP/2 for peer traffic. It does not need
/// peer certificate, membership signer, checkpoint authority, or local
/// membership state files. The host supplies caller verification through
/// [`RelayOptions`] when starting the embedded relay.
#[derive(Clone)]
pub struct EmbeddedRedisClusterBuilder {
    namespace_cluster: Option<RedisClusterNamespaceConfig>,
    peer_tunnel_connector: Option<Arc<dyn PeerTunnelConnector>>,
    peer_join_grace: bool,
    redis_url: String,
    redis_namespace: String,
    deployment_incarnation: String,
    node_id: String,
    deployment_id: Option<String>,
    device_tls_client_ca: Option<PathBuf>,
    redis_tls_root_ca_path: Option<PathBuf>,
    peer_bind: Option<SocketAddr>,
    advertise: Option<SocketAddr>,
    allowed_peer_ports: Option<Vec<u16>>,
    relay_hostnames: Vec<String>,
    path_prefix: Option<String>,
    drop_request_headers: Option<Vec<String>>,
    membership_record_lifetime_seconds: u64,
    membership_refresh_seconds: u64,
    membership_reconcile_seconds: u64,
    tolerated_unreachable_peers: usize,
    leave_seconds: u64,
    listener_max_connections: usize,
}

impl std::fmt::Debug for EmbeddedRedisClusterBuilder {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EmbeddedRedisClusterBuilder")
            .field("redis_url", &"<redacted>")
            .field("redis_namespace", &self.redis_namespace)
            .field("deployment_incarnation", &self.deployment_incarnation)
            .field("node_id", &self.node_id)
            .field("peer_bind", &self.peer_bind)
            .field("advertise", &self.advertise)
            .field("relay_hostname_count", &self.relay_hostnames.len())
            .finish_non_exhaustive()
    }
}

impl EmbeddedRedisClusterBuilder {
    /// Start with the catalog identity and unique local node identity.
    ///
    /// `redis_url` is retained for the same configuration validation as a
    /// file-based relay. Startup still uses the caller's preconnected catalog
    /// and does not open another connection from this value.
    #[must_use]
    pub fn new(
        redis_url: impl Into<String>,
        redis_namespace: impl Into<String>,
        deployment_incarnation: impl Into<String>,
        node_id: impl Into<String>,
    ) -> Self {
        Self {
            namespace_cluster: None,
            peer_tunnel_connector: None,
            peer_join_grace: false,
            redis_url: redis_url.into(),
            redis_namespace: redis_namespace.into(),
            deployment_incarnation: deployment_incarnation.into(),
            node_id: node_id.into(),
            deployment_id: None,
            device_tls_client_ca: None,
            redis_tls_root_ca_path: None,
            peer_bind: None,
            advertise: None,
            allowed_peer_ports: None,
            relay_hostnames: Vec::new(),
            path_prefix: None,
            drop_request_headers: None,
            membership_record_lifetime_seconds: 30,
            membership_refresh_seconds: 8,
            membership_reconcile_seconds: 2,
            tolerated_unreachable_peers: 1,
            leave_seconds: 5,
            listener_max_connections: default_listener_max_connections(),
        }
    }

    /// Build from a connected namespace-routed Redis Cluster catalog.
    ///
    /// The seed must exactly match the catalog's validated endpoint policy.
    /// Namespace and deployment incarnation are copied from the connection,
    /// so the resulting relay config cannot silently select a different
    /// catalog identity. Use [`Self::new`] for standalone Redis or a catalog
    /// profile that does not use namespace routing.
    pub fn from_catalog(
        redis_url: impl Into<String>,
        catalog: &RedisCatalog,
        node_id: impl Into<String>,
    ) -> Result<Self, ConfigError> {
        let redis_url = redis_url.into();
        let namespace_cluster = catalog
            .namespace_cluster_policy(&redis_url)
            .cloned()
            .ok_or(ConfigError::Invalid(
                "connected catalog does not use this namespace Redis Cluster seed",
            ))?;
        let incarnation = catalog
            .deployment_incarnation()
            .ok_or(ConfigError::Invalid(
                "connected catalog has no deployment incarnation",
            ))?;
        Ok(
            Self::new(redis_url, catalog.namespace(), incarnation, node_id)
                .with_namespace_cluster(namespace_cluster),
        )
    }

    /// Use a namespace-routed Redis Cluster rather than a standalone server.
    /// Supply the policy used to open the catalog. Startup checks the exact TLS
    /// seed, namespace, deployment incarnation and policy against that catalog.
    #[must_use]
    pub fn with_namespace_cluster(mut self, policy: RedisClusterNamespaceConfig) -> Self {
        self.namespace_cluster = Some(policy);
        self
    }

    /// Route outgoing HTTP/2 peer connections through a host-owned connector.
    ///
    /// This opt-in is available only through the embedded Redis cluster
    /// builder, whose membership profile accepts HTTP/2 peers only. The
    /// default leaves outgoing connections direct. The connector is installed
    /// before membership bootstrap and peer readiness probes begin.
    #[must_use]
    pub fn with_peer_tunnel_connector(mut self, connector: Arc<dyn PeerTunnelConnector>) -> Self {
        self.peer_tunnel_connector = Some(connector);
        self
    }

    /// Keep serving an already proven set of peers while new peers join.
    /// For up to twelve seconds from the first addition, missing first
    /// probes alone do not withdraw readiness. Unproven peers still refuse
    /// traffic. Startup, strict readiness and established peer loss keep
    /// their normal checks.
    #[must_use]
    pub fn with_peer_join_grace(mut self) -> Self {
        self.peer_join_grace = true;
        self
    }

    /// Override the cluster deployment identifier. Absent, the Redis
    /// namespace is also the deployment identifier.
    #[must_use]
    pub fn with_deployment_id(mut self, deployment_id: impl Into<String>) -> Self {
        self.deployment_id = Some(deployment_id.into());
        self
    }

    /// The private TCP address on which this relay accepts peer HTTP/2.
    #[must_use]
    pub fn with_peer_bind(mut self, peer_bind: SocketAddr) -> Self {
        self.peer_bind = Some(peer_bind);
        self
    }

    /// The private TCP address this relay advertises to its peers.
    #[must_use]
    pub fn with_peer_advertise(mut self, advertise: SocketAddr) -> Self {
        self.advertise = Some(advertise);
        self
    }

    /// The peer destination ports permitted by the private endpoint policy.
    /// Absent, only the advertised port is permitted.
    #[must_use]
    pub fn with_allowed_peer_ports(mut self, ports: Vec<u16>) -> Self {
        self.allowed_peer_ports = Some(ports);
        self
    }

    /// Host names to which device key proofs may be bound.
    #[must_use]
    pub fn with_relay_hostnames(mut self, relay_hostnames: Vec<String>) -> Self {
        self.relay_hostnames = relay_hostnames;
        self
    }

    /// Device CA file used by embedded key proof and registration.
    #[must_use]
    pub fn with_device_ca_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.device_tls_client_ca = Some(path.into());
        self
    }

    /// Optional custom CA bundle for the caller's Redis TLS connection.
    #[must_use]
    pub fn with_redis_tls_root_ca_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.redis_tls_root_ca_path = Some(path.into());
        self
    }

    /// Mount every embedded relay route under `prefix`.
    #[must_use]
    pub fn with_path_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.path_prefix = Some(prefix.into());
        self
    }

    /// Replace the default forwarded-header removal list.
    #[must_use]
    pub fn with_drop_request_headers(mut self, headers: Vec<String>) -> Self {
        self.drop_request_headers = Some(headers);
        self
    }

    /// Set the bounded Redis peer lease and reconciliation intervals.
    #[must_use]
    pub fn with_membership_timing(
        mut self,
        record_lifetime_seconds: u64,
        refresh_seconds: u64,
        reconcile_seconds: u64,
    ) -> Self {
        self.membership_record_lifetime_seconds = record_lifetime_seconds;
        self.membership_refresh_seconds = refresh_seconds;
        self.membership_reconcile_seconds = reconcile_seconds;
        self
    }

    /// How many other peers may be unreachable without refusing startup.
    #[must_use]
    pub fn with_tolerated_unreachable_peers(mut self, count: usize) -> Self {
        self.tolerated_unreachable_peers = count;
        self
    }

    /// How long ordered shutdown gives exits to move to other peers.
    #[must_use]
    pub fn with_leave_seconds(mut self, seconds: u64) -> Self {
        self.leave_seconds = seconds;
        self
    }

    /// Number of host ingress HTTP connections the embedded relay accepts.
    #[must_use]
    pub fn with_listener_max_connections(mut self, count: usize) -> Self {
        self.listener_max_connections = count;
        self
    }

    /// Construct and validate the ordinary relay configuration value.
    ///
    /// Pass this to [`crate::startup::start_embedded_with_inputs`] with the
    /// host's verifier. No file-based caller authority is created here.
    ///
    /// # Errors
    /// Missing required addresses or CA path, invalid Redis or peer settings,
    /// invalid relay host names, or any other existing serve validation.
    pub fn build(self) -> Result<ServeConfig, ConfigError> {
        let peer_bind = self.peer_bind.ok_or(ConfigError::Invalid(
            "embedded peer bind address is required",
        ))?;
        let advertise = self.advertise.ok_or(ConfigError::Invalid(
            "embedded peer advertised address is required",
        ))?;
        let device_ca = self
            .device_tls_client_ca
            .ok_or(ConfigError::Invalid("embedded device CA path is required"))?;
        let peer_ports = self
            .allowed_peer_ports
            .unwrap_or_else(|| vec![advertise.port()]);

        // Only feed the required keys through Serde for the schema defaults.
        // Set everything else directly, including paths and the redacted URL.
        use serde::de::value::{Error, MapDeserializer};
        let invalid = |_: Error| ConfigError::Invalid("invalid embedded configuration defaults");
        let mut cluster = ClusterConfig::deserialize(MapDeserializer::new(
            [
                (
                    "deployment_id",
                    self.deployment_id
                        .unwrap_or_else(|| self.redis_namespace.clone()),
                ),
                ("peer_bind", peer_bind.to_string()),
            ]
            .into_iter(),
        ))
        .map_err(invalid)?;
        cluster.peer_transport = vec![PeerCarrier::Http2];
        cluster.redis_membership =
            Some(tunnel_cluster_runtime::config::RedisMembershipConfig { advertise });
        cluster.endpoint_policy.allowed_ports = peer_ports;
        cluster.membership_record_lifetime_seconds = self.membership_record_lifetime_seconds;
        cluster.membership_refresh_seconds = self.membership_refresh_seconds;
        cluster.membership_reconcile_seconds = self.membership_reconcile_seconds;
        cluster.tolerated_unreachable_peers = self.tolerated_unreachable_peers;
        cluster.leave_seconds = self.leave_seconds;
        let mut config = ServeConfig::deserialize(MapDeserializer::new(std::iter::once((
            "redis_namespace",
            self.redis_namespace,
        ))))
        .map_err(invalid)?;
        config.embedded_namespace_cluster = self.namespace_cluster;
        config.embedded_peer_tunnel_connector = self.peer_tunnel_connector;
        config.embedded_peer_join_grace = self.peer_join_grace;
        config.redis_url = self.redis_url;
        config.node_id = self.node_id;
        config.deployment_incarnation = self.deployment_incarnation;
        config.device_tls_client_ca = device_ca;
        config.redis_tls_root_ca_path = self.redis_tls_root_ca_path;
        config.listener_max_connections = self.listener_max_connections;
        config.cluster = Some(cluster);
        config.embedded = Some(EmbeddedConfig {
            relay_hostnames: self.relay_hostnames,
            path_prefix: self.path_prefix,
            drop_request_headers: self
                .drop_request_headers
                .unwrap_or_else(default_embedded_drop_request_headers),
        });
        config.validate_embedded_inputs()?;
        Ok(config)
    }
}

/// Whether `address` may carry the unauthenticated metrics listener: a
/// loopback or private-network address, never an unspecified one.
fn metrics_address_is_private(address: &SocketAddr) -> bool {
    match address.ip() {
        std::net::IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
        std::net::IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip
                    .to_ipv4_mapped()
                    .is_some_and(|ip| ip.is_loopback() || ip.is_private())
                || (ip.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

/// The `[http_forward]` table: the pinned application profiles a relay
/// serves and their finite limits.  Only profiles pinned in code can be
/// named; a catalog service selects one through its
/// `http_forward_profile` capability.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HttpForwardServeConfig {
    /// For example `["mcp-2026-07-28", "mcp-2025-11-25"]`. Serving only
    /// `["http-proxy-v1"]` dedicates the consumer listener to HTTP proxying.
    pub profiles: Vec<String>,
    /// Cumulative request body limit. The HTTP proxy permits up to its
    /// default of 1 MiB. Other profiles allow up to 16 MiB.
    #[serde(default)]
    pub request_body_bytes: Option<u64>,
    /// Cumulative response body limit. The HTTP proxy permits up to its
    /// default of 16 MiB. The SSE default is 64 MiB, at most 1 GiB.
    #[serde(default)]
    pub response_body_bytes: Option<u64>,
    /// Absolute exchange deadline in seconds (default 300, at most 86400).
    #[serde(default)]
    pub deadline_seconds: Option<u64>,
    /// Task row M3-11: the consumer listener's public origin,
    /// `https://host[:port]`, from which protected-resource identifiers and
    /// the `WWW-Authenticate` metadata URL are built.  Absent, each request's
    /// own authority is used; set it when the relay sits behind a proxy or
    /// load balancer that rewrites the authority.
    #[serde(default)]
    pub public_url: Option<String>,
    /// Fixed HTTP-only mounts enabled on an embedded or proxy-terminated
    /// listener. Each mount names one device and service in the Redis
    /// catalog; request headers cannot change either identifier.
    #[serde(default)]
    pub mounts: Vec<HttpProxyMountServeConfig>,
}

/// One `http-proxy-v1` path mounted by `[http_forward]`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HttpProxyMountServeConfig {
    /// Literal path prefix ending in `/`, such as `/internal/services/`.
    pub path_prefix: String,
    /// Device selected by this mount.
    pub device_id: uuid::Uuid,
    /// Service selected by this mount.
    pub service_id: uuid::Uuid,
}

impl HttpForwardServeConfig {
    /// Build the relay's profile set.
    ///
    /// # Errors
    /// No profile, an unpinned or repeated profile, or limits outside their
    /// bounds.
    pub fn exports(&self) -> Result<crate::HttpForwardExports, ConfigError> {
        if self.profiles.is_empty() {
            return Err(ConfigError::Invalid(
                "http_forward.profiles must name at least one profile",
            ));
        }
        let mut bridge = tunnel_http_bridge::BridgeConfig::default();
        if let Some(seconds) = self.deadline_seconds {
            bridge = bridge
                .with_deadline(Duration::from_secs(seconds))
                .map_err(|_| {
                    ConfigError::Invalid("http_forward.deadline_seconds must be 1..=86400")
                })?;
        }
        let mut exports = crate::HttpForwardExports::new();
        if let Some(url) = &self.public_url {
            exports = exports.with_public_url(url).map_err(ConfigError::Invalid)?;
        }
        // A dedicated reverse proxy accepts arbitrary service paths. It must
        // not shadow other routes, and cannot exceed the device's body limits.
        use tunnel_http_forward::proxy;
        if self.profiles.iter().any(|id| id == proxy::PROFILE_ID) {
            if self.profiles.len() != 1 {
                return Err(ConfigError::Invalid(
                    "http-proxy-v1 requires a dedicated consumer listener with no other profiles",
                ));
            }
            let request = self
                .request_body_bytes
                .unwrap_or(proxy::DEFAULT_REQUEST_BYTES);
            let response = self
                .response_body_bytes
                .unwrap_or(proxy::DEFAULT_RESPONSE_BYTES);
            if request > proxy::DEFAULT_REQUEST_BYTES || response > proxy::DEFAULT_RESPONSE_BYTES {
                return Err(ConfigError::Invalid(
                    "http-proxy-v1 permits at most 1 MiB per request and 16 MiB per response",
                ));
            }
            let policies = proxy::policies(request, response).map_err(ConfigError::Invalid)?;
            exports = exports
                .with_profile(
                    proxy::PROFILE_ID,
                    crate::HttpForwardExport::new(Arc::new(policies), bridge),
                )
                .map_err(ConfigError::Invalid)?;
            for mount in &self.mounts {
                let mount = HttpProxyMount::new(
                    mount.path_prefix.clone(),
                    mount.device_id,
                    mount.service_id,
                )
                .map_err(ConfigError::Invalid)?;
                exports = exports
                    .with_proxy_mount(mount)
                    .map_err(ConfigError::Invalid)?;
            }
            return Ok(exports);
        }
        if !self.mounts.is_empty() {
            return Err(ConfigError::Invalid(
                "http_forward.mounts require the standalone http-proxy-v1 profile",
            ));
        }
        let defaults = tunnel_mcp::McpLimits::default();
        let response = self
            .response_body_bytes
            .unwrap_or(defaults.sse_response_body());
        let request_body = self.request_body_bytes.unwrap_or(defaults.request_body());
        let json_response = response.min(defaults.json_response_body());
        let limits =
            tunnel_mcp::McpLimits::new(request_body, json_response, response).map_err(|_| {
                ConfigError::Invalid(
                    "http_forward body limits must be 1..=16MiB (request) and 1..=1GiB (response)",
                )
            })?;
        for id in &self.profiles {
            let (selected_id, policies) = if let Some(profile) =
                tunnel_mcp::McpProfile::parse_id(id)
            {
                (
                    profile.id(),
                    profile.policies(limits).map_err(|_| {
                        ConfigError::Invalid("pinned http_forward profile is inconsistent")
                    })?,
                )
            } else if let Some(profile) = tunnel_acp::AcpProfile::parse_id(id) {
                // The ACP profile carries its own finite limits type with
                // its own ceilings.  The three configured numbers are the
                // same three numbers; they are validated again here because
                // each profile owns its own bounds and neither may be read
                // through the other's.
                let acp_limits =
                        tunnel_acp::AcpLimits::new(request_body, json_response, response).map_err(
                            |_| {
                                ConfigError::Invalid(
                                    "http_forward body limits must be 1..=16MiB (request) and 1..=1GiB (response)",
                                )
                            },
                        )?;
                (
                    profile.id(),
                    profile.policies(acp_limits).map_err(|_| {
                        ConfigError::Invalid("pinned http_forward profile is inconsistent")
                    })?,
                )
            } else if let Some(profile) = tunnel_cua::CuaProfile::parse_id(id) {
                // `computer-v1` (M5) carries its own, much smaller request
                // ceiling: a `computer.v1` request is an operation name and a
                // few integers, so the shared MCP/ACP body numbers do not
                // apply to it and it always uses its own pinned defaults.
                // The relay routes it and touches no screen or input; the
                // device's opt-in (a non-default build feature plus an
                // environment variable) is what gates a real backend.
                (
                    profile.id(),
                    profile
                        .policies(tunnel_cua::CuaLimits::default())
                        .map_err(|_| {
                            ConfigError::Invalid("pinned http_forward profile is inconsistent")
                        })?,
                )
            } else {
                return Err(ConfigError::Invalid(
                    "http_forward.profiles may name only mcp-2026-07-28, mcp-2025-11-25, acp-http-v1, computer-v1 or standalone http-proxy-v1",
                ));
            };
            exports = exports
                .with_profile(
                    selected_id,
                    crate::HttpForwardExport::new(Arc::new(policies), bridge),
                )
                .map_err(|_| ConfigError::Invalid("http_forward.profiles repeats a profile"))?;
        }
        Ok(exports)
    }
}

impl std::fmt::Debug for ServeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServeConfig")
            .field("device_masque", &self.device_masque)
            .field("embedded", &self.embedded.is_some())
            .field("proxy_terminated", &self.proxy_terminated.is_some())
            .field("cluster", &self.cluster.is_some())
            .field("has_redis_url_path", &self.redis_url_path.is_some())
            .field(
                "redis_cluster_partition",
                &self
                    .redis_cluster
                    .as_ref()
                    .map(|profile| &profile.partition),
            )
            .field(
                "redis_cluster_allowed_host_count",
                &self
                    .redis_cluster
                    .as_ref()
                    .map(|profile| profile.allowed_hosts.len()),
            )
            .finish_non_exhaustive()
    }
}

impl ServeConfig {
    /// The legacy setting, with its historical default for config callers.
    #[must_use]
    pub fn redis_transport(&self) -> tunnel_catalog::RedisTransport {
        self.redis_transport.unwrap_or_default()
    }

    /// Where the restart token is kept on this machine, if it is (T3C-47).
    #[must_use]
    pub fn redis_restart_witness(&self) -> Option<tunnel_catalog::RestartWitness> {
        self.redis_restart_continuity_seconds?;
        let path = self.redis_restart_witness_path.clone();
        #[cfg(feature = "public")]
        let path = path.or_else(|| self.usual_restart_witness());
        path.map(tunnel_catalog::RestartWitness::at)
    }

    #[cfg(feature = "public")]
    fn usual_restart_witness(&self) -> Option<PathBuf> {
        let public = self.public.as_ref()?;
        Some(public.state_dir.join("redis-restart-witness"))
    }

    /// The usual place of the token's file, if this configuration does not
    /// use it.  One of an earlier configuration must not count later.
    #[must_use]
    pub fn unused_restart_witness(&self) -> Option<tunnel_catalog::RestartWitness> {
        #[cfg(feature = "public")]
        {
            let usual = tunnel_catalog::RestartWitness::at(self.usual_restart_witness()?);
            (self.redis_restart_witness().as_ref() != Some(&usual)).then_some(usual)
        }
        #[cfg(not(feature = "public"))]
        None
    }

    /// This configuration's identity, limits and rotation, as every start
    /// applies them.
    #[cfg(feature = "public")]
    pub(crate) fn apply_to(&self, options: &mut RelayOptions) {
        crate::extension::attach(options);
        for (name, option) in [
            (&self.node_id, &mut options.node_id),
            (&self.boot_id, &mut options.boot_id),
            (
                &self.deployment_incarnation,
                &mut options.deployment_incarnation,
            ),
        ] {
            if !name.is_empty() {
                option.clone_from(name);
            }
        }
        self.apply_limits(&mut options.limits);
        options.rotation = self.rotation.clone();
        options.device_follow_network = self.device_follow_network;
    }

    pub(crate) fn apply_limits(&self, limits: &mut RelayLimits) {
        limits.max_devices = self.max_devices;
        limits.max_devices_per_user = self.max_devices_per_user;
        // Older embedders set these caps directly in RelayOptions. A
        // defaulted TOML field must not silently raise a tighter process
        // limit. Only an unmodified option takes the full configured cap.
        // Incompatible small-256 combinations fail normal validation.
        let bounded = |existing: usize, default: usize, configured: usize| {
            if existing == default {
                configured
            } else {
                existing.min(configured)
            }
        };
        let defaults = RelayLimits::default();
        limits.max_streams_per_device = bounded(
            limits.max_streams_per_device,
            defaults.max_streams_per_device,
            self.max_streams_per_device,
        );
        limits.max_pending_operations = bounded(
            limits.max_pending_operations,
            defaults.max_pending_operations,
            self.max_pending_operations,
        );
        limits.max_pending_operations_per_owner = bounded(
            limits.max_pending_operations_per_owner,
            defaults.max_pending_operations_per_owner,
            self.max_pending_operations_per_owner,
        );
        limits.max_waiting_calls = bounded(
            limits.max_waiting_calls,
            defaults.max_waiting_calls,
            self.max_waiting_calls,
        );
        // An embedder's own stricter value stays, as for the caps above.
        limits.max_waiting_per_exit =
            stricter(limits.max_waiting_per_exit, self.max_waiting_per_exit);
        limits.max_exit_wait = stricter(
            limits.max_exit_wait,
            self.exit_wait_ms.map(Duration::from_millis),
        );
        // Here the larger value is the stricter one.
        limits.new_call_reserve = limits.new_call_reserve.max(self.new_call_reserve);
        limits.share_exit_between_callers = self
            .share_exit_between_callers
            .or(limits.share_exit_between_callers);
        limits.exit_groups = self.exit_groups;
        limits.exit_group_list = Duration::from_millis(self.exit_group_list_ms);
        limits.exit_group_move = self.exit_group_move;
        limits.max_queue_messages = bounded(
            limits.max_queue_messages,
            defaults.max_queue_messages,
            self.max_queue_messages,
        );
        limits.max_queue_bytes = self.max_queue_bytes;
        limits.http_window_kib = self.http_window_kib;
        limits.http_window_large_pool = self.http_window_large_pool;
        limits.http_wide_credit_mib = self.http_wide_credit_mib;
        limits.http_open_reservations = self.http_open_reservations;
        limits.http_open_renew = self.http_open_renew;
        limits.http_open_profile = self.http_open_profile;
        limits.http_body_zstd = self.http_body_zstd;
        limits.http_body_zstd_min_rtt = Duration::from_millis(self.http_body_zstd_min_rtt_ms);
        limits.http_body_zstd_max_busy_percent = self.http_body_zstd_max_busy_percent;
    }

    /// Resolve the authoritative endpoint only when opening a connection.
    /// Offline config checks never open the URL file.
    ///
    /// # Errors
    /// Refuse symlinks, broad permissions, oversized, malformed, or plaintext URLs.
    pub fn redis_endpoint(
        &self,
    ) -> Result<zeroize::Zeroizing<String>, crate::redis_connection::RedisConnectionError> {
        use crate::redis_connection::{RedisConnectionError, RedisTlsMaterialKind, read_material};
        let invalid =
            || RedisConnectionError::InvalidInput("expected one verified rediss:// endpoint");
        let Some(path) = &self.redis_url_path else {
            validate_redis_endpoint(&self.redis_url, self.redis_cluster.as_ref())
                .map_err(|_| invalid())?;
            return Ok(zeroize::Zeroizing::new(self.redis_url.clone()));
        };
        if !self.redis_url.is_empty() {
            return Err(invalid());
        }
        let bytes =
            zeroize::Zeroizing::new(read_material(path, RedisTlsMaterialKind::Endpoint, true)?);
        let text = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
        let url = text
            .strip_suffix("\r\n")
            .or_else(|| text.strip_suffix('\n'))
            .unwrap_or(text);
        validate_redis_endpoint(url, self.redis_cluster.as_ref()).map_err(|_| invalid())?;
        Ok(zeroize::Zeroizing::new(url.to_owned()))
    }

    /// Parse a configuration for the original buffered listener APIs. Use
    /// [`ServeFile::parse`] for a file selecting the unbuffered device path.
    pub fn parse(input: &str) -> Result<Self, ConfigError> {
        let file = ServeFile::parse(input)?;
        if file.device_quiet_tls {
            return Err(ConfigError::Invalid(
                "device_quiet_tls requires ServeFile::parse and its listener startup methods",
            ));
        }
        if file.idle_data_park_seconds > 0 {
            return Err(ConfigError::Invalid(
                "idle_data_park_seconds requires ServeFile::parse and its listener startup methods",
            ));
        }
        Ok(file.config)
    }

    /// Whether this relay serves consumers and devices on listeners of its
    /// own, or as `[embedded]` hands them in.  Only a relay with
    /// `[public]` may do without, by setting none of what they need.
    #[must_use]
    pub fn has_own_listeners(&self) -> bool {
        #[cfg(feature = "public")]
        if self.public.is_some() {
            let jwks = match &self.oidc_jwks_path {
                OidcJwksSource::One(path) => !path.as_os_str().is_empty(),
                OidcJwksSource::Urls(_) => true,
            };
            return jwks
                || self.caller_verification.is_some()
                || !self.oidc_issuer.is_empty()
                || !self.oidc_audience.is_empty()
                || self.consumer_tls_client_ca.is_some()
                || [
                    &self.device_tls_cert_chain,
                    &self.device_tls_private_key,
                    &self.device_tls_client_ca,
                    &self.consumer_tls_cert_chain,
                    &self.consumer_tls_private_key,
                ]
                .iter()
                .any(|path| !path.as_os_str().is_empty())
                || self.cloudfront.is_some()
                || self.protected_proxy.is_some();
        }
        true
    }

    #[cfg(feature = "public")]
    fn validate_public(&self) -> Result<(), ConfigError> {
        let Some(public) = &self.public else {
            return Ok(());
        };
        public
            .validate()
            .map_err(|error| ConfigError::Invalid(error.0))?;
        if self.embedded.is_some() {
            return Err(ConfigError::Invalid(
                "[public] opens a listener, and [embedded] is for a relay that opens none",
            ));
        }
        if self.proxy_terminated.is_some() {
            return Err(ConfigError::Invalid(
                "[public] cannot be combined with [proxy_terminated]",
            ));
        }
        if self.cluster.is_some() && !self.has_own_listeners() {
            return Err(ConfigError::Invalid(
                "[public] with [cluster] needs the relay's own listeners",
            ));
        }
        if self.has_own_listeners() {
            if public.bind == self.consumer_bind || public.bind == self.device_bind {
                return Err(ConfigError::Invalid(
                    "public.bind must differ from consumer_bind and device_bind",
                ));
            }
        } else if self.device_masque
            || self.cloudfront.is_some()
            || self.protected_proxy.is_some()
            || self.http_forward.is_some()
        {
            return Err(ConfigError::Invalid(
                "device_masque, [cloudfront], [protected_proxy] and [http_forward] need the relay's own listeners",
            ));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_inner(false)
    }

    /// The embedded host passes an actual verifier through RelayOptions.
    /// Never relax the file-based path or ignore partial OIDC settings.
    pub(crate) fn validate_embedded_inputs(&self) -> Result<(), ConfigError> {
        let injected_only = self.embedded.is_some()
            && self.caller_verification.is_none()
            && self.oidc_issuer.is_empty()
            && self.oidc_audience.is_empty()
            && matches!(&self.oidc_jwks_path, OidcJwksSource::One(path) if path.as_os_str().is_empty());
        self.validate_inner(injected_only)
    }

    fn validate_inner(&self, injected_only: bool) -> Result<(), ConfigError> {
        #[cfg(feature = "public")]
        self.validate_public()?;
        self.cloudfront_pins()?;
        self.protected_proxy_pins()?;
        if self.device_masque && (self.embedded.is_some() || self.proxy_terminated.is_some()) {
            return Err(ConfigError::Invalid(
                "device_masque requires the relay's own mTLS device listener",
            ));
        }
        #[cfg(not(feature = "http3"))]
        if self.device_masque_congestion != MasqueCongestion::Cubic {
            return Err(ConfigError::Invalid(
                "device_masque_congestion requires the http3 build feature",
            ));
        }
        if !self.device_masque && self.device_masque_congestion != MasqueCongestion::Cubic {
            return Err(ConfigError::Invalid(
                "device_masque_congestion requires device_masque = true",
            ));
        }
        if self.device_tcp_slow_start != Mode::System
            && (self.embedded.is_some()
                || self.proxy_terminated.is_some()
                || !self.has_own_listeners())
        {
            return Err(ConfigError::Invalid(
                "device_tcp_slow_start requires the relay's own device listener",
            ));
        }
        let own_listeners = self.has_own_listeners();
        let uses_oidc = own_listeners
            && !injected_only
            && self
                .caller_verification
                .as_ref()
                .is_none_or(|v| v.uses_oidc());
        if self
            .oidc_issuer
            .starts_with(crate::caller_verification::NAMESPACE_PREFIX)
        {
            return Err(ConfigError::Invalid("reserved OIDC issuer namespace"));
        }
        if let Some(caller) = &self.caller_verification {
            if !own_listeners {
                return Err(ConfigError::Invalid(
                    "caller_verification needs a consumer listener or embedded ingress",
                ));
            }
            caller
                .validate(&self.oidc_issuer, self.consumer_tls_client_ca.is_some())
                .map_err(ConfigError::Invalid)?;
            if !uses_oidc
                && (!self.oidc_issuer.is_empty()
                    || !self.oidc_audience.is_empty()
                    || !matches!(&self.oidc_jwks_path, OidcJwksSource::One(path) if path.as_os_str().is_empty()))
            {
                return Err(ConfigError::Invalid(
                    "OIDC settings with caller_verification require explicit oidc_routes",
                ));
            }
        }
        if !own_listeners && self.device_tcp_congestion != TcpCongestion::System {
            return Err(ConfigError::Invalid(
                "device_tcp_congestion requires the relay's own device listener",
            ));
        }
        if uses_oidc && (self.oidc_issuer.trim().is_empty() || self.oidc_audience.is_empty())
            || self.redis_namespace.trim().is_empty()
            || self.deployment_incarnation.trim().is_empty()
        {
            return Err(ConfigError::Invalid(
                "oidc issuer, audience, Redis settings, and deployment incarnation are required",
            ));
        }
        let redis_tls_material = RedisTlsMaterialPaths {
            root_ca_path: self.redis_tls_root_ca_path.clone(),
            client_cert_path: self.redis_tls_client_cert_path.clone(),
            client_key_path: self.redis_tls_client_key_path.clone(),
        };
        redis_tls_material
            .validate_shape()
            .map_err(ConfigError::Invalid)?;
        if let Some(route) = &self.embedded_namespace_cluster {
            if !injected_only || self.redis_cluster.is_some() || self.redis_url_path.is_some() {
                return Err(ConfigError::Invalid(
                    "namespace cluster requires an injected embedded catalog and a single seed",
                ));
            }
            route
                .validate_endpoint(&self.redis_url)
                .map_err(|_| ConfigError::Invalid("invalid embedded Redis Cluster seed"))?;
        } else if let Some(path) = &self.redis_url_path {
            if !self.redis_url.is_empty() {
                return Err(ConfigError::Invalid(
                    "specify either redis_url or redis_url_path",
                ));
            }
            validate_config_path(path, "redis_url_path")?;
        } else {
            if redis_tls_material.is_configured() && !self.redis_url.starts_with("rediss://") {
                return Err(ConfigError::Invalid(
                    "Redis TLS material requires a rediss:// URL",
                ));
            }
            validate_redis_endpoint(&self.redis_url, self.redis_cluster.as_ref())?;
        }
        if self.redis_namespace.len() > 128 {
            return Err(ConfigError::Invalid(
                "redis_namespace must be at most 128 bytes",
            ));
        }
        // The Redis authority owns this rule and previously applied it only
        // once `connect` ran, after `serve` had already read JWKS material and
        // was about to bind both listeners.  Applying it here means an
        // unusable namespace fails configuration validation instead of startup,
        // and the read-only dry run reaches the same verdict with no network.
        validate_redis_namespace(&self.redis_namespace).map_err(|_| {
            ConfigError::Invalid(
                "redis_namespace must contain 1..=96 ASCII letters, digits, dots, hyphens, or underscores",
            )
        })?;
        if let Some(redis_cluster) = &self.redis_cluster {
            redis_cluster
                .validate()
                .map_err(|_| ConfigError::Invalid("invalid [redis_cluster] profile"))?;
        }
        if self.redis_cluster.is_some() || self.embedded_namespace_cluster.is_some() {
            if self.redis_restart_continuity_seconds.is_some()
                || self.redis_restart_witness_path.is_some()
            {
                return Err(ConfigError::Invalid(
                    "[redis_cluster] cannot use single-run Redis restart continuity or rebind shortcuts",
                ));
            }
            #[cfg(feature = "public")]
            if self.public.is_some() {
                return Err(ConfigError::Invalid(
                    "[redis_cluster] cannot be combined with [public]; the public address store does not use the catalog partition",
                ));
            }
        }
        if uses_oidc {
            self.oidc_jwks_path
                .resolve()
                .map_err(ConfigError::Invalid)?;
        }
        if own_listeners && self.device_tls_client_ca.as_os_str().is_empty() {
            return Err(ConfigError::Invalid("TLS and OIDC paths must not be empty"));
        }
        let listener_tls = [
            &self.device_tls_cert_chain,
            &self.device_tls_private_key,
            &self.consumer_tls_cert_chain,
            &self.consumer_tls_private_key,
        ];
        match &self.embedded {
            None => {
                if self.proxy_terminated.is_none()
                    && own_listeners
                    && listener_tls.iter().any(|path| path.as_os_str().is_empty())
                {
                    return Err(ConfigError::Invalid("TLS and OIDC paths must not be empty"));
                }
            }
            Some(embedded) => {
                embedded.validate()?;
                if self.cluster.is_none() {
                    return Err(ConfigError::Invalid(
                        "[embedded] requires [cluster]: every embedded instance runs in cluster mode",
                    ));
                }
                // An embedded relay opens no listener.  Listener TLS material
                // it would never read is refused, so the file cannot suggest
                // a certificate is in use when it is not.
                if listener_tls.iter().any(|path| !path.as_os_str().is_empty())
                    || self.consumer_tls_client_ca.is_some()
                {
                    return Err(ConfigError::Invalid(
                        "[embedded] opens no public listener: remove device_tls_cert_chain, device_tls_private_key, consumer_tls_cert_chain, consumer_tls_private_key and consumer_tls_client_ca",
                    ));
                }
                // Likewise the metrics listener: only `serve` opens it.  A
                // file that set it would read as if an embedded relay were
                // being scraped there.
                if self.metrics_bind.is_some() {
                    return Err(ConfigError::Invalid(
                        "[embedded] opens no listener: remove metrics_bind; the host process serves the relay's metrics itself",
                    ));
                }
            }
        }
        if let Some(proxy) = &self.proxy_terminated {
            proxy.validate()?;
            if self.embedded.is_some() {
                return Err(ConfigError::Invalid(
                    "[proxy_terminated] cannot be combined with [embedded]",
                ));
            }
            if self.cluster.is_some() {
                return Err(ConfigError::Invalid(
                    "[proxy_terminated] is a single-node profile and cannot be combined with [cluster]",
                ));
            }
            if listener_tls.iter().any(|path| !path.as_os_str().is_empty())
                || self.consumer_tls_client_ca.is_some()
            {
                return Err(ConfigError::Invalid(
                    "[proxy_terminated] has no TLS listener of its own: remove device_tls_cert_chain, device_tls_private_key, consumer_tls_cert_chain, consumer_tls_private_key and consumer_tls_client_ca",
                ));
            }
            if self.metrics_bind.is_some() {
                return Err(ConfigError::Invalid(
                    "[proxy_terminated] uses one listener: remove metrics_bind",
                ));
            }
            if self.device_tcp_congestion != TcpCongestion::System {
                return Err(ConfigError::Invalid(
                    "device_tcp_congestion requires the relay's own device listener",
                ));
            }
        }
        let mut limits = RelayLimits::default();
        self.apply_limits(&mut limits);
        limits.validate()?;
        self.rotation.validate().map_err(ConfigError::Rotation)?;
        if let Some(cluster) = &self.cluster {
            cluster
                .validate_for_serve(
                    &self.node_id,
                    &self.boot_id,
                    &self.redis_namespace,
                    &self.deployment_incarnation,
                )
                .map_err(ConfigError::Invalid)?;
        }
        if let Some(recovery) = &self.recovery {
            recovery.validate(self.redis_cluster.as_ref())?;
            if let Some(id) = &recovery.deployment_id {
                if self.cluster.is_some() || self.redis_cluster.is_none() {
                    return Err(ConfigError::Invalid(
                        "recovery.deployment_id requires [redis_cluster] without [cluster]",
                    ));
                }
                validate_cluster_identifier(id, "recovery.deployment_id")?;
            } else if self.redis_cluster.is_some() && self.cluster.is_none() {
                return Err(ConfigError::Invalid(
                    "single-relay Redis Cluster recovery requires recovery.deployment_id",
                ));
            }
            let selected_tls = RedisTlsMaterialPaths {
                root_ca_path: recovery
                    .redis_tls_root_ca_path
                    .clone()
                    .or_else(|| self.redis_tls_root_ca_path.clone()),
                client_cert_path: recovery
                    .redis_tls_client_cert_path
                    .clone()
                    .or_else(|| self.redis_tls_client_cert_path.clone()),
                client_key_path: recovery
                    .redis_tls_client_key_path
                    .clone()
                    .or_else(|| self.redis_tls_client_key_path.clone()),
            };
            selected_tls
                .validate_shape()
                .map_err(ConfigError::Invalid)?;
            // RecoveryConfig::validate checks any override. Otherwise recovery
            // inherits the already validated inline URL or the same private file.
        }
        if let Some(http_forward) = &self.http_forward {
            let proxy_profile = http_forward
                .profiles
                .iter()
                .any(|id| id == tunnel_http_forward::proxy::PROFILE_ID);
            let embedded_or_proxy_terminated =
                self.embedded.is_some() || self.proxy_terminated.is_some();
            if proxy_profile && embedded_or_proxy_terminated && http_forward.mounts.is_empty() {
                return Err(ConfigError::Invalid(
                    "http-proxy-v1 on [embedded] or [proxy_terminated] requires at least one fixed http_forward.mounts entry",
                ));
            }
            if !http_forward.mounts.is_empty() && !embedded_or_proxy_terminated {
                return Err(ConfigError::Invalid(
                    "http_forward.mounts are available only with [embedded] or [proxy_terminated]",
                ));
            }
            http_forward.exports()?;
        }
        if let Some(seconds) = self.redis_restart_continuity_seconds {
            if !(1..=60).contains(&seconds) {
                return Err(ConfigError::Invalid(
                    "redis_restart_continuity_seconds must be 1..=60",
                ));
            }
            if self.cluster.is_some() {
                return Err(ConfigError::Invalid(
                    "redis_restart_continuity_seconds is for a single relay and cannot be combined with [cluster]",
                ));
            }
        }
        if let Some(path) = &self.redis_restart_witness_path {
            validate_config_path(path, "redis_restart_witness_path must not be empty")?;
            if self.redis_restart_continuity_seconds.is_none() {
                return Err(ConfigError::Invalid(
                    "redis_restart_witness_path needs redis_restart_continuity_seconds",
                ));
            }
        }
        if let Some(metrics) = &self.metrics_bind {
            if !metrics_address_is_private(metrics) {
                return Err(ConfigError::Invalid(
                    "metrics_bind must be a loopback or private address; the metrics listener has no authentication",
                ));
            }
            if *metrics == self.consumer_bind || *metrics == self.device_bind {
                return Err(ConfigError::Invalid(
                    "metrics_bind must differ from consumer_bind and device_bind",
                ));
            }
        }
        if !(1..=tunnel_transport::MAX_LISTENER_CONNECTIONS)
            .contains(&self.listener_max_connections)
        {
            return Err(ConfigError::Invalid(
                "listener_max_connections must be 1..=4096",
            ));
        }
        if self.listener_refusal_margin > tunnel_transport::MAX_REFUSAL_MARGIN {
            return Err(ConfigError::Invalid(
                "listener_refusal_margin must be 0..=256",
            ));
        }
        if !(tunnel_transport::MIN_TURNOVER_MAX_AGE.as_secs()
            ..=tunnel_transport::MAX_TURNOVER_MAX_AGE.as_secs())
            .contains(&self.listener_turnover_max_age_seconds)
        {
            return Err(ConfigError::Invalid(
                "listener_turnover_max_age_seconds must be 1..=3600",
            ));
        }
        if !(1..=tunnel_transport::MAX_TURNOVER_MAX_REQUESTS)
            .contains(&self.listener_turnover_max_requests)
        {
            return Err(ConfigError::Invalid(
                "listener_turnover_max_requests must be 1..=1000000",
            ));
        }
        Ok(())
    }

    /// Descriptor floor for the listeners and upgraded device sockets
    /// (M6-C155/M6-C601). Each of the relay's own two TCP listeners has a
    /// serving pool and refusal margin. MASQUE adds one shared QUIC socket;
    /// its HTTP/2 connections keep a place in the device listener's pool, or
    /// one of a device's, until they are closed. `[public]` has a listener
    /// with a pool of its own and, with `connect.bind`, a second one.
    /// Every admitted device, whichever listener it came through, holds one
    /// control and one data socket, and
    /// scheduled rotation can hold a bounded extra data socket. Redis, peer
    /// and metrics connections need additional descriptors.
    pub fn upgraded_device_descriptor_demand(&self) -> u64 {
        let steady = self.max_devices.saturating_mul(2) as u64;
        let rotation = scheduled_rotations_preparing(self.max_devices) as u64;
        steady.saturating_add(rotation)
    }

    pub fn listener_descriptor_demand(&self) -> u64 {
        let own = if self.has_own_listeners() {
            descriptors::own_listeners(
                self.listener_max_connections as u64,
                self.listener_refusal_margin as u64,
                self.waiting_descriptor_demand(),
                self.device_masque,
            )
        } else {
            0
        };
        descriptors::total(
            own,
            self.public_descriptor_demand(),
            self.upgraded_device_descriptor_demand(),
        )
    }

    /// Connections that wait for a place on one full listener.
    fn waiting_descriptor_demand(&self) -> u64 {
        if self.listener_refusal_margin == 0 {
            return 0;
        }
        tunnel_transport::MAX_WAITING as u64
    }

    /// What the listeners of `[public]` can hold besides devices.
    fn public_descriptor_demand(&self) -> u64 {
        #[cfg(feature = "public")]
        if let Some(public) = &self.public {
            return public.max_connections() as u64;
        }
        0
    }

    /// The startup warning for a soft `RLIMIT_NOFILE` (`None`: unlimited)
    /// below [`Self::listener_descriptor_demand`], or `None` when it fits.
    /// Payload-free: numbers and fixed words only.
    pub fn descriptor_limit_warning(&self, soft_limit: Option<u64>) -> Option<String> {
        let demand = self.listener_descriptor_demand();
        let soft = soft_limit?;
        (soft < demand).then(|| {
            let mut parts = Vec::new();
            if self.has_own_listeners() {
                parts.push(format!(
                    "2 x (listener_max_connections {} + listener_refusal_margin {})",
                    self.listener_max_connections, self.listener_refusal_margin,
                ));
                let waiting = self.waiting_descriptor_demand();
                if waiting > 0 {
                    parts.push(format!("2 x {waiting} connections that wait for a place"));
                }
                if self.device_masque {
                    parts.push("1 MASQUE QUIC socket".to_owned());
                }
            }
            let public = self.public_descriptor_demand();
            if public > 0 {
                parts.push(format!("{public} connections to public addresses"));
            }
            parts.push(format!(
                "2 x max_devices {} + {} transient rotation data sockets",
                self.max_devices,
                scheduled_rotations_preparing(self.max_devices),
            ));
            format!(
                "tunnel-relay warning: open-file soft limit {soft} is below the {demand} descriptors \
                 the listeners and connected devices can hold ({}). Accept will fail \
                 with EMFILE under load. Raise it (ulimit -n, LimitNOFILE=), or lower \
                 max_devices or listener_max_connections.",
                parts.join(" + "),
            )
        })
    }

    /// The startup warning for more places than the computer has MiB of memory
    /// (`None`: unknown), or `None` when they fit.
    ///
    /// Strangers can fill the places with connections that prove nothing. One
    /// takes up to 192 KiB over HTTP/3 and 32 KiB on each TCP listener
    /// (measured with 4,096 of them, docs/relay-capacity.md), so a place for
    /// each MiB gives them a quarter of the memory.
    pub fn listener_memory_warning(&self, memory_mib: Option<u64>) -> Option<String> {
        let places = self.listener_max_connections;
        let memory = memory_mib?;
        (self.has_own_listeners() && places as u64 > memory).then(|| {
            format!(
                "tunnel-relay warning: listener_max_connections {places} is more than this \
                 computer's {memory} MiB of memory. Connections that prove nothing can then \
                 take over a quarter of it. Lower it to {memory} or less.",
            )
        })
    }

    /// The public listeners' connection limit and over-capacity refusal
    /// (task row M6-C153), applied to the consumer and device listeners
    /// separately.
    pub fn listener_capacity(&self) -> tunnel_transport::ListenerCapacity {
        tunnel_transport::ListenerCapacity {
            max_connections: self.listener_max_connections,
            refusal_margin: self.listener_refusal_margin,
            ..tunnel_transport::ListenerCapacity::default()
        }
    }

    /// The consumer listener's connection turnover under pressure (task row
    /// M6-C193).
    pub fn listener_turnover(&self) -> tunnel_transport::ListenerTurnover {
        tunnel_transport::ListenerTurnover {
            max_age: std::time::Duration::from_secs(self.listener_turnover_max_age_seconds),
            max_requests: self.listener_turnover_max_requests,
        }
    }

    /// The listener options `serve` uses: default socket options and the
    /// configured ingress and `http-forward/1` profiles.
    ///
    /// # Errors
    /// An invalid `[http_forward]`, `[cloudfront]` or `[protected_proxy]`
    /// table, pin set or trust-root bundle.
    pub fn listener_options(&self) -> Result<crate::ListenerSocketOptions, ConfigError> {
        Ok(crate::ListenerSocketOptions {
            cloudfront: self.cloudfront_options()?,
            protected_proxy: self.protected_proxy_options()?,
            ..self.base_listener_options()?
        })
    }

    /// From the listener's own key, which its successor has too, and what
    /// tells relays apart that share that key.  A key that cannot be read
    /// fails the start where it is needed.
    #[cfg(feature = "http3")]
    fn device_masque_restart(&self) -> Option<tunnel_masque::RestartSecret> {
        let key = self
            .device_masque
            .then(|| std::fs::read(&self.device_tls_private_key).ok())??;
        let listener = format!("{}\0{}", self.node_id, self.device_bind);
        Some(tunnel_masque::RestartSecret::derive(
            &key,
            listener.as_bytes(),
        ))
    }

    fn consumer_proxy_pins(
        &self,
    ) -> Result<Option<Arc<[tunnel_transport::SpkiSha256]>>, ConfigError> {
        self.caller_verification
            .as_ref()
            .map_or(Ok(None), |verifier| {
                verifier.proxy_pins().map_err(ConfigError::Invalid)
            })
    }

    fn base_listener_options(&self) -> Result<crate::ListenerSocketOptions, ConfigError> {
        let capacity = self.listener_capacity();
        Ok(crate::ListenerSocketOptions {
            consumer_proxy_pins: self.consumer_proxy_pins()?,
            device_masque: self.device_masque,
            device_masque_congestion: self.device_masque_congestion,
            device_follow_network: self.device_follow_network,
            #[cfg(feature = "http3")]
            device_masque_restart: self.device_masque_restart(),
            // M6-C193: only consumer HTTP connections turn over; device
            // control and data sockets never do.
            consumer: tunnel_transport::AcceptedSocketOptions {
                capacity,
                turnover: Some(self.listener_turnover()),
                strangers_make_room: true,
                ..tunnel_transport::AcceptedSocketOptions::default()
            },
            device: tunnel_transport::AcceptedSocketOptions {
                capacity,
                congestion: self.device_tcp_congestion.kernel_name(),
                strangers_make_room: true,
                tcp_start: TcpStart::new(self.device_tcp_slow_start),
                ..tunnel_transport::AcceptedSocketOptions::default()
            },
            http_forward: self
                .http_forward
                .as_ref()
                .map(HttpForwardServeConfig::exports)
                .transpose()?,
            // M6-C67: a relay without `[cluster]` follows its Redis
            // authority in `/readyz`; a cluster relay's readiness is its
            // membership and peer readiness, unchanged.
            authority_readiness: self.cluster.is_none(),
            // M7-C175: every served relay follows its clock offset from Redis.
            clock_offset_health: true,
            // M6-C40: every served relay takes its node's boot fence.
            node_boot_fence: true,
            ..crate::ListenerSocketOptions::default()
        })
    }

    /// Start both listener roles after the caller has constructed the durable
    /// catalog and OIDC verifier.  This helper is intentionally separate from
    /// `check-serve-config`; no command silently starts networking while
    /// checking a file.
    pub async fn start(
        &self,
        options: RelayOptions,
        catalog: tunnel_catalog::SharedCatalog,
        consumer_listener: TcpListener,
        device_listener: TcpListener,
        consumer_tls: Arc<rustls::ServerConfig>,
        device_tls: Arc<rustls::ServerConfig>,
    ) -> Result<crate::RunningRelay, crate::RelayError> {
        self.start_on(
            options,
            catalog,
            PublicListeners::Sockets {
                consumer_listener,
                device_listener,
                consumer_tls,
                device_tls,
                device_quiet_tls: false,
            },
        )
        .await
    }

    async fn start_on(
        &self,
        options: RelayOptions,
        catalog: tunnel_catalog::SharedCatalog,
        listeners: PublicListeners,
    ) -> Result<crate::RunningRelay, crate::RelayError> {
        if self.cluster.is_some() {
            return Err(crate::RelayError::Config(
                "cluster configuration requires ServeConfig::start_with_peer after membership bootstrap"
                    .to_owned(),
            ));
        }
        let mut options = options;
        crate::extension::attach(&mut options);
        if !self.node_id.is_empty() {
            options.node_id = self.node_id.clone();
        }
        if !self.boot_id.is_empty() {
            options.boot_id = self.boot_id.clone();
        }
        if !self.deployment_incarnation.is_empty() {
            options.deployment_incarnation = self.deployment_incarnation.clone();
        }
        self.apply_limits(&mut options.limits);
        options.rotation = self.rotation.clone();
        options.device_follow_network = self.device_follow_network;
        let listener_options = self
            .listener_options()
            .map_err(|error| crate::RelayError::Config(error.to_string()))?;
        crate::Relay::start_on(options, catalog, listeners, None, listener_options).await
    }

    /// Start a cluster-configured relay after the caller has completed the
    /// external checkpoint/membership bootstrap and constructed the private
    /// peer transport. Keeping those trust-boundary inputs explicit prevents
    /// Redis or a config file from silently enrolling a relay.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_with_peer(
        &self,
        options: RelayOptions,
        catalog: tunnel_catalog::SharedCatalog,
        consumer_listener: TcpListener,
        device_listener: TcpListener,
        consumer_tls: Arc<rustls::ServerConfig>,
        device_tls: Arc<rustls::ServerConfig>,
        peer: crate::PeerListenerConfig,
        peer_runtime: Arc<crate::PeerRuntime>,
    ) -> Result<crate::RunningRelay, crate::RelayError> {
        self.start_with_peer_and_listener_options(
            options,
            catalog,
            consumer_listener,
            device_listener,
            consumer_tls,
            device_tls,
            peer,
            peer_runtime,
            self.base_listener_options()
                .map_err(|error| crate::RelayError::Config(error.to_string()))?,
        )
        .await
    }

    /// Start a cluster-configured relay with explicit accepted public
    /// listener socket options.  The normal [`Self::start_with_peer`] path
    /// leaves operating-system socket defaults unchanged.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_with_peer_and_listener_options(
        &self,
        options: RelayOptions,
        catalog: tunnel_catalog::SharedCatalog,
        consumer_listener: TcpListener,
        device_listener: TcpListener,
        consumer_tls: Arc<rustls::ServerConfig>,
        device_tls: Arc<rustls::ServerConfig>,
        peer: crate::PeerListenerConfig,
        peer_runtime: Arc<crate::PeerRuntime>,
        listener_options: crate::ListenerSocketOptions,
    ) -> Result<crate::RunningRelay, crate::RelayError> {
        self.start_on_with_peer(
            options,
            catalog,
            PublicListeners::Sockets {
                consumer_listener,
                device_listener,
                consumer_tls,
                device_tls,
                device_quiet_tls: false,
            },
            peer,
            peer_runtime,
            Some(listener_options),
        )
        .await
    }

    pub(crate) async fn start_on_with_peer(
        &self,
        options: RelayOptions,
        catalog: tunnel_catalog::SharedCatalog,
        listeners: PublicListeners,
        peer: crate::PeerListenerConfig,
        peer_runtime: Arc<crate::PeerRuntime>,
        listener_options: Option<crate::ListenerSocketOptions>,
    ) -> Result<crate::RunningRelay, crate::RelayError> {
        let mut listener_options = match listener_options {
            Some(options) => options,
            None => self
                .base_listener_options()
                .map_err(|error| crate::RelayError::Config(error.to_string()))?,
        };
        // The explicit-options path is used by cluster callers too. Only
        // the serving configuration chooses which proxy to trust.
        listener_options.consumer_proxy_pins = self
            .consumer_proxy_pins()
            .map_err(|error| crate::RelayError::Config(error.to_string()))?;
        if self.cloudfront.is_none() && listener_options.cloudfront.is_some() {
            return Err(crate::RelayError::Config(
                "CloudFront options require [cloudfront] in the serving configuration".into(),
            ));
        }
        if self.protected_proxy.is_none() && listener_options.protected_proxy.is_some() {
            return Err(crate::RelayError::Config(
                "protected proxy options require [protected_proxy] in the serving configuration"
                    .into(),
            ));
        }
        listener_options.cloudfront = self
            .cloudfront_options()
            .map_err(|error| crate::RelayError::Config(error.to_string()))?;
        listener_options.protected_proxy = self
            .protected_proxy_options()
            .map_err(|error| crate::RelayError::Config(error.to_string()))?;
        if listener_options.http_forward.is_none() {
            listener_options.http_forward = self
                .base_listener_options()
                .map_err(|error| crate::RelayError::Config(error.to_string()))?
                .http_forward;
        }
        let mut options = options;
        crate::extension::attach(&mut options);
        if !self.node_id.is_empty() {
            options.node_id = self.node_id.clone();
        }
        if !self.boot_id.is_empty() {
            options.boot_id = self.boot_id.clone();
        }
        if !self.deployment_incarnation.is_empty() {
            options.deployment_incarnation = self.deployment_incarnation.clone();
        }
        self.apply_limits(&mut options.limits);
        options.rotation = self.rotation.clone();
        options.device_follow_network = self.device_follow_network;
        options.cluster = self.cluster.clone();
        crate::Relay::start_on(
            options,
            catalog,
            listeners,
            Some((peer, peer_runtime)),
            listener_options,
        )
        .await
    }

    /// Start the `[proxy_terminated]` single-node relay without a peer
    /// listener. The TLS terminator owns the public HTTPS certificate; the
    /// relay verifies every device socket using the configured device CA and
    /// the protocol key proof bound to `relay_hostnames`.
    ///
    /// # Errors
    /// A configuration without `[proxy_terminated]`, a refused device CA, or
    /// any error of the relay start itself.
    pub async fn start_proxy_terminated(
        &self,
        mut options: RelayOptions,
        catalog: tunnel_catalog::SharedCatalog,
        device_ca_pem: &[u8],
    ) -> Result<crate::RunningRelay, crate::RelayError> {
        let Some(proxy) = &self.proxy_terminated else {
            return Err(crate::RelayError::Config(
                "a proxy-terminated start requires the [proxy_terminated] table".to_owned(),
            ));
        };
        let device_key_proof =
            crate::DeviceKeyProofConfig::new(device_ca_pem, &proxy.relay_hostnames)
                .map_err(|error| crate::RelayError::Config(error.to_string()))?;
        let listener_options = self
            .listener_options()
            .map_err(|error| crate::RelayError::Config(error.to_string()))?;
        crate::extension::attach(&mut options);
        if !self.node_id.is_empty() {
            options.node_id.clone_from(&self.node_id);
        }
        if !self.boot_id.is_empty() {
            options.boot_id.clone_from(&self.boot_id);
        }
        if !self.deployment_incarnation.is_empty() {
            options
                .deployment_incarnation
                .clone_from(&self.deployment_incarnation);
        }
        self.apply_limits(&mut options.limits);
        options.rotation = self.rotation.clone();
        options.device_follow_network = self.device_follow_network;
        options.cluster = None;
        crate::Relay::start_embedded(
            options,
            catalog,
            None,
            listener_options,
            crate::EmbeddedOptions {
                device_key_proof,
                path_prefix: proxy.path_prefix.clone(),
                drop_request_headers: proxy.drop_request_headers.clone(),
                max_connections: self.listener_max_connections.saturating_mul(2),
            },
        )
        .await
    }

    /// Start an `[embedded]` relay: the private peer listener and no public
    /// one (task row E1-05).  The host serves the returned relay's
    /// [`crate::RunningRelay::embedded`] routes.  `device_ca_pem` is the
    /// content of `device_tls_client_ca`; the caller reads it, as it reads
    /// every other trust input.
    ///
    /// # Errors
    /// A configuration without `[embedded]` and `[cluster]`, a device CA
    /// bundle that is refused, or any error of the relay start itself.
    pub async fn start_embedded_with_peer(
        &self,
        options: RelayOptions,
        catalog: tunnel_catalog::SharedCatalog,
        peer: crate::PeerListenerConfig,
        peer_runtime: Arc<crate::PeerRuntime>,
        device_ca_pem: &[u8],
    ) -> Result<crate::RunningRelay, crate::RelayError> {
        self.start_embedded_with_peer_and_http_forward(
            options,
            catalog,
            peer,
            peer_runtime,
            device_ca_pem,
            None,
        )
        .await
    }

    pub(crate) async fn start_embedded_with_peer_and_http_forward(
        &self,
        options: RelayOptions,
        catalog: tunnel_catalog::SharedCatalog,
        peer: crate::PeerListenerConfig,
        peer_runtime: Arc<crate::PeerRuntime>,
        device_ca_pem: &[u8],
        http_forward: Option<crate::HttpForwardExports>,
    ) -> Result<crate::RunningRelay, crate::RelayError> {
        let Some(embedded) = &self.embedded else {
            return Err(crate::RelayError::Config(
                "an embedded start requires the [embedded] table".to_owned(),
            ));
        };
        if self.cluster.is_none() {
            return Err(crate::RelayError::Config(
                "an embedded start requires the [cluster] table".to_owned(),
            ));
        }
        let device_key_proof =
            crate::DeviceKeyProofConfig::new(device_ca_pem, &embedded.relay_hostnames)
                .map_err(|error| crate::RelayError::Config(error.to_string()))?;
        let listener_options = self
            .listener_options()
            .map_err(|error| crate::RelayError::Config(error.to_string()))?;
        let mut options = options;
        crate::extension::attach(&mut options);
        if !self.node_id.is_empty() {
            options.node_id = self.node_id.clone();
        }
        if !self.boot_id.is_empty() {
            options.boot_id = self.boot_id.clone();
        }
        if !self.deployment_incarnation.is_empty() {
            options.deployment_incarnation = self.deployment_incarnation.clone();
        }
        self.apply_limits(&mut options.limits);
        options.rotation = self.rotation.clone();
        options.device_follow_network = self.device_follow_network;
        options.cluster = self.cluster.clone();
        let mut listener_options = listener_options;
        if let Some(http_forward) = http_forward {
            listener_options.http_forward = Some(http_forward);
        }
        crate::Relay::start_embedded(
            options,
            catalog,
            Some((peer, peer_runtime)),
            listener_options,
            crate::EmbeddedOptions {
                device_key_proof,
                path_prefix: embedded.path_prefix.clone(),
                drop_request_headers: embedded.drop_request_headers.clone(),
                // One host listener carries both roles, so it is given what
                // the consumer and device listeners have together.
                max_connections: self.listener_max_connections.saturating_mul(2),
            },
        )
        .await
    }
}

/// The smaller of two optional limits, or the one that is set.
fn stricter<T: Ord>(existing: Option<T>, configured: Option<T>) -> Option<T> {
    match (existing, configured) {
        (Some(existing), Some(configured)) => Some(existing.min(configured)),
        (existing, configured) => existing.or(configured),
    }
}

fn default_consumer_bind() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8443))
}

fn default_proxy_terminated_bind() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8080))
}

fn default_device_bind() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9443))
}

const fn default_http_body_zstd_min_rtt_ms() -> u64 {
    DEFAULT_HTTP_BODY_ZSTD_MIN_RTT.as_millis() as u64
}

const fn default_http_body_zstd_max_busy_percent() -> u8 {
    DEFAULT_HTTP_BODY_ZSTD_MAX_BUSY_PERCENT
}

const fn default_http_open_reservations() -> bool {
    true
}

const fn default_http_body_zstd() -> bool {
    true
}

fn default_max_devices() -> usize {
    RelayLimits::default().max_devices
}

fn default_max_devices_per_user() -> usize {
    16
}

fn default_max_streams_per_device() -> usize {
    RelayLimits::default().max_streams_per_device
}

fn default_max_pending_operations() -> usize {
    RelayLimits::default().max_pending_operations
}

fn default_max_waiting_calls() -> usize {
    DEFAULT_MAX_WAITING_CALLS
}

fn default_max_pending_operations_per_owner() -> usize {
    DEFAULT_MAX_PENDING_OPERATIONS_PER_OWNER
}

fn default_max_queue_messages() -> usize {
    RelayLimits::default().max_queue_messages
}

fn default_http_wide_credit_mib() -> usize {
    DEFAULT_HTTP_WIDE_CREDIT_MIB
}

fn default_listener_max_connections() -> usize {
    tunnel_transport::DEFAULT_MAX_CONCURRENT_HANDSHAKES
}

fn default_listener_refusal_margin() -> usize {
    tunnel_transport::DEFAULT_REFUSAL_MARGIN
}

fn default_listener_turnover_max_age_seconds() -> u64 {
    tunnel_transport::DEFAULT_TURNOVER_MAX_AGE.as_secs()
}

fn default_listener_turnover_max_requests() -> u64 {
    tunnel_transport::DEFAULT_TURNOVER_MAX_REQUESTS
}

fn default_max_queue_bytes() -> usize {
    4 * 1024 * 1024
}

fn validate_cluster_identifier(value: &str, field: &'static str) -> Result<(), ConfigError> {
    tunnel_cluster_runtime::config::validate_cluster_identifier(value, field)
        .map_err(ConfigError::Invalid)
}

fn validate_config_path(path: &Path, field: &'static str) -> Result<(), ConfigError> {
    tunnel_cluster_runtime::config::validate_config_path(path, field).map_err(ConfigError::Invalid)
}

/// Validate the Redis endpoint at the serving boundary.
///
/// The catalog crate also has a low-level constructor used by the disposable
/// local Redis harness.  Keeping that constructor transport-agnostic lets the
/// harness use an ephemeral plaintext Redis process without making plaintext a
/// supported relay deployment profile.  `ServeConfig` is the production
/// boundary, so a relay can only start when Redis TLS is selected explicitly.
fn validate_redis_endpoint(
    endpoint: &str,
    cluster: Option<&RedisClusterConfig>,
) -> Result<(), ConfigError> {
    if let Some(cluster) = cluster {
        return cluster.validate_endpoint(endpoint).map_err(|_| {
            ConfigError::Invalid(
                "[redis_cluster] requires an allow-listed rediss:// endpoint on database 0",
            )
        });
    }
    if endpoint.is_empty()
        || endpoint.len() > 2_048
        || endpoint
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err(ConfigError::Invalid(
            "redis_url must be a bounded rediss:// URL",
        ));
    }
    let Some(authority) = endpoint.strip_prefix("rediss://") else {
        return Err(ConfigError::Invalid(
            "redis_url must use rediss://; plaintext redis:// is only supported by the disposable local test harness, not relay serve",
        ));
    };
    let invalid = || {
        ConfigError::Invalid(
            "redis_url must identify a single verified TLS endpoint and optional database",
        )
    };
    if authority.is_empty() || authority.contains(['#', '?', '\\']) {
        return Err(invalid());
    }
    let url = url::Url::parse(endpoint).map_err(|_| invalid())?;
    let host = url.host_str().ok_or_else(invalid)?;
    let db = url.path().strip_prefix('/').unwrap_or(url.path());
    if host.is_empty()
        || host.contains('%')
        || url.port() == Some(0)
        || (!db.is_empty()
            && (!db.bytes().all(|b| b.is_ascii_digit()) || db.parse::<i64>().is_err()))
    {
        return Err(invalid());
    }
    let host = host.to_ascii_lowercase();
    if (host.ends_with(".cache.amazonaws.com") || host.ends_with(".cache.amazonaws.com.cn"))
        && (!matches!(db, "" | "0")
            || host.starts_with("clustercfg.")
            || host.contains(".serverless.")
            || host.contains("-ro."))
    {
        return Err(ConfigError::Invalid(
            "ElastiCache requires the writable node-based primary endpoint, cluster mode disabled and database 0",
        ));
    }
    Ok(())
}

#[derive(Debug)]
pub enum ConfigError {
    Toml(TomlErrorSummary),
    Rotation(CoreConfigError),
    Invalid(&'static str),
}

/// A redacted TOML failure suitable for operator diagnostics.
///
/// `toml::de::Error` retains the complete input and its `Display` output
/// includes the source line.  Relay configuration can contain credentials or
/// private paths, so the executable keeps only a bounded category, an
/// allow-listed field name when one is available, and a byte-derived location.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TomlErrorSummary {
    category: &'static str,
    field: Option<String>,
    line: Option<usize>,
    column: Option<usize>,
}

pub(crate) fn toml_error_summary(error: &toml::de::Error, input: &str) -> TomlErrorSummary {
    let message = error.message();
    let (category, field) = if let Some(field) = extract_toml_field(message, "unknown field") {
        ("unknown field", Some(field))
    } else if let Some(field) = extract_toml_field(message, "missing field") {
        ("missing field", Some(field))
    } else if let Some(field) = extract_toml_field(message, "duplicate field") {
        ("duplicate field", Some(field))
    } else if message.starts_with("invalid type") {
        ("invalid type", None)
    } else if message.starts_with("invalid value") {
        ("invalid value", None)
    } else if message.starts_with("invalid length") {
        ("invalid length", None)
    } else {
        ("syntax or deserialization error", None)
    };
    let (line, column) = error
        .span()
        .map(|span| toml_error_location(input, span.start))
        .unwrap_or((None, None));
    TomlErrorSummary {
        category,
        field,
        line,
        column,
    }
}

fn extract_toml_field(message: &str, prefix: &str) -> Option<String> {
    let rest = message.strip_prefix(prefix)?.trim_start();
    let quote = rest.as_bytes().first().copied()?;
    if !matches!(quote, b'`' | b'\'') {
        return None;
    }
    let rest = &rest[1..];
    let end = rest.find(char::from(quote))?;
    let field = &rest[..end];
    if field.is_empty()
        || field.len() > 128
        || !field
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return None;
    }
    Some(field.to_owned())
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

impl std::fmt::Display for TomlErrorSummary {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.category)?;
        if let Some(field) = &self.field {
            write!(formatter, " `{field}`")?;
        }
        if let (Some(line), Some(column)) = (self.line, self.column) {
            write!(formatter, " at line {line}, column {column}")?;
        }
        Ok(())
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Toml(error) => write!(formatter, "invalid relay TOML: {error}"),
            Self::Rotation(error) => write!(formatter, "invalid rotation policy: {error}"),
            Self::Invalid(message) => formatter.write_str(message),
        }
    }
}

impl From<OptionsError> for ConfigError {
    fn from(error: OptionsError) -> Self {
        match error {
            OptionsError::Rotation(error) => Self::Rotation(error),
            OptionsError::Invalid(message) => Self::Invalid(message),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Toml(_) => None,
            Self::Rotation(error) => Some(error),
            Self::Invalid(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_toml() -> &'static str {
        r#"
oidc_issuer = "https://issuer.example.test/"
oidc_audience = ["agent-tunnel"]
oidc_jwks_path = "oidc-jwks.json"
redis_url = "rediss://redis.example.test:6379/0"
redis_namespace = "agent-tunnel-test"
deployment_incarnation = "test-incarnation"
device_tls_cert_chain = "device-cert.pem"
device_tls_private_key = "device-key.pem"
device_tls_client_ca = "device-ca.pem"
consumer_tls_cert_chain = "consumer-cert.pem"
consumer_tls_private_key = "consumer-key.pem"
"#
    }

    #[cfg(unix)]
    #[test]
    fn external_only_and_mixed_providers_require_explicit_disjoint_routes() {
        let external = include_str!("../../../examples/caller-relay.toml");
        let file = ServeFile::parse(external).unwrap();
        assert!(file.config.has_own_listeners());
        assert!(file.config.oidc_issuer.is_empty());
        let policy = &external[external.find("[caller_verification]").unwrap()..];
        let mixed = format!("{}\n{policy}", valid_toml());
        assert!(ServeFile::parse(&mixed).is_err());
        let opt_in = |text: &str, route: &str| {
            text.replace(
                "[caller_verification]",
                &format!("[caller_verification]\noidc_routes = ['{route}']"),
            )
        };
        ServeFile::parse(&opt_in(&mixed, "files")).unwrap();
        assert!(ServeFile::parse(&opt_in(&mixed, "streaming")).is_err());
        assert!(ServeFile::parse(&opt_in(external, "files")).is_err());
        assert!(
            ServeFile::parse(
                &external
                    .replace("device-ca.pem", "")
                    .replace("examples/credentials/", "")
            )
            .is_err()
        );
        assert!(
            ServeFile::parse(&external.replace("mode = \"bearer\"", "mode = \"proxy\"")).is_err()
        );
        assert!(
            ServeFile::parse(&valid_toml().replace(
                "https://issuer.example.test/",
                "urn:agentuplink:caller:v1:user:asap:people.example",
            ))
            .is_err()
        );
        let bad = external.replace("kind = \"staff\"", "kind = \"synthetic-private-value\"");
        assert!(
            !ServeFile::parse(&bad)
                .unwrap_err()
                .to_string()
                .contains("synthetic-private-value")
        );
    }

    fn redis_cluster_toml() -> String {
        format!(
            "{}\n[redis_cluster]\npartition = \"east\"\nallowed_hosts = [\"redis.example.test\"]\n",
            valid_toml()
        )
    }

    #[test]
    fn redis_cluster_is_an_explicit_fixed_database_zero_profile() {
        assert!(
            ServeConfig::parse(valid_toml())
                .expect("standalone profile")
                .redis_cluster
                .is_none()
        );

        let cluster =
            ServeConfig::parse(&redis_cluster_toml()).expect("allow-listed Redis Cluster profile");
        let profile = cluster.redis_cluster.expect("explicit cluster profile");
        assert_eq!(profile.partition, "east");
        assert_eq!(profile.allowed_hosts, ["redis.example.test"]);

        let nonzero_database = redis_cluster_toml().replace("6379/0", "6379/1");
        assert!(ServeConfig::parse(&nonzero_database).is_err());

        let unlisted_endpoint =
            redis_cluster_toml().replace("redis.example.test\"]", "other.example.test\"]");
        assert!(ServeConfig::parse(&unlisted_endpoint).is_err());

        let unknown_field = format!("{}unknown = true\n", redis_cluster_toml());
        assert!(ServeConfig::parse(&unknown_field).is_err());
    }

    #[test]
    fn redis_cluster_configuration_endpoint_and_recovery_are_explicit() {
        let hostname = "clustercfg.tenant.use1.cache.amazonaws.com";
        let text = redis_cluster_toml().replace("redis.example.test", hostname);
        let config = ServeConfig::parse(&text).unwrap();
        assert_eq!(
            config.redis_endpoint().unwrap().as_str(),
            format!("rediss://{hostname}:6379/0")
        );
        let recovery = "\n[recovery]\nfence_path = 'east-fence.json'\ntrusted_keys_path = 'recovery-public.json'\n";
        assert!(ServeConfig::parse(&format!("{text}{recovery}")).is_err());
        let checked = format!("{text}{recovery}deployment_id = 'east-deployment'\n");
        let config = ServeConfig::parse(&checked).unwrap();
        assert_eq!(
            config.recovery.unwrap().deployment_id.as_deref(),
            Some("east-deployment")
        );
        for invalid in [
            text.replace(hostname, "tenant-ro.abcdef.use1.cache.amazonaws.com"),
            text.replace(hostname, "tenant.serverless.use1.cache.amazonaws.com"),
            format!("{checked}redis_url = 'rediss://other.example.test:6379/0'\n"),
            format!(
                "{}{recovery}deployment_id = 'east-deployment'\n",
                valid_toml()
            ),
        ] {
            assert!(ServeConfig::parse(&invalid).is_err());
        }
    }

    #[test]
    fn redis_cluster_refuses_single_run_restart_continuity() {
        let config = format!(
            "redis_restart_continuity_seconds = 10\n{}",
            redis_cluster_toml()
        );
        let error = ServeConfig::parse(&config).expect_err("continuity is unsafe for cluster");
        assert!(
            error
                .to_string()
                .contains("single-run Redis restart continuity")
        );
    }

    /// A valid `[embedded]` configuration: `[cluster]`, the device CA, and
    /// no listener TLS material.  `embedded` is the table's body.
    fn embedded_toml(embedded: &str) -> String {
        let base: String = valid_cluster_toml()
            .lines()
            .filter(|line| {
                ![
                    "device_tls_cert_chain",
                    "device_tls_private_key",
                    "consumer_tls_",
                ]
                .iter()
                .any(|listener| line.starts_with(listener))
            })
            .collect::<Vec<_>>()
            .join("\n");
        format!("{base}\n\n[embedded]\n{embedded}\n")
    }

    fn proxy_terminated_toml(proxy: &str) -> String {
        let base = valid_toml()
            .lines()
            .filter(|line| {
                ![
                    "device_tls_cert_chain",
                    "device_tls_private_key",
                    "consumer_tls_cert_chain",
                    "consumer_tls_private_key",
                ]
                .iter()
                .any(|listener| line.starts_with(listener))
            })
            .collect::<Vec<_>>()
            .join("\n");
        format!(
            "{base}\n\n[proxy_terminated]\nbind = \"127.0.0.1:8080\"\nrelay_hostnames = [\"relay.example.test\"]\ntrusted_proxy_cidrs = [\"127.0.0.1/32\"]\n{proxy}\n"
        )
    }

    #[test]
    fn proxy_terminated_is_an_opt_in_single_node_http1_profile() {
        let config = ServeConfig::parse(&proxy_terminated_toml("")).expect("proxy profile");
        let proxy = config.proxy_terminated.as_ref().expect("profile table");
        assert!(config.cluster.is_none());
        assert!(config.embedded.is_none());
        assert!(config.has_own_listeners());
        assert_eq!(proxy.bind, "127.0.0.1:8080".parse().unwrap());
        assert_eq!(proxy.relay_hostnames, ["relay.example.test"]);
        let networks = proxy.trusted_proxy_networks();
        assert!(networks[0].contains("127.0.0.1".parse().unwrap()));
        assert!(!networks[0].contains("127.0.0.2".parse().unwrap()));

        for (input, refusal) in [
            (
                proxy_terminated_toml("").replace(
                    "relay_hostnames = [\"relay.example.test\"]",
                    "relay_hostnames = []",
                ),
                "relay_hostnames",
            ),
            (
                proxy_terminated_toml("").replace("127.0.0.1/32", "0.0.0.0/0"),
                "trusted_proxy_cidrs",
            ),
            (
                proxy_terminated_toml("").replace("127.0.0.1/32", "not-a-cidr"),
                "trusted_proxy_cidrs",
            ),
            (
                proxy_terminated_toml("").replace("127.0.0.1:8080", "0.0.0.0:0"),
                "nonzero port",
            ),
        ] {
            let error = ServeConfig::parse(&input).unwrap_err().to_string();
            assert!(error.contains(refusal), "{input}: {error}");
        }
    }

    #[test]
    fn proxy_terminated_refuses_cluster_and_unread_listener_settings() {
        let embedded = format!(
            "{}\n\n[proxy_terminated]\nrelay_hostnames = [\"relay.example.test\"]\ntrusted_proxy_cidrs = [\"127.0.0.1/32\"]\n",
            embedded_toml("relay_hostnames = [\"relay.example.test\"]")
        );
        let error = ServeConfig::parse(&embedded).unwrap_err().to_string();
        assert!(
            error.contains("proxy_terminated") || error.contains("embedded"),
            "{error}"
        );

        let listener_tls = format!(
            "device_tls_cert_chain = \"ignored.pem\"\n{}",
            proxy_terminated_toml("")
        );
        let error = ServeConfig::parse(&listener_tls).unwrap_err().to_string();
        assert!(error.contains("no TLS listener"), "{error}");
    }

    #[test]
    fn masque_requires_an_explicit_direct_device_listener() {
        let default = ServeConfig::parse(valid_toml()).unwrap();
        assert!(!default.listener_options().unwrap().device_masque);
        let enabled =
            ServeConfig::parse(&format!("device_masque = true\n{}", valid_toml())).unwrap();
        assert!(enabled.listener_options().unwrap().device_masque);
        assert_eq!(enabled.device_masque_congestion, MasqueCongestion::Cubic);
        let bbr = format!("device_masque_congestion = \"bbr\"\n{}", valid_toml());
        assert!(
            ServeConfig::parse(&bbr)
                .unwrap_err()
                .to_string()
                .contains("device_masque_congestion")
        );
        let bbr = ServeConfig::parse(&format!("device_masque = true\n{bbr}"));
        #[cfg(feature = "http3")]
        assert_eq!(
            bbr.unwrap()
                .listener_options()
                .unwrap()
                .device_masque_congestion,
            MasqueCongestion::Bbr
        );
        #[cfg(not(feature = "http3"))]
        assert!(bbr.unwrap_err().to_string().contains("http3 build feature"));
        let embedded = embedded_toml("relay_hostnames = [\"relay.example.test\"]");
        let rejected =
            ServeConfig::parse(&format!("device_masque = true\n{embedded}")).unwrap_err();
        assert!(rejected.to_string().contains("device_masque"));
    }

    #[cfg(not(feature = "http3"))]
    #[test]
    fn embedded_peers_default_to_http2_and_refuse_http3() {
        let config = embedded_toml("relay_hostnames = [\"relay.example.test\"]");
        let cluster = ServeConfig::parse(&config)
            .unwrap()
            .cluster
            .expect("the table");
        assert_eq!(cluster.peer_transport, [PeerCarrier::Http2]);
        assert_eq!(cluster.accepted_peer_transports(), [PeerCarrier::Http2]);

        for field in ["peer_transport", "peer_accept"] {
            let config =
                config.replacen("[cluster]", &format!("[cluster]\n{field} = \"http3\""), 1);
            let error = ServeConfig::parse(&config).unwrap_err();
            assert!(error.to_string().contains("http3 build feature"));
        }
    }

    #[cfg(feature = "http3")]
    #[test]
    fn relays_use_http3_between_them_unless_configured() {
        let cluster = |settings: &str| {
            let table = format!("[cluster]\n{settings}");
            ServeConfig::parse(&valid_cluster_toml().replacen("[cluster]", &table, 1))
                .map(|config| config.cluster.expect("the table"))
        };
        let today = cluster("").unwrap();
        assert_eq!(today.peer_transport, [PeerCarrier::Http3]);
        assert_eq!(today.accepted_peer_transports(), [PeerCarrier::Http3]);
        assert_eq!(today.peer_congestion, MasqueCongestion::Cubic);

        // A relay accepts what it uses, and only that, unless told otherwise.
        let plain = cluster("peer_transport = \"http1-plain\"\npeer_congestion = \"bbr\"");
        let plain = plain.unwrap();
        assert_eq!(plain.accepted_peer_transports(), [PeerCarrier::Http1Plain]);
        assert_eq!(plain.peer_congestion, MasqueCongestion::Bbr);
        let moving = cluster("peer_accept = [\"http3\", \"http2\"]").unwrap();
        assert_eq!(moving.peer_transport, [PeerCarrier::Http3]);
        assert_eq!(
            moving.accepted_peer_transports(),
            [PeerCarrier::Http3, PeerCarrier::Http2]
        );

        // A list keeps its order, and all of it is accepted.
        let list = cluster("peer_transport = [\"http2\", \"http3\"]").unwrap();
        assert_eq!(
            list.peer_transport,
            [PeerCarrier::Http2, PeerCarrier::Http3]
        );
        assert_eq!(list.accepted_peer_transports(), list.peer_transport);

        // A relay inside a host's own server is configured the same way.
        let embedded = embedded_toml("relay_hostnames = [\"relay.example.test\"]").replacen(
            "[cluster]",
            "[cluster]\npeer_transport = [\"http2-plain\", \"http2\"]",
            1,
        );
        let embedded = ServeConfig::parse(&embedded).unwrap();
        assert_eq!(
            embedded.cluster.expect("the table").peer_transport,
            [PeerCarrier::Http2Plain, PeerCarrier::Http2]
        );

        for refused in [
            "peer_transport = \"http\"",
            "peer_transport = []",
            "peer_transport = [\"http3\", \"http4\"]",
            "peer_transport = [\"http3\", \"http3\"]",
            "peer_transport = 3",
            "peer_accept = [\"tcp\"]",
            "peer_accept = []",
        ] {
            assert!(cluster(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn device_quiet_tls_is_opt_in_and_only_for_the_device_listener() {
        for (setting, enabled) in [
            ("", false),
            ("device_quiet_tls = false", false),
            ("device_quiet_tls = true", true),
        ] {
            let input = format!("{setting}\n{}", valid_toml());
            let file = ServeFile::parse(&input).unwrap();
            assert_eq!(file.device_quiet_tls(), enabled);
            // The legacy parse-and-start API cannot silently discard an opt-in.
            assert_eq!(ServeConfig::parse(&input).is_err(), enabled);
        }
        let park = ServeFile::parse(&format!("idle_data_park_seconds = 30\n{}", valid_toml()))
            .expect("park opt-in");
        assert_eq!(park.idle_data_park_seconds(), 30);
        assert!(
            ServeConfig::parse(&format!("idle_data_park_seconds = 30\n{}", valid_toml())).is_err()
        );
        assert!(
            ServeFile::parse(&format!("idle_data_park_seconds = 86401\n{}", valid_toml())).is_err()
        );
        assert_eq!(
            ServeFile::parse(valid_toml())
                .expect("default file")
                .idle_data_park_seconds(),
            0
        );
        for settings in [
            "device_quiet_tls = 1",
            "device_quiet_tls = true\ndevice_quiet_tls = false",
            "device_quiet_tls = true\nunknown_option = true",
        ] {
            let input = format!("{settings}\n{}", valid_toml());
            assert!(ServeFile::parse(&input).is_err());
        }
        let embedded = embedded_toml("relay_hostnames = [\"relay.example.test\"]");
        let error = ServeFile::parse(&format!("device_quiet_tls = true\n{embedded}")).unwrap_err();
        assert!(error.to_string().contains("device_quiet_tls"), "{error}");
    }

    #[cfg(feature = "public")]
    #[test]
    fn device_quiet_tls_requires_more_than_a_public_only_listener() {
        let public = include_str!("../../../examples/public-relay.toml");
        for setting in ["", "device_quiet_tls = false"] {
            let input = format!("{setting}\n{public}");
            let file = ServeFile::parse(&input).expect("public addresses only");
            assert!(!file.config.has_own_listeners());
            assert!(!file.device_quiet_tls());
            ServeConfig::parse(&input).expect("buffered configuration");
        }
        let input = format!("device_quiet_tls = true\n{public}");
        let error = ServeFile::parse(&input).unwrap_err();
        assert!(
            error.to_string().contains("device_quiet_tls requires"),
            "{error}"
        );
    }

    #[test]
    fn device_quiet_tls_keeps_cluster_settings_and_strict_validation() {
        let input = format!("device_quiet_tls = true\n{}", valid_cluster_toml());
        let file = ServeFile::parse(&input).expect("cluster with device listeners");
        assert!(file.device_quiet_tls());
        assert_eq!(file.config.node_id, "relay-a");
        assert_eq!(file.config.cluster.unwrap().deployment_id, "deployment-a");

        let limits = format!("max_devices = 0\n{input}");
        assert!(ServeFile::parse(&limits).is_err());
        let unknown = format!("{input}\nunknown_option = \"fixture-value\"");
        let error = ServeFile::parse(&unknown).unwrap_err().to_string();
        assert!(error.contains("unknown field"), "{error}");
        assert!(!error.contains("fixture-value"));
    }

    #[test]
    fn device_tcp_slow_start_is_opt_in_and_needs_the_own_listener() {
        for text in [
            valid_toml().to_owned(),
            format!("device_tcp_slow_start = \"system\"\n{}", valid_toml()),
        ] {
            let config = ServeConfig::parse(&text).unwrap();
            assert_eq!(config.device_tcp_slow_start, Mode::System);
            let options = config.listener_options().unwrap();
            assert!(!options.device.tcp_start.is_configured());
        }
        let on = format!("device_tcp_slow_start = \"until-loss\"\n{}", valid_toml());
        let options = ServeConfig::parse(&on).unwrap().listener_options().unwrap();
        assert!(options.device.tcp_start.is_configured());
        assert!(!options.consumer.tcp_start.is_configured());
        assert!(ServeConfig::parse(&on.replace("until-loss", "reno")).is_err());
        let embedded = embedded_toml("relay_hostnames = [\"relay.example.test\"]");
        let error = ServeConfig::parse(&format!(
            "device_tcp_slow_start = \"until-loss\"\n{embedded}"
        ))
        .unwrap_err();
        assert!(
            error.to_string().contains("device_tcp_slow_start"),
            "{error}"
        );
    }

    /// A relay with `[public]` alone has no device listener.
    #[cfg(feature = "public")]
    #[test]
    fn device_tcp_slow_start_is_refused_with_public_alone() {
        let public = include_str!("../../../examples/public-relay.toml");
        ServeConfig::parse(public).expect("the example");
        let on = format!("device_tcp_slow_start = \"until-loss\"\n{public}");
        let error = ServeConfig::parse(&on).unwrap_err();
        assert!(
            error.to_string().contains("device_tcp_slow_start"),
            "{error}"
        );
    }

    fn origin_profile(pins: &str) -> String {
        format!(
            "\n[cloudfront]\norigin_client_ca = \"edge-ca.pem\"\norigin_client_spki_sha256 = [{pins}]\n"
        )
    }

    #[test]
    fn cloudfront_profile_is_explicit_file_free_and_websocket_only() {
        let direct = ServeConfig::parse(valid_toml()).unwrap();
        assert!(direct.cloudfront.is_none());
        assert!(direct.listener_options().unwrap().cloudfront.is_none());
        let pin_a = "ab".repeat(32);
        let pin_b = "cd".repeat(32);
        let profile = origin_profile(&format!(r#""{pin_a}", "{pin_b}""#));
        for base in [valid_toml().to_owned(), valid_cluster_toml().to_owned()] {
            let config = ServeConfig::parse(&format!("{base}{profile}")).unwrap();
            let pins = config.cloudfront_pins().unwrap().unwrap();
            assert_eq!(pins[0].as_bytes(), &[0xab; 32]);
            assert_eq!(pins[1].as_bytes(), &[0xcd; 32]);
            // Only startup requires concrete CA files.
            assert!(config.listener_options().is_err());
        }
        let embedded = embedded_toml("relay_hostnames = [\"relay.example.test\"]");
        for base in [embedded, format!("device_masque = true\n{}", valid_toml())] {
            let error = ServeConfig::parse(&format!("{base}{profile}")).unwrap_err();
            assert!(error.to_string().contains("[cloudfront]"));
        }
    }

    #[test]
    fn cloudfront_requires_a_separate_issuer_and_bounded_distinct_pins() {
        let pin = format!("\"{}\"", "ad".repeat(32));
        let valid = origin_profile(&pin);
        let base = valid_toml();
        assert!(ServeConfig::parse(&format!("{base}{valid}")).is_ok());
        for malformed in [
            origin_profile(""),
            origin_profile("\"bad-pin-value\""),
            origin_profile(&pin.to_ascii_uppercase()),
            origin_profile(&format!("{pin}, {pin}")),
            origin_profile(&format!("{pin}, {pin}, {pin}")),
            valid.replace("edge-ca.pem", ""),
            valid.replace("edge-ca.pem", "device-ca.pem"),
            valid.replace("origin_client_ca", "unknown_ca"),
            valid.replace("origin_client_spki_sha256", "server_pin"),
            format!("{valid}allow_untrusted_headers = true\n"),
        ] {
            let error = ServeConfig::parse(&format!("{base}{malformed}")).unwrap_err();
            assert!(!error.to_string().contains("bad-pin-value"));
        }
    }

    fn protected_proxy_profile(pin: &str, format: &str) -> String {
        format!(
            "\n[protected_proxy]\nlast_hop_client_ca = \"last-hop-ca.pem\"\nlast_hop_spki_sha256 = [{pin}]\nviewer_certificate_format = \"{format}\"\n"
        )
    }

    #[test]
    fn protected_proxy_profile_is_explicit_file_free_and_websocket_only() {
        let direct = ServeConfig::parse(valid_toml()).unwrap();
        assert!(direct.protected_proxy.is_none());
        assert!(direct.listener_options().unwrap().protected_proxy.is_none());

        let pin = format!("\"{}\"", "ab".repeat(32));
        let profile = protected_proxy_profile(&pin, "rfc9440");
        let config = ServeConfig::parse(&format!("{}{profile}", valid_toml())).unwrap();
        assert_eq!(
            config.protected_proxy_pins().unwrap().unwrap()[0].as_bytes(),
            &[0xab; 32]
        );
        assert_eq!(
            config
                .protected_proxy
                .as_ref()
                .unwrap()
                .viewer_certificate_format,
            crate::ViewerCertificateFormat::Rfc9440
        );
        // Structural config validation does not read credential files.
        assert!(config.listener_options().is_err());

        let embedded = embedded_toml("relay_hostnames = [\"relay.example.test\"]");
        for base in [embedded, format!("device_masque = true\n{}", valid_toml())] {
            assert!(ServeConfig::parse(&format!("{base}{profile}")).is_err());
        }
        let edge_pin = format!("\"{}\"", "cd".repeat(32));
        let cloudfront = origin_profile(&edge_pin);
        assert!(ServeConfig::parse(&format!("{}{cloudfront}{profile}", valid_toml())).is_err());
    }

    #[test]
    fn protected_proxy_key_proof_requires_an_explicit_bounded_destination() {
        let example = include_str!("../../../examples/protected-proxy-relay.toml");
        for name in ["rfc9440", "cloudfront"] {
            let base = example.replace("\"rfc9440\"", &format!("\"{name}\""));
            let single = ServeConfig::parse(&base).unwrap();
            assert!(
                single
                    .protected_proxy
                    .unwrap()
                    .key_proof_relay_hostnames
                    .is_none()
            );
            let with = |hosts: &str| {
                ServeConfig::parse(&format!("{base}\nkey_proof_relay_hostnames = {hosts}\n"))
            };
            let dual = with("[\"relay.example.test\"]").unwrap();
            assert_eq!(
                dual.protected_proxy
                    .unwrap()
                    .key_proof_relay_hostnames
                    .unwrap(),
                ["relay.example.test"]
            );
            for malformed in ["[]", "[\"\"]", "[\"relay.example.test:443\"]", "[\"*\"]"] {
                assert!(with(malformed).is_err());
            }
            let many = vec!["\"relay.example.test\""; crate::MAX_KEY_PROOF_HOSTNAMES + 1].join(",");
            assert!(with(&format!("[{many}]")).is_err());
        }
    }

    #[test]
    fn protected_proxy_rejects_bad_pins_modes_and_shared_ca_path() {
        let pin = format!("\"{}\"", "ad".repeat(32));
        let valid = protected_proxy_profile(&pin, "cloudfront");
        let base = valid_toml();
        assert!(ServeConfig::parse(&format!("{base}{valid}")).is_ok());
        for malformed in [
            protected_proxy_profile("", "rfc9440"),
            protected_proxy_profile("\"bad-pin-value\"", "rfc9440"),
            protected_proxy_profile(&pin.to_ascii_uppercase(), "rfc9440"),
            protected_proxy_profile(&format!("{pin}, {pin}"), "rfc9440"),
            protected_proxy_profile(&pin, "unknown"),
            valid.replace("last-hop-ca.pem", "device-ca.pem"),
            valid.replace("last_hop_spki_sha256", "last_hop_spki_pin"),
            format!("{valid}allow_untrusted_headers = true\n"),
        ] {
            match ServeConfig::parse(&format!("{base}{malformed}")) {
                Ok(_) => panic!("malformed protected proxy profile was accepted"),
                Err(error) => assert!(!error.to_string().contains("bad-pin-value")),
            }
        }
    }

    #[test]
    fn an_embedded_table_needs_no_listener_tls_material() {
        let config = ServeConfig::parse(&embedded_toml(
            "relay_hostnames = [\"relay.example.test\"]\npath_prefix = \"/tunnel\"",
        ))
        .expect("embedded configuration");
        let embedded = config.embedded.expect("embedded table");
        assert_eq!(embedded.relay_hostnames, ["relay.example.test"]);
        assert_eq!(embedded.path_prefix.as_deref(), Some("/tunnel"));
        assert!(config.device_tls_cert_chain.as_os_str().is_empty());
        assert_eq!(config.device_tls_client_ca, PathBuf::from("device-ca.pem"));

        let rootless =
            ServeConfig::parse(&embedded_toml("relay_hostnames = [\"relay.example.test\"]"))
                .expect("the prefix is optional");
        assert_eq!(rootless.embedded.expect("table").path_prefix, None);
    }

    /// `metrics_bind` names a listener only `serve` opens.  Beside
    /// `[embedded]` it would never be bound, so it is refused like the
    /// listener TLS material rather than silently ignored.
    #[test]
    fn an_embedded_table_refuses_metrics_bind() {
        let embedded = embedded_toml("relay_hostnames = [\"relay.example.test\"]");
        ServeConfig::parse(&embedded).expect("valid without metrics_bind");
        let error = ServeConfig::parse(&format!("metrics_bind = \"127.0.0.1:9100\"\n{embedded}"))
            .expect_err("metrics_bind beside [embedded] must be refused");
        assert!(error.to_string().contains("remove metrics_bind"), "{error}");
    }

    /// `embedded.drop_request_headers`: the built-in list when absent, nothing
    /// when written empty, bounded lower-case names, and never a header the
    /// relay reads or decides on.
    #[test]
    fn embedded_drop_request_headers_are_explicit_bounded_and_narrow() {
        let parse = |list: &str| {
            ServeConfig::parse(&embedded_toml(&format!(
                "relay_hostnames = [\"relay.example.test\"]\ndrop_request_headers = [{list}]"
            )))
        };
        let default =
            ServeConfig::parse(&embedded_toml("relay_hostnames = [\"relay.example.test\"]"))
                .expect("without the key");
        let default = default.embedded.expect("table").drop_request_headers;
        assert_eq!(default, DEFAULT_EMBEDDED_DROP_REQUEST_HEADERS);
        // The built-in list is itself a list the relay accepts.
        assert_eq!(embedded_drop_request_headers_refusal(&default), None);
        // Written empty, nothing is dropped; a written list replaces the
        // built-in one.
        assert!(
            parse("")
                .expect("an empty list")
                .embedded
                .expect("table")
                .drop_request_headers
                .is_empty()
        );
        assert_eq!(
            parse("\"x-request-id\"")
                .expect("one name")
                .embedded
                .expect("table")
                .drop_request_headers,
            ["x-request-id"]
        );
        let accepted = parse(
            "\"x-forwarded-for\", \"x-forwarded-proto\", \"x-request-id\", \"via\", \"forwarded\", \"traceparent\", \"tracestate\"",
        )
        .expect("a load balancer's headers");
        assert_eq!(
            accepted.embedded.expect("table").drop_request_headers.len(),
            7
        );
        for refused in [
            "authorization",
            "host",
            "cookie",
            "origin",
            "accept",
            "content-type",
            "content-length",
            "content-encoding",
            "mcp-protocol-version",
            "mcp-method",
            "mcp-param-name",
            "mcp-session-id",
            "last-event-id",
            "acp-session-id",
            "tunnel-principal-binding",
            "x-agent-tunnel-probe",
            "connection",
            "keep-alive",
            "upgrade",
            "te",
            "trailer",
            "transfer-encoding",
            "expect",
            "sec-websocket-key",
            "proxy-authorization",
            "X-Forwarded-For",
            "",
            "x forwarded",
            "x-forwarded-for:",
        ] {
            let error = parse(&format!("\"{refused}\""))
                .expect_err(&format!("{refused:?} must be refused"));
            assert!(
                error.to_string().contains("drop_request_headers"),
                "{refused:?}: {error}"
            );
        }
        assert!(parse(&format!("\"{}\"", "x".repeat(65))).is_err());
        assert!(parse(&format!("\"{}\"", "x".repeat(64))).is_ok());
        assert!(parse("\"via\", \"via\"").is_err());
        let names = |count: usize| {
            (0..count)
                .map(|index| format!("\"x-drop-{index}\""))
                .collect::<Vec<_>>()
                .join(", ")
        };
        assert!(parse(&names(32)).is_ok());
        assert!(parse(&names(33)).is_err());
    }

    #[test]
    fn an_embedded_table_requires_cluster_and_refuses_listener_tls() {
        // Listener TLS material beside [embedded] would never be read.
        let with_listener_tls = format!(
            "{}\n\n[embedded]\nrelay_hostnames = [\"relay.example.test\"]\n",
            valid_cluster_toml()
        );
        let error = ServeConfig::parse(&with_listener_tls).expect_err("listener TLS refused");
        assert!(
            error.to_string().contains("opens no public listener"),
            "{error}"
        );

        // Every embedded instance runs in cluster mode.
        let single = "oidc_issuer = \"https://issuer.example.test/\"\noidc_audience = [\"agent-tunnel\"]\noidc_jwks_path = \"oidc-jwks.json\"\nredis_url = \"rediss://redis.example.test:6379/0\"\nredis_namespace = \"agent-tunnel-test\"\ndeployment_incarnation = \"test-incarnation\"\ndevice_tls_client_ca = \"device-ca.pem\"\n\n[embedded]\nrelay_hostnames = [\"relay.example.test\"]\n";
        let error = ServeConfig::parse(single).expect_err("cluster required");
        assert!(error.to_string().contains("requires [cluster]"), "{error}");
    }

    #[test]
    fn embedded_hostnames_and_prefix_are_bounded() {
        for embedded in [
            "relay_hostnames = []",
            "relay_hostnames = [\"relay.example.test:443\"]",
            "relay_hostnames = [\"https://relay.example.test\"]",
            "relay_hostnames = [\"relay.example.test\"]\npath_prefix = \"/\"",
            "relay_hostnames = [\"relay.example.test\"]\npath_prefix = \"tunnel\"",
            "relay_hostnames = [\"relay.example.test\"]\npath_prefix = \"/tunnel/\"",
            "relay_hostnames = [\"relay.example.test\"]\npath_prefix = \"/a/../b\"",
            "relay_hostnames = [\"relay.example.test\"]\nunknown = true",
        ] {
            assert!(
                ServeConfig::parse(&embedded_toml(embedded)).is_err(),
                "{embedded} must be refused"
            );
        }
        let many = (0..17)
            .map(|index| format!("\"relay-{index}.example.test\""))
            .collect::<Vec<_>>()
            .join(", ");
        assert!(
            ServeConfig::parse(&embedded_toml(&format!("relay_hostnames = [{many}]"))).is_err()
        );
    }

    #[test]
    fn a_listener_relay_still_requires_its_tls_material() {
        for missing in [
            "device_tls_cert_chain",
            "device_tls_private_key",
            "consumer_tls_cert_chain",
            "consumer_tls_private_key",
        ] {
            let toml: String = valid_toml()
                .lines()
                .filter(|line| !line.starts_with(missing))
                .collect::<Vec<_>>()
                .join("\n");
            let error = ServeConfig::parse(&toml).expect_err("listener TLS material required");
            assert!(
                error
                    .to_string()
                    .contains("TLS and OIDC paths must not be empty"),
                "{missing}: {error}"
            );
        }
        let toml: String = valid_toml()
            .lines()
            .filter(|line| !line.starts_with("device_tls_client_ca"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(ServeConfig::parse(&toml).is_err());
    }

    #[test]
    fn redis_membership_requires_explicit_exclusive_private_tcp_configuration() {
        let base = format!(
            r#"{}
node_id = "relay-a"
[cluster]
deployment_id = "deployment-a"
peer_bind = "0.0.0.0:8788"
peer_transport = "http2"
membership_record_lifetime_seconds = 30
membership_refresh_seconds = 8
membership_reconcile_seconds = 2
[cluster.endpoint_policy]
allowed_ports = [8788]
[cluster.redis_membership]
advertise = "10.0.0.2:8788"
"#,
            valid_toml()
        );
        ServeConfig::parse(&base).expect("no external signer, CA or checkpoint endpoint");
        for invalid in [
            base.replace("10.0.0.2", "192.0.2.1"),
            base.replace("10.0.0.2:8788", "10.0.0.2:8777"),
            base.replace("http2", "http3"),
            base.replace("seconds = 8", "seconds = 18"),
            base.replace("[cluster]", "[cluster]\npeer_tls_private_key = 'peer.pem'"),
            base.replace(
                "[cluster]",
                "[cluster]\ncheckpoint_authority_endpoint = 'https://example.test'",
            ),
            base.split("[cluster.redis_membership]")
                .next()
                .unwrap()
                .to_owned(),
        ] {
            assert!(ServeConfig::parse(&invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn embedded_namespace_cluster_checks_managed_seed_without_weakening_standalone() {
        let build = |url: &str| {
            EmbeddedRedisClusterBuilder::new(url, "test", "incarnation", "relay-a")
                .with_peer_bind("0.0.0.0:8788".parse().unwrap())
                .with_peer_advertise("10.0.0.2:8788".parse().unwrap())
                .with_relay_hostnames(vec!["relay.example.test".into()])
                .with_device_ca_path("device-ca.pem")
        };
        let route = RedisClusterNamespaceConfig::new("tenant.use1.cache.amazonaws.com").unwrap();
        let url = "rediss://clustercfg.cluster.tenant.use1.cache.amazonaws.com:6379/0";
        assert!(build(url).build().is_err());
        let mut config = build(url)
            .with_namespace_cluster(route.clone())
            .build()
            .unwrap();
        assert!(config.validate().is_err());
        assert!(!config.embedded_peer_join_grace);
        config.redis_url_path = Some("redis.txt".into());
        assert!(config.validate_embedded_inputs().is_err());
        for invalid in [
            url.replace("tenant", "other"),
            url.replace("/0", "/1"),
            url.replace("rediss", "redis"),
            url.replace("cluster.", "cluster-ro."),
        ] {
            assert!(
                build(&invalid)
                    .with_namespace_cluster(route.clone())
                    .build()
                    .is_err()
            );
        }
    }

    #[test]
    fn typed_embedded_redis_builder_uses_existing_validation_without_key_files() {
        let config = EmbeddedRedisClusterBuilder::new(
            "rediss://redis.example.test:6379/0",
            "agent-tunnel-test",
            "incarnation-a",
            "relay-a",
        )
        .with_peer_bind("0.0.0.0:8788".parse().unwrap())
        .with_peer_advertise("10.0.0.2:8788".parse().unwrap())
        .with_allowed_peer_ports(vec![8788, 8789, 8790])
        .with_peer_join_grace()
        .with_relay_hostnames(vec!["relay.example.test".into()])
        .with_device_ca_path("device-ca.pem")
        .with_drop_request_headers(vec!["x-forwarded-for".into(), "traceparent".into()])
        .build()
        .expect("typed embedded cluster config");
        assert!(config.embedded_peer_join_grace);

        assert!(
            config.validate().is_err(),
            "standalone startup still needs OIDC"
        );
        let mut partial = config.clone();
        partial.oidc_issuer = "https://issuer.example.test/".into();
        assert!(partial.validate_embedded_inputs().is_err());
        assert_eq!(config.node_id, "relay-a");
        assert_eq!(config.redis_namespace, "agent-tunnel-test");
        assert_eq!(config.device_tls_client_ca, PathBuf::from("device-ca.pem"));
        let cluster = config.cluster.as_ref().expect("cluster settings");
        assert_eq!(cluster.peer_transport, [PeerCarrier::Http2]);
        assert_eq!(cluster.accepted_peer_transports(), [PeerCarrier::Http2]);
        assert_eq!(
            cluster.redis_membership.as_ref().unwrap().advertise,
            "10.0.0.2:8788".parse().unwrap()
        );
        assert!(cluster.peer_tls_cert_chain.as_os_str().is_empty());
        assert!(cluster.membership_signer_trust_path.is_none());
        assert!(cluster.checkpoint_authority_endpoint.is_empty());
        assert!(cluster.membership_version_state_path.as_os_str().is_empty());
        let embedded = config.embedded.as_ref().expect("embedded settings");
        assert_eq!(embedded.relay_hostnames, ["relay.example.test"]);
        assert_eq!(
            embedded.drop_request_headers,
            ["x-forwarded-for", "traceparent"]
        );
    }

    #[test]
    fn typed_embedded_redis_builder_refuses_public_peers_and_bad_mount_policy() {
        let base = || {
            EmbeddedRedisClusterBuilder::new(
                "rediss://redis.example.test:6379/0",
                "agent-tunnel-test",
                "incarnation-a",
                "relay-a",
            )
            .with_peer_bind("0.0.0.0:8788".parse().unwrap())
            .with_peer_advertise("10.0.0.2:8788".parse().unwrap())
            .with_relay_hostnames(vec!["relay.example.test".into()])
            .with_device_ca_path("device-ca.pem")
        };

        assert!(
            base()
                .with_peer_advertise("192.0.2.1:8788".parse().unwrap())
                .build()
                .is_err()
        );
        assert!(base().with_allowed_peer_ports(vec![8789]).build().is_err());
        assert!(base().with_path_prefix("/bad/").build().is_err());
        assert!(
            base()
                .with_drop_request_headers(vec!["authorization".into()])
                .build()
                .is_err()
        );
    }

    fn valid_cluster_toml() -> String {
        format!(
            "{}\nnode_id = \"relay-a\"\n\n[cluster]\ndeployment_id = \"deployment-a\"\npeer_bind = \"127.0.0.1:8443\"\npeer_tls_cert_chain = \"peer-cert.pem\"\npeer_tls_private_key = \"peer-key.pem\"\npeer_tls_client_ca = \"peer-ca.pem\"\nmembership_signer_public_key_path = \"membership-signer.pub\"\nmembership_signer_trust_path = \"membership-trust.pem\"\ncheckpoint_authority_endpoint = \"https://checkpoint.example.test/v1/checkpoint\"\ncheckpoint_authority_trust_path = \"checkpoint-ca.pem\"\nmembership_version_state_path = \"state/membership-version-state.json\"\n\n[cluster.endpoint_policy]\nallowed_ports = [8443]\nrequire_private_ip = true\n",
            valid_toml()
        )
    }

    /// M6-C155/M6-C601: the startup check warns when the soft descriptor
    /// limit is below what the two listeners and upgraded device sockets can
    /// hold, and never when it fits or is unlimited.
    #[test]
    fn descriptor_limit_warning_follows_listener_capacity() {
        let config = ServeConfig::parse(valid_toml()).expect("valid");
        assert_eq!(config.upgraded_device_descriptor_demand(), 2_056);
        assert_eq!(config.listener_descriptor_demand(), 2_728);
        assert!(config.descriptor_limit_warning(None).is_none());
        assert!(config.descriptor_limit_warning(Some(2_728)).is_none());
        assert!(config.descriptor_limit_warning(Some(1_048_576)).is_none());
        let warning = config
            .descriptor_limit_warning(Some(2_727))
            .expect("a limit below demand warns");
        assert!(
            warning.contains("2727") && warning.contains("2728"),
            "{warning}"
        );
        let large = ServeConfig::parse(&format!(
            "listener_max_connections = 4096\n{}",
            valid_toml()
        ))
        .expect("large");
        assert_eq!(large.listener_descriptor_demand(), 10_792);
        assert!(large.descriptor_limit_warning(Some(256)).is_some());

        let fleet = ServeConfig::parse(&format!("max_devices = 25000\n{}", valid_toml()))
            .expect("fleet-sized device limit");
        // Two sockets for each, and as many more as may rotate at once.
        assert_eq!(fleet.upgraded_device_descriptor_demand(), 50_196);
        assert_eq!(fleet.listener_descriptor_demand(), 50_868);

        let mut masque = config;
        masque.device_masque = true;
        assert_eq!(masque.listener_descriptor_demand(), 2_729);
        let warning = masque
            .descriptor_limit_warning(Some(2_728))
            .expect("UDP descriptors counted");
        assert!(warning.contains("2728") && warning.contains("2729") && warning.contains("MASQUE"));
        assert!(masque.descriptor_limit_warning(Some(2_729)).is_none());
        assert!(masque.descriptor_limit_warning(None).is_none());
        masque.listener_max_connections = 1;
        masque.listener_refusal_margin = 0;
        assert_eq!(masque.listener_descriptor_demand(), 2_059);
    }

    /// Connections to public addresses have a pool of their own, with or
    /// without the relay's other listeners, and devices count once.
    #[cfg(feature = "public")]
    #[test]
    fn descriptor_limit_warning_counts_public_addresses() {
        const PUBLIC: &str = "[public]\ndomain = \"t3.example.test\"\nstate_dir = \"public\"\n\
            tls_cert_chain = \"chain.pem\"\ntls_private_key = \"key.pem\"\n";
        const TO_CONNECT: &str = "[public.connect]\nbind = \"127.0.0.1:8447\"\n";
        let alone = valid_toml()
            .lines()
            .filter(|line| !line.contains("oidc_") && !line.contains("_tls_"))
            .fold(String::new(), |all, line| all + line + "\n");
        let with = |own: &str, public: &str| {
            ServeConfig::parse(&format!("{own}\n{PUBLIC}{public}")).expect("valid")
        };

        let devices = 2_056;
        for (config, listeners) in [
            (with(&alone, ""), 4_096),
            (with(&alone, TO_CONNECT), 2 * 4_096),
            (with(valid_toml(), ""), 160 + 2 * 256 + 4_096),
            (with(valid_toml(), TO_CONNECT), 160 + 2 * 256 + 2 * 4_096),
        ] {
            let demand = listeners + devices;
            assert_eq!(config.listener_descriptor_demand(), demand);
            assert!(config.descriptor_limit_warning(Some(demand)).is_none());
            let warning = config
                .descriptor_limit_warning(Some(demand - 1))
                .expect("a limit below demand warns");
            assert!(warning.contains("public addresses"), "{warning}");
            assert_eq!(
                warning.contains("2 x (listener_max_connections"),
                config.has_own_listeners(),
                "{warning}"
            );
        }
    }

    #[test]
    fn listener_memory_warning_follows_the_places() {
        let config = ServeConfig::parse(&format!(
            "listener_max_connections = 1024\n{}",
            valid_toml()
        ))
        .expect("valid");
        assert!(config.listener_memory_warning(None).is_none());
        assert!(config.listener_memory_warning(Some(1_024)).is_none());
        let warning = config.listener_memory_warning(Some(961)).expect("warns");
        assert!(warning.contains("961 MiB"), "{warning}");
        // The default suits every computer.
        let config = ServeConfig::parse(valid_toml()).expect("valid");
        assert!(config.listener_memory_warning(Some(256)).is_none());
    }

    /// M6-C153: the listener limit and refusal margin are configurable,
    /// default to 64 and 16, reach both listeners, and are range checked.
    #[test]
    fn listener_capacity_is_configurable_and_bounded() {
        let config = ServeConfig::parse(valid_toml()).expect("valid");
        assert_eq!(config.listener_max_connections, 64);
        assert_eq!(config.listener_refusal_margin, 16);
        let options = config.listener_options().expect("options");
        assert_eq!(
            options.consumer.capacity,
            tunnel_transport::ListenerCapacity::default()
        );
        assert_eq!(options.device.capacity, options.consumer.capacity);
        let tuned = ServeConfig::parse(&format!(
            "listener_max_connections = 128\nlistener_refusal_margin = 0\n{}",
            valid_toml()
        ))
        .expect("tuned");
        let capacity = tuned.listener_options().expect("options").consumer.capacity;
        assert_eq!(capacity.max_connections, 128);
        assert_eq!(capacity.refusal_margin, 0);
        // M6-C193: turnover defaults to 10 s / 1,000 requests, is
        // configurable, and reaches the consumer listener only.
        assert_eq!(
            options.consumer.turnover,
            Some(tunnel_transport::ListenerTurnover::default())
        );
        assert_eq!(options.device.turnover, None);
        let turned = ServeConfig::parse(&format!(
            "listener_turnover_max_age_seconds = 30\nlistener_turnover_max_requests = 50\n{}",
            valid_toml()
        ))
        .expect("turnover");
        assert_eq!(
            turned
                .listener_options()
                .expect("options")
                .consumer
                .turnover,
            Some(tunnel_transport::ListenerTurnover {
                max_age: std::time::Duration::from_secs(30),
                max_requests: 50,
            })
        );
        for refused in [
            "listener_max_connections = 0",
            "listener_max_connections = 4097",
            "listener_refusal_margin = 257",
            "listener_turnover_max_age_seconds = 0",
            "listener_turnover_max_age_seconds = 3601",
            "listener_turnover_max_requests = 0",
            "listener_turnover_max_requests = 1000001",
        ] {
            ServeConfig::parse(&format!("{refused}\n{}", valid_toml()))
                .expect_err(&format!("accepted {refused}"));
        }
    }

    #[test]
    fn http_forward_profiles_are_pinned_configured_and_otherwise_absent() {
        let config = ServeConfig::parse(valid_toml()).expect("valid");
        assert!(config.http_forward.is_none());
        assert!(config.listener_options().unwrap().http_forward.is_none());
        let configured = format!(
            "{}\n[http_forward]\nprofiles = [\"mcp-2026-07-28\", \"mcp-2025-11-25\", \"acp-http-v1\"]\nrequest_body_bytes = 65536\ndeadline_seconds = 60\n",
            valid_toml()
        );
        let config = ServeConfig::parse(&configured).expect("http_forward parses");
        let options = config.listener_options().unwrap();
        let exports = options.http_forward.expect("exports");
        assert_eq!(
            exports.profile_ids().collect::<Vec<_>>(),
            vec!["acp-http-v1", "mcp-2025-11-25", "mcp-2026-07-28"]
        );
        // The ACP profile is selectable by the same catalog capability, and
        // the profile it selects is ACP's own table rather than MCP's: only
        // ACP routes DELETE at its endpoint.
        let acp = exports
            .select(&serde_json::json!({"http_forward_profile": "acp-http-v1"}))
            .expect("the ACP profile is selectable");
        assert!(
            acp.profile
                .request
                .headers
                .allows(tunnel_acp::headers::ACP_CONNECTION_ID),
            "the selected profile is ACP's own table"
        );
        let mcp = exports
            .select(&serde_json::json!({"http_forward_profile": "mcp-2026-07-28"}))
            .expect("the MCP profile is still selectable");
        assert!(
            !mcp.profile
                .request
                .headers
                .allows(tunnel_acp::headers::ACP_CONNECTION_ID),
            "and the two tables are not the same table"
        );
        assert!(
            !exports.has_fixture_interposer(),
            "configuration cannot attach a hold"
        );
        let selected = exports
            .select(&serde_json::json!({"http_forward_profile": "mcp-2026-07-28"}))
            .expect("selected");
        assert_eq!(selected.profile.request.body_limit(), 65_536);
        assert_eq!(selected.config.deadline(), Duration::from_secs(60));
        for broken in [
            "[http_forward]\nprofiles = []\n",
            "[http_forward]\nprofiles = [\"mcp-2024-11-05\"]\n",
            "[http_forward]\nprofiles = [\"fixture\"]\n",
            "[http_forward]\nprofiles = [\"acp-http-v2\"]\n",
            "[http_forward]\nprofiles = [\"acp-http-v1\", \"acp-http-v1\"]\n",
            "[http_forward]\nprofiles = [\"acp-http-v1\"]\nrequest_body_bytes = 0\n",
            "[http_forward]\nprofiles = [\"mcp-2026-07-28\", \"mcp-2026-07-28\"]\n",
            "[http_forward]\nprofiles = [\"mcp-2026-07-28\"]\nrequest_body_bytes = 0\n",
            "[http_forward]\nprofiles = [\"mcp-2026-07-28\"]\nresponse_body_bytes = 2000000000\n",
            "[http_forward]\nprofiles = [\"mcp-2026-07-28\"]\ndeadline_seconds = 0\n",
            "[http_forward]\nprofiles = [\"mcp-2026-07-28\"]\nfixture_hold = true\n",
            "[http_forward]\nprofiles = [\"mcp-2026-07-28\"]\npublic_url = \"http://relay.test\"\n",
            "[http_forward]\nprofiles = [\"mcp-2026-07-28\"]\npublic_url = \"https://relay.test/v1\"\n",
        ] {
            let input = format!("{}\n{broken}", valid_toml());
            assert!(ServeConfig::parse(&input).is_err(), "{broken}");
        }
    }

    #[test]
    fn proxy_uses_a_dedicated_consumer_listener() {
        let profile = r#"[http_forward]
profiles = ["http-proxy-v1"]
"#;
        let configured = format!("{}\n{profile}", valid_toml());
        let config = ServeConfig::parse(&configured).unwrap();
        let exports = config.listener_options().unwrap().http_forward.unwrap();
        let proxy = exports
            .select(&serde_json::json!({"http_forward_profile": "http-proxy-v1"}))
            .unwrap();
        assert_eq!(
            proxy.profile.request.body_limit(),
            tunnel_http_forward::proxy::DEFAULT_REQUEST_BYTES
        );
        assert_eq!(
            proxy.profile.response.body_limit(),
            tunnel_http_forward::proxy::DEFAULT_RESPONSE_BYTES
        );
        assert!(
            exports
                .select(&serde_json::json!({"http_forward_profile": "mcp-2025-11-25"}))
                .is_none()
        );
        for incompatible in [
            configured.replace("http-proxy-v1", "http-proxy-v1\", \"acp-http-v1"),
            configured.replace("http-proxy-v1", "http-proxy-v2"),
            format!("{configured}request_body_bytes = 1048577\n"),
            format!("{configured}response_body_bytes = 16777217\n"),
            format!("{configured}request_body_bytes = 0\n"),
            format!(
                "{}\n{profile}",
                embedded_toml("relay_hostnames = [\"relay.example.test\"]")
            ),
        ] {
            assert!(ServeConfig::parse(&incompatible).is_err());
        }
    }

    #[test]
    fn fixed_http_proxy_mounts_are_opt_in_for_embedded_and_proxy_terminated() {
        let mount = format!(
            "\n[http_forward]\nprofiles = [\"http-proxy-v1\"]\n\n[[http_forward.mounts]]\npath_prefix = \"/internal/services/\"\ndevice_id = \"{}\"\nservice_id = \"{}\"\n",
            uuid::Uuid::from_u128(1),
            uuid::Uuid::from_u128(2),
        );
        let embedded = format!(
            "{}{}",
            embedded_toml("relay_hostnames = [\"relay.example.test\"]"),
            mount
        );
        let config = ServeConfig::parse(&embedded).expect("embedded mount is opt-in");
        assert_eq!(config.http_forward.as_ref().unwrap().mounts.len(), 1);
        assert_eq!(
            config.http_forward.as_ref().unwrap().mounts[0].path_prefix,
            "/internal/services/"
        );
        config.listener_options().unwrap();

        let proxy_terminated = format!("{}{}", proxy_terminated_toml(""), mount);
        let config =
            ServeConfig::parse(&proxy_terminated).expect("proxy-terminated mount is opt-in");
        assert_eq!(config.http_forward.as_ref().unwrap().mounts.len(), 1);
        config.listener_options().unwrap();

        for invalid in [
            format!("{}{}", valid_toml(), mount),
            format!(
                "{}\n[http_forward]\nprofiles = [\"mcp-2026-07-28\"]\n[[http_forward.mounts]]\npath_prefix = \"/internal/services/\"\ndevice_id = \"{}\"\nservice_id = \"{}\"\n",
                valid_toml(),
                uuid::Uuid::from_u128(1),
                uuid::Uuid::from_u128(2),
            ),
            format!(
                "{}\n[http_forward]\nprofiles = [\"http-proxy-v1\"]\n[[http_forward.mounts]]\npath_prefix = \"/v1/devices/\"\ndevice_id = \"{}\"\nservice_id = \"{}\"\n",
                embedded_toml("relay_hostnames = [\"relay.example.test\"]"),
                uuid::Uuid::from_u128(1),
                uuid::Uuid::from_u128(2),
            ),
        ] {
            assert!(ServeConfig::parse(&invalid).is_err());
        }
    }

    /// M5: `computer-v1` is selectable, selects `tunnel-cua`'s own table
    /// (`POST /computer`, HTTP/2 only), and keeps its own 64 KiB request
    /// ceiling whatever the shared `request_body_bytes` says.
    #[test]
    fn the_computer_v1_profile_is_selectable_with_its_own_limits() {
        let configured = format!(
            "{}\n[http_forward]\nprofiles = [\"computer-v1\", \"acp-http-v1\"]\nrequest_body_bytes = 4194304\n",
            valid_toml()
        );
        let config = ServeConfig::parse(&configured).expect("computer-v1 parses");
        let exports = config
            .listener_options()
            .unwrap()
            .http_forward
            .expect("exports");
        assert_eq!(
            exports.profile_ids().collect::<Vec<_>>(),
            vec!["acp-http-v1", "computer-v1"]
        );
        let cua = exports
            .select(&serde_json::json!({"http_forward_profile": "computer-v1"}))
            .expect("the CUA profile is selectable");
        assert_eq!(
            cua.profile.request.body_limit(),
            tunnel_cua::DEFAULT_REQUEST_BODY_LIMIT,
            "the shared 4 MiB request limit must not widen computer.v1's"
        );
        assert!(
            cua.profile
                .request
                .headers
                .allows(tunnel_cua::headers::TUNNEL_PRINCIPAL_BINDING)
                && !cua
                    .profile
                    .request
                    .headers
                    .allows(tunnel_acp::headers::ACP_CONNECTION_ID),
            "the selected profile is computer.v1's own table"
        );
        for broken in [
            "[http_forward]\nprofiles = [\"computer-v2\"]\n",
            "[http_forward]\nprofiles = [\"computer-v1\", \"computer-v1\"]\n",
        ] {
            let input = format!("{}\n{broken}", valid_toml());
            assert!(ServeConfig::parse(&input).is_err(), "{broken}");
        }
    }

    #[test]
    fn config_preserves_stricter_sdk_ingress_stream_and_queue_caps() {
        let mut config = ServeConfig::parse(valid_toml()).unwrap();
        let mut limits = RelayLimits {
            max_streams_per_device: 4,
            max_pending_operations: 2,
            max_pending_operations_per_owner: 1,
            max_queue_messages: 32,
            ..RelayLimits::default()
        };
        config.apply_limits(&mut limits);
        limits.validate().unwrap();
        assert_eq!(limits.max_streams_per_device, 4);
        assert_eq!(limits.max_pending_operations, 2);
        assert_eq!(limits.max_pending_operations_per_owner, 1);
        assert_eq!(limits.max_queue_messages, 32);

        config.max_pending_operations = 1;
        config.apply_limits(&mut limits);
        assert_eq!(limits.max_pending_operations, 1);
    }

    #[test]
    fn max_devices_is_configurable_for_standalone_and_embedded_relays() {
        let default = ServeConfig::parse(valid_toml()).expect("valid serve configuration");
        assert_eq!(default.max_devices, 1_024);
        assert_eq!(default.max_devices_per_user, 16);

        let configured = ServeConfig::parse(&format!("max_devices = 25000\n{}", valid_toml()))
            .expect("fleet-sized device limit parses");
        assert_eq!(configured.max_devices, 25_000);
        let mut limits = RelayLimits::default();
        configured.apply_limits(&mut limits);
        assert_eq!(limits.max_devices, 25_000);
        assert_eq!(limits.max_devices_per_user, 16);
        limits.validate().expect("fleet-sized limits validate");

        let embedded = ServeConfig::parse(&format!(
            "max_devices = 25000\n{}",
            embedded_toml("relay_hostnames = [\"relay.example.test\"]")
        ))
        .expect("embedded fleet-sized device limit parses");
        let mut embedded_limits = RelayLimits::default();
        embedded.apply_limits(&mut embedded_limits);
        assert_eq!(embedded_limits.max_devices, 25_000);
        assert_eq!(embedded_limits.max_devices_per_user, 16);

        for value in ["0", "1000001", "-1", "1000001.0", "true", "\"25000\""] {
            let error = ServeConfig::parse(&format!("max_devices = {value}\n{}", valid_toml()))
                .expect_err(&format!("accepted invalid max_devices {value}"));
            if value == "0" || value == "1000001" {
                assert_eq!(
                    error.to_string(),
                    "max_devices must be 1..=1000000",
                    "unexpected bound error for {value}: {error}"
                );
            }
        }
    }

    #[test]
    fn extended_http_credit_requires_explicit_queue_space_on_every_start_path() {
        let standard = ServeConfig::parse(valid_toml()).expect("ordinary relay");
        assert_eq!(standard.http_window_kib, HttpWindow::Standard);
        let explicit = format!("max_queue_bytes = 67108864\n{}", valid_toml());
        assert!(
            ServeConfig::parse(&explicit)
                .expect("large queue")
                .http_window_kib
                .is_standard()
        );
        for (kib, mode) in [(512, HttpWindow::KiB512), (1024, HttpWindow::MiB1)] {
            let field = format!("http_window_kib = {kib}\n");
            let input = format!("{field}{}", valid_toml());
            assert!(ServeConfig::parse(&input).is_err());
            assert!(ServeConfig::parse(&format!("max_queue_bytes = 67108863\n{input}")).is_err());
            let config =
                ServeConfig::parse(&format!("{field}{explicit}")).expect("matching limits");
            let mut limits = RelayLimits::default();
            config.apply_limits(&mut limits);
            assert_eq!(limits.http_window_kib, mode);
            assert_eq!(limits.max_queue_bytes, 64 * 1024 * 1024);
            limits.validate().expect("valid SDK limits");
            limits.max_queue_messages = 127;
            assert!(limits.validate().is_err());
            limits.max_queue_messages = 128;
            limits.max_queue_bytes -= 1;
            assert!(limits.validate().is_err());
        }
        for value in ["0", "256", "513", "2048", "-1", "512.0", "true", "'512'"] {
            assert!(
                ServeConfig::parse(&format!("http_window_kib = {value}\n{explicit}")).is_err(),
                "{value}"
            );
        }
    }

    #[test]
    fn body_compression_is_on_until_the_operator_turns_it_off() {
        assert!(RelayLimits::default().http_body_zstd);
        for (line, expected) in [
            ("", true),
            ("http_body_zstd = false\n", false),
            ("http_body_zstd = true\n", true),
        ] {
            let config = ServeConfig::parse(&format!("{line}{}", valid_toml())).unwrap();
            let mut limits = RelayLimits::default();
            config.apply_limits(&mut limits);
            assert_eq!(limits.http_body_zstd, expected, "{line:?}");
            limits.validate().expect("valid limits");
        }
        for value in ["\"true\"", "1", "\"v1\""] {
            let input = format!("http_body_zstd = {value}\n{}", valid_toml());
            assert!(ServeConfig::parse(&input).is_err(), "{value}");
        }
    }

    #[test]
    fn body_compression_skips_an_exit_nearer_than_the_operator_says() {
        for (line, millis) in [
            ("", 2),
            ("http_body_zstd_min_rtt_ms = 0\n", 0),
            ("http_body_zstd_min_rtt_ms = 1000\n", 1000),
        ] {
            let config = ServeConfig::parse(&format!("{line}{}", valid_toml())).expect(line);
            let mut limits = RelayLimits::default();
            config.apply_limits(&mut limits);
            limits.validate().expect(line);
            assert_eq!(limits.http_body_zstd_min_rtt, Duration::from_millis(millis));
        }
        for value in ["1001", "-1", "2.0", "true"] {
            let input = format!("http_body_zstd_min_rtt_ms = {value}\n{}", valid_toml());
            assert!(ServeConfig::parse(&input).is_err(), "{value}");
        }
    }

    #[test]
    fn body_compression_stops_at_the_load_the_operator_says() {
        for (line, percent) in [
            ("", 85),
            ("http_body_zstd_max_busy_percent = 1\n", 1),
            ("http_body_zstd_max_busy_percent = 100\n", 100),
        ] {
            let config = ServeConfig::parse(&format!("{line}{}", valid_toml())).expect(line);
            let mut limits = RelayLimits::default();
            config.apply_limits(&mut limits);
            limits.validate().expect(line);
            assert_eq!(limits.http_body_zstd_max_busy_percent, percent);
        }
        for value in ["0", "101", "256", "-1", "85.0", "true"] {
            let input = format!(
                "http_body_zstd_max_busy_percent = {value}\n{}",
                valid_toml()
            );
            assert!(ServeConfig::parse(&input).is_err(), "{value}");
        }
    }

    #[test]
    fn large_http_pool_is_explicit_and_requires_an_extended_window() {
        let base = format!(
            "http_window_large_pool = true\nhttp_window_kib = 1024\nmax_queue_bytes = 67108864\n{}",
            valid_toml()
        );
        let config = ServeConfig::parse(&base).expect("large pool profile");
        let mut limits = RelayLimits::default();
        config.apply_limits(&mut limits);
        assert!(limits.http_window_large_pool);
        limits.validate().expect("large pool limits validate");

        let standard = format!("http_window_large_pool = true\n{}", valid_toml());
        assert!(ServeConfig::parse(&standard).is_err());
    }

    #[test]
    fn small_256_http_open_profile_is_explicit_and_spelled_with_a_separator() {
        let input = format!(
            "http_open_profile = \"small-256\"\n\
             http_open_reservations = true\n\
             max_streams_per_device = 256\n\
             max_pending_operations = 512\n\
             max_pending_operations_per_owner = 256\n\
             max_queue_messages = 1024\n\
             max_queue_bytes = 67108864\n\
             http_window_kib = 1024\n\
             http_window_large_pool = true\n{}",
            valid_toml()
        );
        let config = ServeConfig::parse(&input).expect("small-256 relay profile");
        assert_eq!(config.http_open_profile, HttpOpenProfile::Small256);
        let mut limits = RelayLimits::default();
        config.apply_limits(&mut limits);
        limits.validate().expect("small-256 relay limits");
        assert_eq!(limits.http_open_profile, HttpOpenProfile::Small256);
        for partial in [
            RelayLimits {
                http_open_profile: HttpOpenProfile::Standard,
                ..limits.clone()
            },
            RelayLimits {
                max_streams_per_device: 65,
                ..limits.clone()
            },
            RelayLimits {
                max_pending_operations: 511,
                ..limits.clone()
            },
            RelayLimits {
                max_pending_operations: 8_193,
                ..limits.clone()
            },
            RelayLimits {
                max_control_bytes: 1_024,
                ..limits.clone()
            },
            RelayLimits {
                http_window_large_pool: false,
                ..limits.clone()
            },
        ] {
            assert!(partial.validate().is_err());
        }

        let unknown_spelling = format!("http_open_profile = \"small256\"\n{}", valid_toml());
        assert!(ServeConfig::parse(&unknown_spelling).is_err());

        let by_default = input.replacen("http_open_reservations = true\n", "", 1);
        assert!(
            ServeConfig::parse(&by_default)
                .expect("reservations are on by default")
                .http_open_reservations
        );
        let without_reservations = input.replacen(
            "http_open_reservations = true",
            "http_open_reservations = false",
            1,
        );
        let error = ServeConfig::parse(&without_reservations)
            .expect_err("small-256 must not be enabled without reservations");
        assert!(error.to_string().contains("http_open_reservations"));

        let ordinary = ServeConfig::parse(valid_toml()).expect("ordinary relay profile");
        assert_eq!(ordinary.http_open_profile, HttpOpenProfile::Standard);
        assert_eq!(ordinary.max_streams_per_device, 64);
        assert_eq!(ordinary.max_pending_operations, 128);
    }

    #[test]
    fn wait06_opening_reservations_are_on_until_the_file_turns_them_off() {
        for (line, on) in [
            ("", true),
            ("http_open_reservations = true\n", true),
            ("http_open_reservations = false\n", false),
        ] {
            let config = ServeConfig::parse(&format!("{line}{}", valid_toml())).expect(line);
            let mut limits = RelayLimits::default();
            assert!(limits.http_open_reservations);
            config.apply_limits(&mut limits);
            assert_eq!(limits.http_open_reservations, on, "{line}");
            // Fresh offers for exits in use stay a choice of their own.
            assert!(!limits.http_open_renew);
            limits.validate().expect(line);
        }
        let renew = format!(
            "http_open_reservations = false\nhttp_open_renew = true\n{}",
            valid_toml()
        );
        assert!(ServeConfig::parse(&renew).is_err());
    }

    #[test]
    fn relay_wide_permits_go_up_to_8192_without_growing_one_stream() {
        for (value, valid) in [(0, false), (1, true), (8_192, true), (8_193, false)] {
            let input = format!("max_pending_operations = {value}\n{}", valid_toml());
            assert_eq!(ServeConfig::parse(&input).is_ok(), valid, "{value}");
        }
    }

    #[test]
    fn waiting_limits_follow_the_profile_unless_set() {
        // A file from before these settings still loads.
        let old = ServeConfig::parse(valid_toml()).expect("an older file");
        let mut limits = RelayLimits::default();
        old.apply_limits(&mut limits);
        let read = |limits: &RelayLimits| (limits.waiting_per_exit(), limits.exit_wait());
        assert_eq!(read(&limits), (32, Duration::from_secs(1)));
        limits.http_open_profile = HttpOpenProfile::Small256;
        assert_eq!(read(&limits), (1_024, Duration::from_secs(2)));

        for (field, value, expected) in [
            ("max_waiting_per_exit", 4_096, Some((4_096, 1_000))),
            ("max_waiting_per_exit", 0, Some((0, 1_000))),
            ("max_waiting_per_exit", 4_097, None),
            ("exit_wait_ms", 5_000, Some((32, 5_000))),
            // No time to wait is the same as no place to wait in.
            ("exit_wait_ms", 0, Some((0, 0))),
            ("exit_wait_ms", 5_001, None),
        ] {
            let config = ServeConfig::parse(&format!("{field} = {value}\n{}", valid_toml()));
            let Some((places, wait_ms)) = expected else {
                let error = config.expect_err("out of range").to_string();
                assert!(error.contains(field) && error.contains("0.."), "{error}");
                continue;
            };
            let mut limits = RelayLimits::default();
            config.expect("in range").apply_limits(&mut limits);
            limits.validate().expect("in range");
            assert_eq!(read(&limits), (places, Duration::from_millis(wait_ms)));
        }
        assert!(ServeConfig::parse(&format!("exit_wait_ms = -1\n{}", valid_toml())).is_err());

        // An embedder's stricter value is kept.
        let config =
            ServeConfig::parse(&format!("max_waiting_per_exit = 9\n{}", valid_toml())).unwrap();
        let mut limits = RelayLimits {
            max_waiting_per_exit: Some(3),
            max_exit_wait: Some(Duration::from_millis(5)),
            ..RelayLimits::default()
        };
        config.apply_limits(&mut limits);
        assert_eq!(read(&limits), (3, Duration::from_millis(5)));
    }

    #[test]
    fn calls_that_waited_leave_an_eighth_of_the_permits_unless_set() {
        let mut limits = RelayLimits::default();
        assert_eq!(limits.permits_after_wait(), 112);
        limits.max_pending_operations = 512;
        assert_eq!(limits.permits_after_wait(), 448);
        limits.max_pending_operations = 1;
        assert_eq!(limits.permits_after_wait(), 1);
        for (reserve, expected) in [(0, Some(128)), (127, Some(1)), (128, None)] {
            let config =
                ServeConfig::parse(&format!("new_call_reserve = {reserve}\n{}", valid_toml()));
            let Some(expected) = expected else {
                let error = config.expect_err("no permit is left").to_string();
                assert!(error.contains("new_call_reserve must be below"), "{error}");
                continue;
            };
            let mut limits = RelayLimits::default();
            config.expect("in range").apply_limits(&mut limits);
            assert_eq!(limits.permits_after_wait(), expected);
        }
        // An embedder's larger reserve is kept.
        let config =
            ServeConfig::parse(&format!("new_call_reserve = 4\n{}", valid_toml())).unwrap();
        let mut limits = RelayLimits {
            new_call_reserve: Some(40),
            ..RelayLimits::default()
        };
        config.apply_limits(&mut limits);
        assert_eq!(limits.permits_after_wait(), 88);
    }

    #[test]
    fn exit_groups_take_turns_unless_the_owner_of_the_relay_says_otherwise() {
        let read = |line: &str| ServeConfig::parse(&format!("{line}\n{}", valid_toml()));
        for (line, expected) in [
            ("", ExitGroups::Even),
            ("exit_groups = \"even\"", ExitGroups::Even),
            ("exit_groups = \"local-first\"", ExitGroups::LocalFirst),
        ] {
            let mut limits = RelayLimits::default();
            read(line).unwrap().apply_limits(&mut limits);
            assert_eq!(limits.exit_groups, expected, "{line}");
        }
        assert!(read("exit_groups = \"nearest\"").is_err());
        for (line, expected) in [("", false), ("exit_group_move = true", true)] {
            let mut limits = RelayLimits::default();
            read(line).unwrap().apply_limits(&mut limits);
            assert_eq!(limits.exit_group_move, expected, "{line}");
        }
    }

    #[test]
    fn a_group_is_read_for_each_call_unless_a_list_is_kept_for_up_to_a_second() {
        let read = |line: &str| ServeConfig::parse(&format!("{line}\n{}", valid_toml()));
        for (line, expected) in [
            ("", 0),
            ("exit_group_list_ms = 0", 0),
            ("exit_group_list_ms = 1000", 1_000),
        ] {
            let mut limits = RelayLimits::default();
            read(line).unwrap().apply_limits(&mut limits);
            limits.validate().expect("in range");
            assert_eq!(limits.exit_group_list, Duration::from_millis(expected));
        }
        let error = read("exit_group_list_ms = 1001").expect_err("too long");
        assert!(error.to_string().contains("exit_group_list_ms"), "{error}");
    }

    #[test]
    fn serve_config_defaults_and_validates_the_per_owner_admission_bound() {
        let config = ServeConfig::parse(valid_toml()).expect("valid serve configuration");
        assert_eq!(
            config.max_pending_operations_per_owner,
            DEFAULT_MAX_PENDING_OPERATIONS_PER_OWNER
        );
        let configured = format!("{}max_pending_operations_per_owner = 96\n", valid_toml());
        let config = ServeConfig::parse(&configured).expect("explicit per-owner bound parses");
        assert_eq!(config.max_pending_operations_per_owner, 96);
        for invalid in ["0", "129"] {
            let input = format!(
                "{}max_pending_operations_per_owner = {invalid}\n",
                valid_toml()
            );
            let error = ServeConfig::parse(&input)
                .expect_err("accepted an out-of-range per-owner admission bound");
            assert_eq!(
                error.to_string(),
                "max_pending_operations_per_owner must be 1..=128"
            );
        }
    }

    /// T3C-47: the file goes with the token.
    #[test]
    fn the_restart_witness_goes_with_continuity() {
        let config = ServeConfig::parse(valid_toml()).expect("valid serve configuration");
        assert_eq!(config.redis_restart_witness(), None);
        let alone = format!("redis_restart_witness_path = \"/w\"\n{}", valid_toml());
        let error = ServeConfig::parse(&alone).expect_err("accepted a witness without tokens");
        assert_eq!(
            error.to_string(),
            "redis_restart_witness_path needs redis_restart_continuity_seconds"
        );
        let both = format!("redis_restart_continuity_seconds = 5\n{alone}");
        let config = ServeConfig::parse(&both).expect("a witness");
        let witness = config.redis_restart_witness().expect("a witness");
        assert_eq!(witness.path(), Path::new("/w"));
        assert_eq!(config.unused_restart_witness(), None);
        let empty = both.replace("\"/w\"", "\"\"");
        assert!(ServeConfig::parse(&empty).is_err());
        let tokens = format!("redis_restart_continuity_seconds = 5\n{}", valid_toml());
        let config = ServeConfig::parse(&tokens).expect("tokens alone");
        assert_eq!(config.redis_restart_witness(), None);
        #[cfg(feature = "public")]
        {
            let public = format!("{tokens}\n[public]\ndomain = \"a.test\"\nstate_dir = \"/s\"\n");
            let config = ServeConfig::parse(&public).expect("with [public]");
            let witness = config.redis_restart_witness().expect("a witness");
            assert_eq!(witness.path(), Path::new("/s/redis-restart-witness"));
            assert_eq!(config.unused_restart_witness(), None);
            let off = public.replace("redis_restart_continuity_seconds = 5\n", "");
            let config = ServeConfig::parse(&off).expect("without continuity");
            assert_eq!(config.redis_restart_witness(), None);
            assert_eq!(config.unused_restart_witness(), Some(witness));
        }
    }

    /// M6-C65: the continuity interval is optional, bounded, and refused
    /// with `[cluster]`, where two relays would each hold only their own
    /// tokens.
    #[test]
    fn redis_transport_accepts_legacy_values() {
        use tunnel_catalog::RedisTransport::{Authorization, Maintenance, Off};
        let without = ServeConfig::parse(valid_toml()).unwrap();
        assert_eq!(
            (without.redis_transport, without.redis_transport()),
            (None, Off)
        );
        for (name, which) in [
            ("off", Off),
            ("maintenance", Maintenance),
            ("authorization", Authorization),
        ] {
            let text = format!("redis_transport = \"{name}\"\n{}", valid_toml());
            let config = ServeConfig::parse(&text).unwrap();
            assert_eq!(config.redis_transport, Some(which));
        }
        let wrong = format!("redis_transport = \"on\"\n{}", valid_toml());
        assert!(ServeConfig::parse(&wrong).is_err());
    }

    #[test]
    fn redis_restart_continuity_is_bounded_and_single_relay_only() {
        let config = ServeConfig::parse(valid_toml()).expect("valid serve configuration");
        assert_eq!(config.redis_restart_continuity_seconds, None);
        let configured = format!("redis_restart_continuity_seconds = 5\n{}", valid_toml());
        let config = ServeConfig::parse(&configured).expect("interval parses");
        assert_eq!(config.redis_restart_continuity_seconds, Some(5));
        for invalid in ["0", "61"] {
            let input = format!(
                "redis_restart_continuity_seconds = {invalid}\n{}",
                valid_toml()
            );
            let error = ServeConfig::parse(&input).expect_err("accepted an out-of-range interval");
            assert_eq!(
                error.to_string(),
                "redis_restart_continuity_seconds must be 1..=60"
            );
        }
        let clustered = format!(
            "redis_restart_continuity_seconds = 5\n{}",
            valid_cluster_toml()
        );
        let error = ServeConfig::parse(&clustered).expect_err("accepted continuity with [cluster]");
        assert!(
            error
                .to_string()
                .contains("cannot be combined with [cluster]"),
            "{error}"
        );
    }

    /// M6-C24: the metrics listener is off by default and accepts only a
    /// loopback or private address that no public listener uses.
    #[test]
    fn metrics_bind_is_off_by_default_and_private_only() {
        let config = ServeConfig::parse(valid_toml()).expect("valid serve configuration");
        assert_eq!(config.metrics_bind, None);
        for accepted in [
            "127.0.0.1:9464",
            "[::1]:9464",
            "10.1.2.3:9464",
            "172.16.0.9:9464",
            "192.168.1.5:9464",
            "[fdaa:0:1::3]:9464",
        ] {
            let input = format!("metrics_bind = \"{accepted}\"\n{}", valid_toml());
            let config = ServeConfig::parse(&input)
                .unwrap_or_else(|error| panic!("refused {accepted}: {error}"));
            assert_eq!(
                config.metrics_bind,
                Some(accepted.parse().expect("address"))
            );
        }
        for refused in [
            "0.0.0.0:9464",
            "[::]:9464",
            "8.8.8.8:9464",
            "172.32.0.1:9464",
            "[2001:db8::1]:9464",
        ] {
            let input = format!("metrics_bind = \"{refused}\"\n{}", valid_toml());
            let error = ServeConfig::parse(&input)
                .expect_err(&format!("accepted a non-private metrics_bind {refused}"));
            assert!(
                error.to_string().contains("loopback or private"),
                "{refused}: {error}"
            );
        }
        let config = ServeConfig::parse(valid_toml()).expect("valid serve configuration");
        let clash = format!(
            "metrics_bind = \"{}\"\n{}",
            config.consumer_bind,
            valid_toml()
        );
        let error = ServeConfig::parse(&clash).expect_err("accepted the consumer address");
        assert!(error.to_string().contains("must differ"), "{error}");
    }

    #[test]
    fn serve_defaults_to_shared_rotation_policy() {
        let config = ServeConfig::parse(valid_toml()).expect("valid serve configuration");
        assert_eq!(config.rotation, RotationConfig::default());
    }

    /// The original M7-C35 breakage: the serving parser accepted a namespace
    /// the Redis authority refuses, so `serve` read JWKS material and bound
    /// both listeners before failing at `connect`.
    #[test]
    fn serve_rejects_a_namespace_the_redis_authority_refuses() {
        for rejected in [
            // The namespace `examples/m1-relay.toml` actually shipped.
            "agent-tunnel/m1".to_owned(),
            "agent:tunnel".to_owned(),
            "agent*tunnel".to_owned(),
            "agent tunnel".to_owned(),
            "n".repeat(tunnel_catalog::MAX_REDIS_NAMESPACE_BYTES + 1),
        ] {
            let input = namespace_toml(&rejected);
            let error = match ServeConfig::parse(&input) {
                Ok(_) => panic!("namespace {rejected:?} must be rejected before serve binds"),
                Err(error) => error,
            };
            assert!(
                error.to_string().contains("redis_namespace"),
                "the failure for {rejected:?} must name the field: {error}"
            );
        }

        // The corrected example namespace and the other key-safe characters
        // must still parse, so the rule cannot be satisfied by rejecting
        // everything.
        for accepted in ["agent-tunnel-m1", "agent_tunnel.m1", "AgentTunnel0"] {
            ServeConfig::parse(&namespace_toml(accepted))
                .unwrap_or_else(|error| panic!("namespace {accepted:?} must parse: {error}"));
        }
    }

    fn namespace_toml(namespace: &str) -> String {
        valid_toml().replace(
            "redis_namespace = \"agent-tunnel-test\"",
            &format!("redis_namespace = \"{namespace}\""),
        )
    }

    #[test]
    fn serve_requires_tls_for_redis_authority() {
        let input = valid_toml().replace(
            "rediss://redis.example.test:6379/0",
            "redis://127.0.0.1:6379/0",
        );
        let error = ServeConfig::parse(&input).expect_err("accepted plaintext Redis URL");
        assert!(error.to_string().contains("must use rediss://"));
        assert!(error.to_string().contains("disposable local test harness"));
    }

    #[test]
    fn serve_rejects_partial_redis_tls_client_identity_paths() {
        let input = format!(
            "{}\nredis_tls_client_cert_path = \"client-cert.pem\"",
            valid_toml()
        );
        let error =
            ServeConfig::parse(&input).expect_err("accepted a partial Redis client identity");
        assert!(
            error
                .to_string()
                .contains("Redis client certificate and private key must be supplied together")
        );
    }

    #[test]
    fn serve_rejects_plaintext_with_redis_tls_material_at_config_check() {
        let input = format!(
            "{}\nredis_tls_root_ca_path = \"missing-ca.pem\"",
            valid_toml().replace(
                "rediss://redis.example.test:6379/0",
                "redis://127.0.0.1:6379/0",
            )
        );
        let error = ServeConfig::parse(&input)
            .expect_err("accepted plaintext Redis with configured TLS material");
        assert!(
            error
                .to_string()
                .contains("Redis TLS material requires a rediss:// URL")
        );
    }

    #[test]
    fn redis_elasticache_requires_a_single_verified_tls_writer() {
        let named = "catalog:example%3Aonly";
        let default = ":example%40only";
        let base = "rediss://redis.example.test:6379/0";
        for url in [
            &format!("rediss://{named}@primary.tenant.use1.cache.amazonaws.com:6379/0"),
            &format!("rediss://{default}@primary.tenant.use1.cache.amazonaws.com:6379"),
            "rediss://[::1]:6379/1",
        ] {
            let config = ServeConfig::parse(&valid_toml().replace(base, url)).unwrap();
            assert_eq!(config.redis_endpoint().unwrap().as_str(), url);
            assert!(!format!("{config:?}").contains("example"));
        }
        for url in [
            &format!("rediss://{default}@/0"),
            "rediss://primary.example:0",
            "rediss://primary.example:70000",
            "rediss://primary.example:6379/0?insecure=true",
            "rediss://primary.example:6379/abc",
            "rediss://primary.example:6379/-1",
            "rediss://primary.example:6379/0/1",
            "rediss://primary.example:6379/0#insecure",
            "rediss://clustercfg.tenant.use1.cache.amazonaws.com:6379",
            "rediss://tenant-ro.abcdef.use1.cache.amazonaws.com:6379",
            "rediss://tenant.serverless.use1.cache.amazonaws.com:6379",
            "rediss://primary.tenant.use1.cache.amazonaws.com:6379/1",
        ] {
            let error = ServeConfig::parse(&valid_toml().replace(base, url)).unwrap_err();
            assert!(!error.to_string().contains("example"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn redis_url_file_is_offline_checked_and_read_privately_on_connect() {
        use std::{
            fs,
            os::unix::fs::{PermissionsExt, symlink},
        };
        let directory = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("relay-endpoint-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("redacted-redis-url");
        let selection = format!("redis_url_path = {:?}", path.to_str().unwrap());
        let input = valid_toml().replace(
            r#"redis_url = "rediss://redis.example.test:6379/0""#,
            &selection,
        );
        let config = ServeConfig::parse(&input).unwrap();
        assert!(config.redis_endpoint().is_err());
        assert!(ServeConfig::parse(&format!("{}\n{selection}", valid_toml())).is_err());
        assert!(ServeConfig::parse(&input.replace(&selection, "redis_url_path = \"\"")).is_err());
        let userinfo = "user:example%40only";
        let url = format!("rediss://{userinfo}@db.example.test:6379/0");
        fs::write(&path, format!("{url}\r\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(config.redis_endpoint().is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(config.redis_endpoint().unwrap().as_str(), url);
        let host = "clustercfg.tenant.use1.cache.amazonaws.com";
        let cluster = ServeConfig::parse(&format!(
            "{input}\n[redis_cluster]\npartition = 'one'\nallowed_hosts = ['{host}']\n"
        ))
        .unwrap();
        assert!(cluster.redis_endpoint().is_err());
        let endpoint = format!("rediss://{host}:6379/0");
        fs::write(&path, &endpoint).unwrap();
        assert!(config.redis_endpoint().is_err());
        assert_eq!(cluster.redis_endpoint().unwrap().as_str(), endpoint);
        fs::write(&path, &url).unwrap();
        let mut via_link = config.clone();
        let link = directory.join("link");
        symlink(&path, &link).unwrap();
        via_link.redis_url_path = Some(link);
        assert!(via_link.redis_endpoint().is_err());
        for invalid in [
            format!("{url}\n{url}"),
            format!("{url}#insecure"),
            format!("{url}{}", "x".repeat(2048)),
            url.replacen("rediss", "redis", 1),
        ] {
            fs::write(&path, invalid).unwrap();
            let error = config.redis_endpoint().unwrap_err();
            assert!(!format!("{config:?} {error}").contains("example"));
            assert!(!format!("{config:?} {error}").contains("redacted-redis-url"));
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn serve_rejects_malformed_tls_redis_urls() {
        for redis_url in [
            "rediss://",
            "rediss://redis.example.test#fragment",
            "rediss://redis.example.test\n",
        ] {
            let input = valid_toml().replace("rediss://redis.example.test:6379/0", redis_url);
            assert!(
                ServeConfig::parse(&input).is_err(),
                "accepted malformed Redis URL {redis_url:?}"
            );
        }
    }

    #[test]
    fn serve_accepts_partial_rotation_override() {
        let input = format!(
            "{}\n[rotation]\ninterval_seconds = 600\nhandshake_timeout_seconds = 15",
            valid_toml()
        );
        let config = ServeConfig::parse(&input).expect("valid rotation override");
        assert_eq!(config.rotation.interval_seconds, 600);
        assert_eq!(config.rotation.handshake_timeout_seconds, 15);
        assert_eq!(config.rotation.overlap_seconds, 30);
    }

    #[test]
    fn serve_rejects_invalid_rotation_timing() {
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
            assert!(ServeConfig::parse(&input).is_err(), "accepted {timing}");
        }
    }

    #[test]
    fn serve_rejects_unknown_rotation_keys() {
        for input in [
            format!("{}\nrotation_seconds = 10", valid_toml()),
            format!("{}\n[rotation]\ninterval_second = 300", valid_toml()),
        ] {
            assert!(ServeConfig::parse(&input).is_err(), "accepted unknown key");
        }
    }

    #[test]
    fn serve_rejects_unsupported_database_url_fields_as_unknown_toml_fields() {
        for field in ["sqlite_url", "database_url", "postgres_url"] {
            let input = format!("{}\n{field} = \"unsupported\"", valid_toml());
            let error = ServeConfig::parse(&input)
                .expect_err("accepted an unsupported database URL configuration field");
            let message = error.to_string();
            assert!(
                message.contains("unknown field"),
                "{field} did not fail as an unknown TOML field: {message}"
            );
            assert!(
                message.contains(field),
                "{field} was not named in its unknown-field error: {message}"
            );
        }
    }

    #[test]
    fn serve_toml_errors_redact_source_lines_and_values() {
        let secret = "startup-config-secret-value";
        let inputs = [
            format!("{}\nunknown_startup_field = \"{secret}\"", valid_toml()),
            format!("oidc_issuer = \"{secret}\n"),
        ];
        for input in inputs {
            let error = ServeConfig::parse(&input).expect_err("accepted malformed TOML");
            let message = error.to_string();
            assert!(
                message.starts_with("invalid relay TOML:"),
                "missing stable TOML category: {message}"
            );
            assert!(
                message.contains("line ") && message.contains("column "),
                "missing bounded TOML location: {message}"
            );
            assert!(
                !message.contains(secret),
                "TOML diagnostic leaked the source value: {message}"
            );
            assert!(
                !message.contains("|"),
                "TOML diagnostic retained a source-line rendering: {message}"
            );
        }
    }

    #[test]
    fn legacy_configuration_remains_cluster_free_and_accepts_boot_id() {
        let config = ServeConfig::parse(&format!(
            "{}\nboot_id = \"legacy-configured-boot\"",
            valid_toml()
        ))
        .expect("legacy M1/M2 configuration");
        assert!(config.cluster.is_none());
        assert_eq!(config.boot_id, "legacy-configured-boot");
    }

    #[test]
    fn cluster_configuration_uses_documented_defaults() {
        let config = ServeConfig::parse(&valid_cluster_toml()).expect("valid cluster config");
        let cluster = config.cluster.expect("cluster config");
        assert_eq!(
            cluster.membership_version_state_path,
            PathBuf::from("state/membership-version-state.json")
        );
        assert_eq!(cluster.membership_record_lifetime_seconds, 60);
        assert_eq!(cluster.membership_refresh_seconds, 20);
        assert_eq!(cluster.membership_reconcile_seconds, 5);
        assert_eq!(cluster.peer_idle_timeout_seconds, 60);
        assert_eq!(cluster.peer_drain_timeout_seconds, 30);
        assert_eq!(cluster.checkpoint_timeout_seconds, 2);
        assert_eq!(cluster.max_clock_skew_seconds, 5);
    }

    /// M7-C173: the cluster clock-skew ceiling is the shared five-second
    /// bound: five is accepted (and is the default), six is refused.
    #[test]
    fn cluster_clock_skew_is_bounded_by_the_shared_constant() {
        let with_skew = |seconds: u64| {
            valid_cluster_toml().replace(
                "[cluster]\n",
                &format!("[cluster]\nmax_clock_skew_seconds = {seconds}\n"),
            )
        };
        let config = ServeConfig::parse(&with_skew(5)).expect("five seconds is accepted");
        assert_eq!(config.cluster.expect("cluster").max_clock_skew_seconds, 5);
        let error = ServeConfig::parse(&with_skew(6)).expect_err("six seconds is refused");
        assert_eq!(
            error.to_string(),
            "cluster.max_clock_skew_seconds must be 0..=5"
        );
        assert_eq!(
            tunnel_cluster_runtime::config::MAX_CLUSTER_CLOCK_SKEW_SECONDS,
            tunnel_catalog::clock::MAX_CLUSTER_CLOCK_SKEW_SECONDS
        );
    }

    /// M7-C223, M7-C225 and M7-C243: lost peers are tolerated unless that is
    /// turned off, links stay as they were unless they are set, and neither
    /// takes a number that no cluster can use.
    #[test]
    fn a_cluster_tolerates_lost_peers_and_widens_nothing_unless_told_to() {
        let with = |line: &str| {
            let toml = valid_cluster_toml().replace("[cluster]\n", &format!("[cluster]\n{line}\n"));
            ServeConfig::parse(&toml).map(|config| config.cluster.expect("cluster"))
        };
        let unset = with("").expect("neither");
        assert_eq!(unset.tolerated_unreachable_peers, 31);
        assert_eq!(unset.leave_seconds, 0);
        assert_eq!(unset.even_out_per_second, 0);
        assert_eq!(
            with("even_out_per_second = 300")
                .expect("maximum")
                .even_out_per_second,
            300
        );
        assert_eq!(
            with("leave_seconds = 30").expect("maximum").leave_seconds,
            30
        );
        let off = with("tolerated_unreachable_peers = 0").expect("off");
        assert_eq!(off.tolerated_unreachable_peers, 0);
        assert_eq!(unset.peer_links, None);
        for links in [16, 96, 512] {
            let set = with(&format!("peer_links = {links}")).expect("in bounds");
            assert_eq!(set.peer_links, Some(links));
        }
        for refused in [
            "peer_links = 0",
            "peer_links = 15",
            "peer_links = 513",
            "tolerated_unreachable_peers = 32",
            "leave_seconds = 31",
            "even_out_per_second = 301",
        ] {
            assert!(with(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn cluster_requires_membership_version_state_path() {
        let input = valid_cluster_toml()
            .lines()
            .filter(|line| !line.starts_with("membership_version_state_path"))
            .collect::<Vec<_>>()
            .join("\n");
        let error = ServeConfig::parse(&input).expect_err("missing membership state path");
        assert!(error.to_string().contains("membership_version_state_path"));
    }

    #[test]
    fn cluster_requires_operator_installed_membership_trust() {
        let input = valid_cluster_toml()
            .lines()
            .filter(|line| {
                !line.starts_with("membership_signer_public_key_path")
                    && !line.starts_with("membership_signer_trust_path")
            })
            .collect::<Vec<_>>()
            .join("\n");
        let error = ServeConfig::parse(&input).expect_err("missing membership trust");
        assert!(
            error
                .to_string()
                .contains("membership signer public-key or trust-bundle path")
        );
    }

    #[test]
    fn direct_membership_public_key_requires_an_explicit_key_id() {
        let input = valid_cluster_toml()
            .lines()
            .filter(|line| !line.starts_with("membership_signer_trust_path"))
            .collect::<Vec<_>>()
            .join("\n");
        let error = ServeConfig::parse(&input).expect_err("accepted an unnamed direct key");
        assert!(error.to_string().contains("membership_signer_key_id"));

        let input = input.replace(
            "[cluster]\n",
            "[cluster]\nmembership_signer_key_id = \"publisher-1\"\n",
        );
        ServeConfig::parse(&input).expect("accepted a named direct key");
    }

    #[test]
    fn cluster_requires_https_checkpoint_authority() {
        let input = valid_cluster_toml().replace(
            "https://checkpoint.example.test/v1/checkpoint",
            "http://checkpoint.example.test/v1/checkpoint",
        );
        let error = ServeConfig::parse(&input).expect_err("accepted insecure checkpoint endpoint");
        assert!(error.to_string().contains("must use https://"));
    }

    #[test]
    fn cluster_rejects_reused_legacy_boot_id() {
        let input = valid_cluster_toml().replace(
            "node_id = \"relay-a\"",
            "node_id = \"relay-a\"\nboot_id = \"reused-boot\"",
        );
        let error = ServeConfig::parse(&input).expect_err("accepted a configured cluster boot id");
        assert!(error.to_string().contains("fresh process boot_id"));
    }

    #[test]
    fn cluster_rejects_unknown_insecure_transport_keys() {
        let input = format!("{}\ntls_skip_verify = true", valid_cluster_toml());
        assert!(
            ServeConfig::parse(&input).is_err(),
            "accepted TLS skip flag"
        );

        let input = format!("{}\n[cluster]\nh2_fallback = true", valid_cluster_toml());
        assert!(
            ServeConfig::parse(&input).is_err(),
            "accepted HTTP/2 fallback"
        );
    }

    #[test]
    fn cluster_rejects_node_identity_mismatch_and_invalid_policy() {
        let input = valid_cluster_toml().replace(
            "checkpoint_authority_trust_path = \"checkpoint-ca.pem\"",
            "checkpoint_authority_trust_path = \"checkpoint-ca.pem\"\nnode_id = \"relay-b\"",
        );
        let error = ServeConfig::parse(&input).expect_err("accepted a mismatched node identity");
        assert!(error.to_string().contains("cluster.node_id must match"));

        let input = valid_cluster_toml().replace("allowed_ports = [8443]", "allowed_ports = [0]");
        let error = ServeConfig::parse(&input).expect_err("accepted zero endpoint port");
        assert!(error.to_string().contains("unique and nonzero"));
    }

    #[test]
    fn checkpoint_client_identity_paths_are_optional_and_paired() {
        let input = valid_cluster_toml();
        let legacy = ServeConfig::parse(&input).unwrap();
        assert!(
            legacy
                .cluster
                .unwrap()
                .checkpoint_authority_client_cert_chain
                .is_none()
        );
        let anchor = "checkpoint_authority_trust_path = \"checkpoint-ca.pem\"";
        for fields in [
            "checkpoint_authority_client_cert_chain = \"client.pem\"",
            "checkpoint_authority_client_private_key = \"client.key\"",
            "checkpoint_authority_client_cert_chain = \"\"\ncheckpoint_authority_client_private_key = \"client.key\"",
        ] {
            assert!(
                ServeConfig::parse(&input.replace(anchor, &format!("{anchor}\n{fields}"))).is_err()
            );
        }
        let paired = input.replace(anchor, &format!(
            "{anchor}\ncheckpoint_authority_client_cert_chain = \"client.pem\"\ncheckpoint_authority_client_private_key = \"client.key\""
        ));
        let cluster = ServeConfig::parse(&paired).unwrap().cluster.unwrap();
        assert_eq!(
            cluster.checkpoint_authority_client_cert_chain.as_deref(),
            Some(Path::new("client.pem"))
        );
        assert_eq!(
            cluster.checkpoint_authority_client_private_key.as_deref(),
            Some(Path::new("client.key"))
        );
    }

    /// Second spellings of `[cluster]` settings, which nothing shipped or
    /// documented used, are refused by name instead of read or ignored.
    #[test]
    fn a_removed_cluster_setting_name_is_refused_by_name() {
        let input = include_str!("../../../examples/m7-cluster-relay.toml");
        ServeConfig::parse(input).expect("the example is valid");
        for name in [
            "peer_udp_bind",
            "private_peer_bind",
            "peer_cert_chain",
            "peer_private_key",
            "peer_client_ca",
            "membership_signer_public_key",
            "membership_public_key_path",
            "membership_signer_public_key_id",
            "membership_publisher_key_id",
            "membership_signer_trust_bundle",
            "membership_signer_trust_bundle_path",
            "membership_trust_bundle_path",
            "checkpoint_authority_url",
            "checkpoint_authority_trust_bundle",
            "checkpoint_authority_trust_bundle_path",
            "membership_state_path",
            "membership_version_state_file",
            "private_endpoint_policy",
            "signed_endpoint_policy",
            "node_identity",
            "membership_refresh_interval_seconds",
            "membership_revalidation_seconds",
            "checkpoint_request_timeout_seconds",
        ] {
            let error = ServeConfig::parse(
                &input.replace("\n[cluster]\n", &format!("\n[cluster]\n{name} = \"x\"\n")),
            )
            .expect_err(name)
            .to_string();
            assert!(
                error.contains(&format!("unknown field `{name}`")),
                "{name}: {error}"
            );
        }
    }
}
