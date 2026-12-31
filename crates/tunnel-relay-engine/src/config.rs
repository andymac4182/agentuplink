//! The limits and options a relay runs with.
//!
//! These are the typed inputs of [`crate::Relay`].  Reading them from a file
//! is the caller's: the `tunnel-relay` crate has the TOML configuration, and
//! another embedder may fill them however it likes.

use std::{sync::Arc, time::Duration};

use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{CallerAuth, OidcVerifier};
use tunnel_cluster_runtime::ClusterConfig;
use tunnel_core::{ConfigError as CoreConfigError, RotationConfig};
use tunnel_protocol::HttpWindow;

use crate::extension::{NoExtension, RelayExtension};

/// Default per-owner consumer admission bound.  It equals the default
/// `max_streams_per_device`, because one device must be able to use the whole
/// per-device stream allowance it is documented to have; a lower per-owner
/// bound makes that allowance unreachable through a single relay.  Fairness
/// still holds by default because the relay-global `max_pending_operations`
/// default is twice this value, so one owner scope can never take more than
/// half of a relay's concurrent ingress.  A deployment with many tenants per
/// relay can lower it deliberately.
pub const DEFAULT_MAX_PENDING_OPERATIONS_PER_OWNER: usize = 64;
/// A second of calls at a thousand a second, which is how long Redis can stand
/// still before a call is refused.
pub const DEFAULT_MAX_WAITING_CALLS: usize = 1_024;
/// Hard ceiling for the per-owner consumer admission bound.  It matches the
/// relay-global ceiling so the configuration cannot advertise a per-owner
/// allowance the process bound could never grant.
pub const MAX_PENDING_OPERATIONS_PER_OWNER_CEILING: usize = 128;
/// The ceiling for relay-wide consumer admission permits in every profile.
pub const MAX_PENDING_OPERATIONS_CEILING: usize = 8_192;
/// Proxy calls that may wait for one full exit unless configured.
pub const DEFAULT_MAX_WAITING_PER_EXIT: usize = 32;
/// As [`DEFAULT_MAX_WAITING_PER_EXIT`] for the `small-256` profile. It covers
/// about one second of 1,000 calls/s.
pub const HTTP_OPEN_SMALL_256_WAITING_PER_EXIT: usize = 1_024;
pub const MAX_WAITING_PER_EXIT_CEILING: usize = 4_096;
/// How long a proxy call waits for a full exit unless configured.
pub const DEFAULT_EXIT_WAIT: Duration = Duration::from_secs(1);
/// As [`DEFAULT_EXIT_WAIT`] for the `small-256` profile.
pub const HTTP_OPEN_SMALL_256_EXIT_WAIT: Duration = Duration::from_secs(2);
pub const MAX_EXIT_WAIT: Duration = Duration::from_secs(5);
/// The longest a relay may choose from what it read of an exit group.
pub const MAX_EXIT_GROUP_LIST: Duration = Duration::from_secs(1);
/// One part in this many of the relay-wide permits is kept for calls that did
/// not wait, unless configured.
const NEW_CALL_RESERVE_PART: usize = 8;
/// Records one stream may have in flight, or replies one session may await.
/// These are per-stream bounds and do not follow the relay-wide permits.
const STANDARD_RECORDS_PER_STREAM: usize = 128;
/// The default of [`RelayLimits::http_body_zstd_min_rtt`]: more than a round
/// trip within one data centre, less than one across a city or over Wi-Fi.
pub const DEFAULT_HTTP_BODY_ZSTD_MIN_RTT: Duration = Duration::from_millis(2);

/// The default of [`RelayLimits::http_body_zstd_max_busy_percent`]: near
/// enough to full that calls would soon wait for a processor.
pub const DEFAULT_HTTP_BODY_ZSTD_MAX_BUSY_PERCENT: u8 = 85;

/// The default of [`RelayLimits::http_wide_credit_mib`]: more than the streams
/// a relay admits by default can be granted.
pub const DEFAULT_HTTP_WIDE_CREDIT_MIB: usize = 2_048;
/// The opt-in owner-local HTTP profile's stream ceiling.  The ordinary
/// profile remains capped at 64 even when a relay process is configured to
/// serve this profile.
pub const HTTP_OPEN_SMALL_256_STREAMS: usize = 256;
/// The fewest relay-wide permits for this profile. One busy exit may consume the
/// full owner-local profile, and two at once about 15/16 of it each.
pub const HTTP_OPEN_SMALL_256_PENDING_OPERATIONS: usize = 512;
/// One owner may consume one exit's full stream allowance; the process bound
/// above still leaves the other busy exit room.
pub const HTTP_OPEN_SMALL_256_PENDING_PER_OWNER: usize = 256;

/// How a relay picks an exit of a group.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum ExitGroups {
    /// Every member in turn, wherever it is connected.
    #[default]
    Even,
    /// The least busy member of this relay. A member of another relay takes
    /// the call only when it is clearly less busy, and one that fails or
    /// stays silent comes last.
    LocalFirst,
}

/// The explicit relay configuration profile for one-RTT owner-local HTTP
/// openings. Kept as a small enum so unknown spellings fail at the TOML
/// boundary instead of silently selecting the standard profile.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum HttpOpenProfile {
    #[default]
    Standard,
    #[serde(rename = "small-256")]
    Small256,
}

/// Runtime limits enforced before a request or WebSocket message allocates
/// payload storage.  These are hard upper bounds for the M1 profile.
#[derive(Clone, Debug)]
pub struct RelayLimits {
    pub max_body_bytes: usize,
    pub max_control_bytes: usize,
    pub max_streams_per_device: usize,
    /// Relay-global consumer ingress admission permits.  This is a process
    /// bound: it is not tenant-scoped and must not be the only admission
    /// bound, or one tenant's in-flight operations refuse every other
    /// tenant's public request.
    pub max_pending_operations: usize,
    /// Consumer admission permits one `(tenant_id, device_id)` owner scope may
    /// hold at once.  Layered *under* `max_pending_operations`: the global cap
    /// still bounds the process, and the effective per-owner bound is
    /// `min(max_pending_operations_per_owner, max_pending_operations)` because
    /// the global permit is always reserved first.  The default keeps three
    /// quarters of the relay-global permits available to one owner scope, so a
    /// single owner retains headroom for its documented
    /// `max_streams_per_device` allowance spread across a cluster's non-owner
    /// ingress relays, while at least a quarter of relay ingress capacity can
    /// never be consumed by one tenant/device.  Deployments serving many
    /// concurrent tenants should lower it.
    pub max_pending_operations_per_owner: usize,
    /// Calls that may wait up to 2 seconds for one of the relay's own
    /// `max_pending_operations` places, `0..=8192`. Zero refuses at once.
    pub max_waiting_calls: usize,
    /// Proxy calls that may wait for one full exit, `0..=4096`. A tenant gets
    /// twice this and the relay four times this. `None` follows the profile:
    /// 32, or 1,024 for `small-256`. Zero refuses at once.
    pub max_waiting_per_exit: Option<usize>,
    /// How long such a call waits, at most 5 seconds. `None` follows the
    /// profile: 1 second, or 2 for `small-256`. Zero refuses at once.
    pub max_exit_wait: Option<Duration>,
    /// Relay-wide permits that calls which waited for a full exit may not
    /// take, so their backlog leaves room for calls to other exits and from
    /// other tenants. Below `max_pending_operations`. `None` keeps one eighth
    /// of it. Zero turns this off.
    pub new_call_reserve: Option<usize>,
    /// Keep places on an exit free for callers that have few calls open there,
    /// see `caller_may_take`. `None` follows the profile: on for `small-256`,
    /// off for 64 places, which stay as they were.
    pub share_exit_between_callers: Option<bool>,
    /// Which exit of a group a call goes to.
    pub exit_groups: ExitGroups,
    /// How long a relay may choose from what it last read of a group, at most
    /// one second. The chosen exit is always checked afresh. Zero reads the
    /// whole group for each call.
    pub exit_group_list: Duration,
    /// Let a group's call go to another exit, once, when the way to its exit's
    /// relay failed before anything of the request was sent.
    pub exit_group_move: bool,
    pub max_devices: usize,
    pub max_devices_per_user: usize,
    pub max_queue_messages: usize,
    pub max_queue_bytes: usize,
    /// Per-stream ceiling, negotiated independently with each exit.
    pub http_window_kib: HttpWindow,
    /// Opt in to the separately negotiated 32 MiB aggregate HTTP pool.
    /// Without the peer capability, the existing 20 MiB pool remains active.
    pub http_window_large_pool: bool,
    /// Negotiate short-lived opening offers for eligible proxy requests. New
    /// sessions only. On by default. `false` gives every request the ordinary
    /// opening.
    pub http_open_reservations: bool,
    /// Ask an exit in use to send a new offer each second, so that a call
    /// after a short pause needs no challenge of its own either. At most
    /// 1,024 exits at a time. Off by default.
    pub http_open_renew: bool,
    /// Select the same profile explicitly in SDK and TOML deployments.
    pub http_open_profile: HttpOpenProfile,
    /// Compress HTTP bodies between this relay and an exit that offers it,
    /// for `http-proxy-v1` services whose catalog record does not refuse it.
    /// New sessions only. On by default.
    pub http_body_zstd: bool,
    /// Leave bodies plain for an exit whose round trip is shorter than this.
    /// On a link that short, compressing costs more time than it saves. Zero
    /// compresses at any distance.
    pub http_body_zstd_min_rtt: Duration,
    /// Leave the bodies of new calls plain from this much load of the
    /// runtime's threads, until it has fallen to about half of it. 100 never
    /// stops.
    pub http_body_zstd_max_busy_percent: u8,
    /// How much the whole relay may promise its HTTP streams above the
    /// ordinary 128 KiB each way, in MiB.  What is promised can end up in this
    /// process, when a reader stops, so this and not the number of streams
    /// bounds it.  A stream that opens while it is used up gets the ordinary
    /// window for as long as it lasts.
    pub http_wide_credit_mib: usize,
    pub operation_timeout: Duration,
}

/// How many places of an exit one caller may hold for each that is free.
const HELD_FOR_EACH_FREE_PLACE: usize = 3;

/// Whether a caller with `held` calls open on an exit may open another while
/// `free` of its places are free.
///
/// Alone a caller gets three quarters of the places: 192 of 256. The more
/// callers are busy, the less each may hold. Only callers with a few calls each
/// can take the last places. It ends no call.
pub(crate) const fn caller_may_take(held: usize, free: usize) -> bool {
    held < free.saturating_mul(HELD_FOR_EACH_FREE_PLACE)
}

/// The same for the calls that wait for a full exit. A caller with few calls
/// open seldom waits, so one alone gets 15 of 16 places: 960 of 1,024.
pub(crate) const fn caller_may_wait(waiting: usize, free: usize) -> bool {
    waiting < free.saturating_mul(15)
}

impl Default for RelayLimits {
    fn default() -> Self {
        Self {
            max_body_bytes: 64 * 1024,
            max_control_bytes: 32 * 1024,
            max_streams_per_device: 64,
            max_pending_operations: 128,
            max_pending_operations_per_owner: DEFAULT_MAX_PENDING_OPERATIONS_PER_OWNER,
            max_waiting_calls: DEFAULT_MAX_WAITING_CALLS,
            max_waiting_per_exit: None,
            max_exit_wait: None,
            new_call_reserve: None,
            share_exit_between_callers: None,
            exit_groups: ExitGroups::Even,
            exit_group_list: Duration::ZERO,
            exit_group_move: false,
            max_devices: 1_024,
            max_devices_per_user: 16,
            max_queue_messages: 128,
            max_queue_bytes: 4 * 1024 * 1024,
            http_window_kib: HttpWindow::default(),
            http_window_large_pool: false,
            http_open_reservations: true,
            http_open_renew: false,
            http_open_profile: HttpOpenProfile::Standard,
            http_body_zstd: true,
            http_body_zstd_min_rtt: DEFAULT_HTTP_BODY_ZSTD_MIN_RTT,
            http_body_zstd_max_busy_percent: DEFAULT_HTTP_BODY_ZSTD_MAX_BUSY_PERCENT,
            http_wide_credit_mib: DEFAULT_HTTP_WIDE_CREDIT_MIB,
            operation_timeout: Duration::from_secs(30),
        }
    }
}

impl RelayLimits {
    /// Proxy calls that may wait for one full exit. Zero when waiting is off.
    #[must_use]
    pub fn waiting_per_exit(&self) -> usize {
        if self.exit_wait().is_zero() {
            return 0;
        }
        self.max_waiting_per_exit
            .unwrap_or(match self.http_open_profile {
                HttpOpenProfile::Standard => DEFAULT_MAX_WAITING_PER_EXIT,
                HttpOpenProfile::Small256 => HTTP_OPEN_SMALL_256_WAITING_PER_EXIT,
            })
    }

    /// How long a proxy call waits for a full exit.
    #[must_use]
    pub fn exit_wait(&self) -> Duration {
        self.max_exit_wait.unwrap_or(match self.http_open_profile {
            HttpOpenProfile::Standard => DEFAULT_EXIT_WAIT,
            HttpOpenProfile::Small256 => HTTP_OPEN_SMALL_256_EXIT_WAIT,
        })
    }

    /// Relay-wide permits that calls which waited may hold at once.
    #[must_use]
    pub fn permits_after_wait(&self) -> usize {
        let reserve = self
            .new_call_reserve
            .unwrap_or(self.max_pending_operations / NEW_CALL_RESERVE_PART);
        self.max_pending_operations.saturating_sub(reserve)
    }

    /// Whether one caller must leave places on an exit to others.
    #[must_use]
    pub fn shares_exits(&self) -> bool {
        self.share_exit_between_callers
            .unwrap_or(self.http_open_profile == HttpOpenProfile::Small256)
    }

    /// The most records one stream may have in flight. More relay-wide
    /// permits must not let one stream or session hold more memory.
    pub(crate) fn records_per_stream(&self, large_session: bool) -> usize {
        let ceiling = match self.http_open_profile {
            HttpOpenProfile::Small256 if large_session => HTTP_OPEN_SMALL_256_PENDING_OPERATIONS,
            HttpOpenProfile::Standard | HttpOpenProfile::Small256 => STANDARD_RECORDS_PER_STREAM,
        };
        self.max_pending_operations.min(ceiling)
    }

    pub fn validate(&self) -> Result<(), OptionsError> {
        if self.max_body_bytes == 0 || self.max_body_bytes > 64 * 1024 {
            return Err(OptionsError::Invalid("max_body_bytes must be 1..=65536"));
        }
        if self.max_control_bytes == 0 || self.max_control_bytes > 32 * 1024 {
            return Err(OptionsError::Invalid("max_control_bytes must be 1..=32768"));
        }
        if self.http_open_renew && !self.http_open_reservations {
            return Err(OptionsError::Invalid(
                "http_open_renew = true requires http_open_reservations = true",
            ));
        }
        match self.http_open_profile {
            HttpOpenProfile::Standard => {
                if self.max_streams_per_device == 0 || self.max_streams_per_device > 64 {
                    return Err(OptionsError::Invalid(
                        "max_streams_per_device must be 1..=64",
                    ));
                }
                if self.max_pending_operations == 0
                    || self.max_pending_operations > MAX_PENDING_OPERATIONS_CEILING
                {
                    return Err(OptionsError::Invalid(
                        "max_pending_operations must be 1..=8192",
                    ));
                }
                if self.max_pending_operations_per_owner == 0
                    || self.max_pending_operations_per_owner
                        > MAX_PENDING_OPERATIONS_PER_OWNER_CEILING
                {
                    return Err(OptionsError::Invalid(
                        "max_pending_operations_per_owner must be 1..=128",
                    ));
                }
            }
            HttpOpenProfile::Small256 => {
                if !self.http_open_reservations {
                    return Err(OptionsError::Invalid(
                        "http_open_profile = small-256 requires http_open_reservations = true",
                    ));
                }
                if self.max_streams_per_device != HTTP_OPEN_SMALL_256_STREAMS
                    || !(HTTP_OPEN_SMALL_256_PENDING_OPERATIONS..=MAX_PENDING_OPERATIONS_CEILING)
                        .contains(&self.max_pending_operations)
                    || self.max_pending_operations_per_owner
                        != HTTP_OPEN_SMALL_256_PENDING_PER_OWNER
                    || self.max_queue_messages < 512
                {
                    return Err(OptionsError::Invalid(
                        "http_open_profile = small-256 requires max_streams_per_device = 256, max_pending_operations = 512..=8192, max_pending_operations_per_owner = 256, and max_queue_messages >= 512",
                    ));
                }
                if self.max_control_bytes != tunnel_protocol::control::MAX_CONTROL_MESSAGE_BYTES {
                    return Err(OptionsError::Invalid(
                        "http_open_profile = small-256 requires a 32768-byte rotation control limit",
                    ));
                }
                if self.http_window_kib != HttpWindow::MiB1
                    || !self.http_window_large_pool
                    || self.max_queue_bytes != HttpWindow::RELAY_QUEUE_BYTES
                {
                    return Err(OptionsError::Invalid(
                        "http_open_profile = small-256 requires http_window_kib = 1024, http_window_large_pool = true, and max_queue_bytes = 67108864",
                    ));
                }
            }
        }
        if self.max_waiting_calls > MAX_PENDING_OPERATIONS_CEILING {
            return Err(OptionsError::Invalid(
                "max_waiting_calls must be 0..=8192; 0 refuses at once",
            ));
        }
        if self
            .max_waiting_per_exit
            .is_some_and(|places| places > MAX_WAITING_PER_EXIT_CEILING)
        {
            return Err(OptionsError::Invalid(
                "max_waiting_per_exit must be 0..=4096; 0 refuses at once",
            ));
        }
        if self.max_exit_wait.is_some_and(|wait| wait > MAX_EXIT_WAIT) {
            return Err(OptionsError::Invalid(
                "exit_wait_ms must be 0..=5000; 0 refuses at once",
            ));
        }
        if self.exit_group_list > MAX_EXIT_GROUP_LIST {
            return Err(OptionsError::Invalid(
                "exit_group_list_ms must be 0..=1000; 0 reads the group for each call",
            ));
        }
        if self
            .new_call_reserve
            .is_some_and(|reserve| reserve >= self.max_pending_operations)
        {
            return Err(OptionsError::Invalid(
                "new_call_reserve must be below max_pending_operations; 0 turns it off",
            ));
        }
        if self.max_devices == 0 || self.max_devices > 1_000_000 {
            return Err(OptionsError::Invalid("max_devices must be 1..=1000000"));
        }
        if self.max_devices_per_user == 0 || self.max_devices_per_user > 1_000_000 {
            return Err(OptionsError::Invalid(
                "max_devices_per_user must be 1..=1000000",
            ));
        }
        if self.max_queue_messages == 0 || self.max_queue_messages > 1_024 {
            return Err(OptionsError::Invalid("max_queue_messages must be 1..=1024"));
        }
        if self.max_queue_bytes < 256 * 1024 || self.max_queue_bytes > 64 * 1024 * 1024 {
            return Err(OptionsError::Invalid(
                "max_queue_bytes must be 256KiB..=64MiB",
            ));
        }
        if !self.http_window_kib.is_standard()
            && (self.max_queue_bytes != HttpWindow::RELAY_QUEUE_BYTES
                || self.max_queue_messages < 128)
        {
            return Err(OptionsError::Invalid(
                "http_window_kib above 128 requires max_queue_bytes = 67108864 and max_queue_messages >= 128",
            ));
        }
        if self.http_window_large_pool && self.http_window_kib.is_standard() {
            return Err(OptionsError::Invalid(
                "http_window_large_pool requires http_window_kib = 512 or 1024",
            ));
        }
        if self.http_body_zstd_min_rtt > Duration::from_secs(1) {
            return Err(OptionsError::Invalid(
                "http_body_zstd_min_rtt_ms must be 0..=1000",
            ));
        }
        if !(1..=100).contains(&self.http_body_zstd_max_busy_percent) {
            return Err(OptionsError::Invalid(
                "http_body_zstd_max_busy_percent must be 1..=100",
            ));
        }
        if !(1..=1_048_576).contains(&self.http_wide_credit_mib) {
            return Err(OptionsError::Invalid(
                "http_wide_credit_mib must be 1..=1048576",
            ));
        }
        if self.operation_timeout.is_zero() || self.operation_timeout > Duration::from_secs(300) {
            return Err(OptionsError::Invalid(
                "operation_timeout must be 1..=300 seconds",
            ));
        }
        Ok(())
    }
}

/// Options supplied by an embedding application or test harness.
///
/// Listener creation and TLS configuration stay outside this crate.  The
/// transport crate owns certificate verification and injects its typed
/// identity.  `start` accepts already-bound listeners so a harness can use
/// ephemeral ports without a second configuration path.
#[derive(Clone)]
pub struct RelayOptions {
    pub node_id: String,
    pub boot_id: String,
    pub deployment_incarnation: String,
    /// Optional M7 configuration.  The relay runtime does not consume this
    /// field yet; keeping it on the typed options lets the M7 transport wire
    /// it in without adding a second configuration path.
    pub cluster: Option<ClusterConfig>,
    pub limits: RelayLimits,
    /// The exact route table used by discovery, HTTP, WebSocket and owner
    /// admission. `new` installs OIDC as the compatibility default; embeddings
    /// can provide an explicit provider table without a placeholder OIDC.
    pub caller_auth: Arc<CallerAuth>,
    /// Lets the public edge of every relay in the cluster reach this one's
    /// devices.  `None` when no relay of the deployment has such an edge.
    pub public_edge: Option<PublicEdge>,
    pub challenge_interval: Duration,
    pub owner_lease: Duration,
    /// See `device_follow_network` in the relay's configuration file.
    pub device_follow_network: bool,
    /// Seconds an opted-in idle exit may keep only its control socket.
    /// Zero (the default) keeps the two-socket steady state.
    pub idle_data_park_seconds: u64,
    pub rotation: RotationConfig,
    pub shutdown: CancellationToken,
    /// What the program around this relay adds to it; nothing by default.
    pub extension: Arc<dyn RelayExtension>,
}

/// The identity a relay's own public edge calls with, and what it may open.
///
/// Every relay of a deployment derives the same one from its shared state.
/// An owner knows it on the private peer path only: consumer listeners never
/// take it, and it opens nothing but its own profiles.
#[derive(Clone)]
pub struct PublicEdge {
    pub verifier: Arc<OidcVerifier>,
    pub exports: crate::HttpForwardExports,
}

impl RelayOptions {
    pub fn new(oidc: Arc<OidcVerifier>) -> Self {
        let caller_auth =
            Arc::new(CallerAuth::oidc(Arc::clone(&oidc)).expect("validated OIDC caller policy"));
        Self::with_auth(caller_auth)
    }

    /// Construct relay options without creating an unused OIDC verifier.
    pub fn new_with_caller_auth(caller_auth: Arc<CallerAuth>) -> Self {
        Self::with_auth(caller_auth)
    }

    /// Replace the default route table with an explicitly configured caller
    /// policy, including a default-deny table for external providers.
    #[must_use]
    pub fn with_caller_auth(mut self, caller_auth: Arc<CallerAuth>) -> Self {
        self.caller_auth = caller_auth;
        self
    }

    fn with_auth(caller_auth: Arc<CallerAuth>) -> Self {
        Self {
            node_id: "relay-local".into(),
            boot_id: uuid::Uuid::new_v4().to_string(),
            deployment_incarnation: "m1-local".into(),
            cluster: None,
            limits: RelayLimits::default(),
            caller_auth,
            public_edge: None,
            challenge_interval: Duration::from_secs(2),
            owner_lease: Duration::from_secs(30),
            device_follow_network: false,
            idle_data_park_seconds: 0,
            rotation: RotationConfig::default(),
            shutdown: CancellationToken::new(),
            extension: Arc::new(NoExtension),
        }
    }

    pub fn validate(&self) -> Result<(), OptionsError> {
        if self.node_id.is_empty() || self.node_id.len() > 128 {
            return Err(OptionsError::Invalid("node_id must contain 1..=128 bytes"));
        }
        if self.boot_id.is_empty() || self.boot_id.len() > 128 {
            return Err(OptionsError::Invalid("boot_id must contain 1..=128 bytes"));
        }
        if self.deployment_incarnation.is_empty() || self.deployment_incarnation.len() > 128 {
            return Err(OptionsError::Invalid(
                "deployment_incarnation must contain 1..=128 bytes",
            ));
        }
        if self.challenge_interval.is_zero() || self.challenge_interval > Duration::from_secs(5) {
            return Err(OptionsError::Invalid(
                "challenge_interval must be <= 5 seconds",
            ));
        }
        if self.owner_lease < MIN_OWNER_LEASE || self.owner_lease > MAX_OWNER_LEASE {
            return Err(OptionsError::Invalid("owner_lease must be 18..=30 seconds"));
        }
        self.limits.validate()?;
        self.rotation.validate().map_err(OptionsError::Rotation)?;
        if self.idle_data_park_seconds > 86_400 {
            return Err(OptionsError::Invalid(
                "idle_data_park_seconds must be 0..=86400",
            ));
        }
        if let Some(cluster) = &self.cluster {
            cluster.validate().map_err(OptionsError::Invalid)?;
            if let Some(cluster_node_id) = &cluster.node_id
                && cluster_node_id != &self.node_id
            {
                return Err(OptionsError::Invalid(
                    "cluster.node_id must match the relay node_id",
                ));
            }
        }
        Ok(())
    }
}

/// The shortest owner lease (coordinator decision on the Opus review of
/// #225). A lease is renewed once a third of it has elapsed, so the two
/// thirds left must exceed the owner safety margin (skew + 4 s = 9 s) plus a
/// late renewal: one maintenance tick (500 ms) and one Redis reply deadline
/// (2 s). Otherwise a renewal that lands late opens a window in which ticket
/// issuance is refused. It was 6 s while the margin was 5 s.
pub const MIN_OWNER_LEASE: Duration = Duration::from_secs(18);
/// The longest owner lease a relay may be configured with. A relay that
/// stops renewing loses every device it owns within this bound; the
/// prolonged-unready ownership surrender (M7-C184) is derived from it.
pub use tunnel_cluster_runtime::MAX_OWNER_LEASE;
const _: () = assert!(
    MIN_OWNER_LEASE.as_millis() * 2 / 3
        > crate::actor::OWNER_LEASE_SAFETY_MARGIN.as_millis()
            + crate::actor::MAINTENANCE_TICK.as_millis()
            + tunnel_catalog::REDIS_OPERATION_TIMEOUT.as_millis()
);
const _: () = assert!(MIN_OWNER_LEASE.as_secs() == 18);

/// Limits or options outside their bounds.
#[derive(Debug)]
pub enum OptionsError {
    Rotation(CoreConfigError),
    Invalid(&'static str),
}

impl std::fmt::Display for OptionsError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rotation(error) => write!(formatter, "invalid rotation policy: {error}"),
            Self::Invalid(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for OptionsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Rotation(error) => Some(error),
            Self::Invalid(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_catalog::{ApprovedJwk, OidcConfig};

    fn oidc() -> Arc<OidcVerifier> {
        // A placeholder Ed25519 public key: these tests never validate a
        // token, and an HMAC secret can no longer be approved as an RSA key.
        let key = ApprovedJwk::from_ed25519_der("test", &[0_u8; 32]).expect("test key");
        let config = OidcConfig::new(
            "https://issuer.example.test/",
            ["agent-tunnel".to_owned()],
            vec![key],
        )
        .expect("test OIDC config");
        Arc::new(OidcVerifier::new(config).expect("test OIDC verifier"))
    }

    #[test]
    fn per_owner_admission_bound_defaults_below_the_relay_global_bound() {
        let limits = RelayLimits::default();
        limits.validate().expect("default limits validate");
        assert_eq!(
            limits.max_pending_operations_per_owner,
            DEFAULT_MAX_PENDING_OPERATIONS_PER_OWNER
        );
        assert!(
            limits.max_pending_operations_per_owner < limits.max_pending_operations,
            "the per-owner bound must leave relay-global capacity for other tenants"
        );
        assert!(
            limits.max_pending_operations_per_owner <= MAX_PENDING_OPERATIONS_PER_OWNER_CEILING,
            "the per-owner bound must respect its hard ceiling"
        );
    }

    #[test]
    fn default_limits_keep_the_per_device_stream_allowance_reachable() {
        // A single device holding one in-flight operation per stream needs as
        // many per-owner admission permits as its stream allowance; the
        // defaults shipped 48 permits against 64 streams, so the configured
        // saturation workload refused an authorized consumer with 429.
        let limits = RelayLimits::default();
        assert!(
            limits.max_pending_operations_per_owner >= limits.max_streams_per_device,
            "default per-owner admission bound {} must not sit below the default stream allowance {}",
            limits.max_pending_operations_per_owner,
            limits.max_streams_per_device
        );
        assert!(
            limits.max_pending_operations >= limits.max_pending_operations_per_owner,
            "the relay-global bound must be able to grant the per-owner bound"
        );
    }

    #[test]
    fn per_owner_admission_bound_rejects_zero_and_above_the_ceiling() {
        let limits = |max_pending_operations_per_owner| RelayLimits {
            max_pending_operations_per_owner,
            ..RelayLimits::default()
        };
        for invalid in [0, MAX_PENDING_OPERATIONS_PER_OWNER_CEILING + 1] {
            let error = limits(invalid)
                .validate()
                .expect_err("accepted an out-of-range per-owner admission bound");
            assert_eq!(
                error.to_string(),
                "max_pending_operations_per_owner must be 1..=128"
            );
        }
        for valid in [
            RelayLimits::default().max_streams_per_device,
            MAX_PENDING_OPERATIONS_PER_OWNER_CEILING,
        ] {
            limits(valid)
                .validate()
                .expect("in-range per-owner bound validates");
        }
        // A deployment may deliberately choose a lower per-owner bound as
        // backpressure; only the defaults must keep the documented per-device
        // stream allowance reachable, which the test below pins.
        limits(1)
            .validate()
            .expect("a deliberate lower bound validates");
    }

    #[test]
    fn relay_options_default_to_and_validate_shared_rotation_policy() {
        let options = RelayOptions::new(oidc());
        assert_eq!(options.rotation, RotationConfig::default());
        options.validate().expect("default relay options");

        let mut invalid = options;
        invalid.rotation.interval_seconds = 0;
        let error = invalid.validate().expect_err("invalid rotation interval");
        assert!(error.to_string().contains("rotation.interval_seconds"));
    }

    /// Opus review of #225, B2: the owner safety margin tracks the cluster
    /// skew (skew + 4 s), and the shortest owner lease leaves a renewed owner
    /// more than that margin.
    #[test]
    fn owner_lease_safety_margin_tracks_the_cluster_skew() {
        assert_eq!(
            crate::actor::OWNER_LEASE_SAFETY_MARGIN,
            tunnel_catalog::clock::MAX_CLUSTER_CLOCK_SKEW + Duration::from_secs(4)
        );
        assert!(
            MIN_OWNER_LEASE * 2 / 3
                > crate::actor::OWNER_LEASE_SAFETY_MARGIN
                    + crate::actor::MAINTENANCE_TICK
                    + tunnel_catalog::REDIS_OPERATION_TIMEOUT
        );
        let mut options = RelayOptions::new(oidc());
        options.owner_lease = MIN_OWNER_LEASE;
        options.validate().expect("the minimum lease is accepted");
        options.owner_lease = MIN_OWNER_LEASE - Duration::from_secs(1);
        assert_eq!(
            options
                .validate()
                .expect_err("a lease below the minimum is refused")
                .to_string(),
            "owner_lease must be 18..=30 seconds"
        );
    }

    #[test]
    fn wide_permits_do_not_grow_one_stream() {
        let mut limits = RelayLimits {
            max_pending_operations: 8_192,
            ..RelayLimits::default()
        };
        limits.validate().expect("a fleet's permits");
        assert_eq!(limits.records_per_stream(false), 128);
        assert_eq!(limits.records_per_stream(true), 128);
        limits.http_open_profile = HttpOpenProfile::Small256;
        assert_eq!(limits.records_per_stream(true), 512);
        assert_eq!(limits.records_per_stream(false), 128);
        limits.max_pending_operations = 2;
        assert_eq!(limits.records_per_stream(true), 2);
    }
}
