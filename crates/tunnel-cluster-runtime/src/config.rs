//! Operator-provisioned cluster configuration and validation bounds.

use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

use serde::Deserialize;
use tunnel_protocol::congestion::MasqueCongestion;
use tunnel_transport::PeerCarrier;

pub const MAX_CLUSTER_AUTHORIZED_NODES: usize = 32;
pub const MAX_CLUSTER_RECORD_LIFETIME_SECONDS: u64 = 60;
pub const MAX_CLUSTER_REFRESH_SECONDS: u64 = 20;
pub const MAX_CLUSTER_RECONCILE_SECONDS: u64 = 5;
pub const MAX_CLUSTER_IDLE_TIMEOUT_SECONDS: u64 = 60;
pub const MAX_CLUSTER_DRAIN_SECONDS: u64 = 30;
pub const MAX_CLUSTER_CHECKPOINT_TIMEOUT_SECONDS: u64 = 2;
/// What `cluster.peer_links` may be.
pub const PEER_LINKS: std::ops::RangeInclusive<usize> = 16..=512;
/// The one cluster-internal skew bound (M7-C173).
pub const MAX_CLUSTER_CLOCK_SKEW_SECONDS: u64 =
    tunnel_catalog::clock::MAX_CLUSTER_CLOCK_SKEW_SECONDS;
const _: () = assert!(MAX_CLUSTER_CLOCK_SKEW_SECONDS == 5);
pub const MAX_CLUSTER_REKEY_CONVERGENCE_SECONDS: u64 = 3600;
pub const MAX_CLUSTER_REKEY_OVERLAP_SECONDS: u64 = 600;
/// systemd's and Fly's limits on a stop in `deploy/` leave room for this.
pub const MAX_LEAVE_SECONDS: u64 = 30;
/// The rate at which exits joined in the largest test of one relay.
pub const MAX_EVEN_OUT_PER_SECOND: u32 = 300;

fn default_membership_record_lifetime_seconds() -> u64 {
    MAX_CLUSTER_RECORD_LIFETIME_SECONDS
}

fn default_membership_refresh_seconds() -> u64 {
    MAX_CLUSTER_REFRESH_SECONDS
}

fn default_membership_reconcile_seconds() -> u64 {
    MAX_CLUSTER_RECONCILE_SECONDS
}

fn default_peer_idle_timeout_seconds() -> u64 {
    MAX_CLUSTER_IDLE_TIMEOUT_SECONDS
}

fn default_peer_drain_timeout_seconds() -> u64 {
    MAX_CLUSTER_DRAIN_SECONDS
}

fn default_checkpoint_timeout_seconds() -> u64 {
    MAX_CLUSTER_CHECKPOINT_TIMEOUT_SECONDS
}

fn default_tolerated_unreachable_peers() -> usize {
    tunnel_cluster::membership::MAX_AUTHORIZED_NODES - 1
}

fn default_cluster_clock_skew_seconds() -> u64 {
    MAX_CLUSTER_CLOCK_SKEW_SECONDS
}

fn default_peer_transports() -> Vec<PeerCarrier> {
    #[cfg(feature = "http3")]
    let carrier = PeerCarrier::Http3;
    #[cfg(not(feature = "http3"))]
    let carrier = PeerCarrier::Http2;
    vec![carrier]
}

/// One name or a list of them.
fn peer_carriers<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Vec<PeerCarrier>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged, expecting = "a transport's name or a list of them")]
    enum Names {
        One(String),
        Several(Vec<String>),
    }
    let names = match Names::deserialize(input)? {
        Names::One(name) => vec![name],
        Names::Several(names) => names,
    };
    names
        .iter()
        .map(|name| {
            name.parse()
                .map_err(|error| serde::de::Error::custom(format!("{name:?} {error}")))
        })
        .collect()
}

fn accepted_peer_carriers<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<Vec<PeerCarrier>>, D::Error> {
    peer_carriers(input).map(Some)
}

/// Operator-provisioned constraints for signed private peer endpoints.
///
/// The membership publisher signs the endpoint advertised by a relay.  This
/// local policy is the independently trusted constraint used when that record
/// is checked.  An empty host list means that only private IP literals are
/// accepted; the default policy therefore does not trust private DNS by
/// accident.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct PrivateEndpointPolicyConfig {
    #[serde(alias = "hosts")]
    pub allowed_hosts: Vec<String>,
    #[serde(alias = "server_names")]
    pub allowed_server_names: Vec<String>,
    #[serde(alias = "ports")]
    pub allowed_ports: Vec<u16>,
    pub require_private_ip: bool,
}

impl Default for PrivateEndpointPolicyConfig {
    fn default() -> Self {
        Self {
            allowed_hosts: Vec::new(),
            allowed_server_names: Vec::new(),
            allowed_ports: vec![8443],
            require_private_ip: true,
        }
    }
}

impl PrivateEndpointPolicyConfig {
    pub fn validate_policy(&self) -> Result<(), &'static str> {
        if self.allowed_hosts.len() > MAX_CLUSTER_AUTHORIZED_NODES
            || self.allowed_server_names.len() > MAX_CLUSTER_AUTHORIZED_NODES
        {
            return Err("cluster endpoint policy allowlists must contain at most 32 entries");
        }
        if self.allowed_ports.is_empty() || self.allowed_ports.len() > MAX_CLUSTER_AUTHORIZED_NODES
        {
            return Err("cluster endpoint policy must contain 1..=32 ports");
        }

        let mut ports = BTreeSet::new();
        for port in &self.allowed_ports {
            if *port == 0 || !ports.insert(*port) {
                return Err("cluster endpoint policy ports must be unique and nonzero");
            }
        }

        let mut hosts = BTreeSet::new();
        for host in &self.allowed_hosts {
            if !validate_endpoint_host(host)
                || host != &host.to_ascii_lowercase()
                || !hosts.insert(host)
            {
                return Err("cluster endpoint policy hosts must be unique, valid, and lower-case");
            }
        }

        let mut server_names = BTreeSet::new();
        for server_name in &self.allowed_server_names {
            if !validate_server_name(server_name)
                || server_name != &server_name.to_ascii_lowercase()
                || !server_names.insert(server_name)
            {
                return Err(
                    "cluster endpoint policy server names must be unique, valid, and lower-case",
                );
            }
        }

        if self.allowed_hosts.is_empty() && !self.require_private_ip {
            return Err("cluster endpoint policy without hosts must require private IP literals");
        }
        Ok(())
    }
}

/// Select a Redis-authoritative peer registry instead of an operator-signed
/// inventory. Anyone able to write this registry can admit a new peer.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RedisMembershipConfig {
    /// Private TCP endpoint reachable by every other relay. May differ from
    /// the listener bind address when the host maps ports.
    pub advertise: SocketAddr,
}

/// Optional M7 relay-cluster configuration.
///
/// The executable consumes this boundary to construct the private QUIC/H3
/// listener and signed membership runtime.  All key and trust material is
/// referenced by path so this configuration never contains private
/// membership-signing or CA key material.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClusterConfig {
    pub deployment_id: String,
    pub peer_bind: SocketAddr,
    /// Enable Redis-backed relay membership. An absent table always requires operator trust.
    #[serde(default)]
    pub redis_membership: Option<RedisMembershipConfig>,
    #[serde(default, alias = "peer_certificate")]
    pub peer_tls_cert_chain: PathBuf,
    #[serde(default, alias = "peer_key")]
    pub peer_tls_private_key: PathBuf,
    #[serde(default, alias = "peer_ca")]
    pub peer_tls_client_ca: PathBuf,

    /// At least one operator-installed public-key or trust-bundle path is
    /// required.  Both may be supplied during a signer rotation overlap.
    #[serde(default)]
    pub membership_signer_public_key_path: Option<PathBuf>,
    /// Identifier paired with the raw/hex public key at
    /// `membership_signer_public_key_path`.  A trust document containing
    /// named keys does not need this field.
    #[serde(default)]
    pub membership_signer_key_id: Option<String>,
    #[serde(default)]
    pub membership_signer_trust_path: Option<PathBuf>,

    #[serde(default)]
    pub checkpoint_authority_endpoint: String,
    #[serde(default)]
    pub checkpoint_authority_trust_path: PathBuf,

    /// Optional HTTPS client identity, separate from membership signing trust.
    /// Both paths must be configured together. Required by an mTLS authority.
    #[serde(default)]
    pub checkpoint_authority_client_cert_chain: Option<PathBuf>,
    #[serde(default)]
    pub checkpoint_authority_client_private_key: Option<PathBuf>,

    /// Required local high-water fence file.  The relay opens this path in
    /// persisted cluster mode and never silently creates an empty state.
    #[serde(default)]
    pub membership_version_state_path: PathBuf,

    #[serde(default)]
    pub endpoint_policy: PrivateEndpointPolicyConfig,

    /// When present, the cluster section repeats the top-level node identity
    /// and is checked against it.  Omitting it uses the existing `node_id`
    /// field, avoiding a breaking change to M1/M2 configuration.
    #[serde(default)]
    pub node_id: Option<String>,

    /// Bounds from the M7 membership and peer contracts.  They are exposed as
    /// seconds so the TOML representation stays simple and deterministic.
    #[serde(default = "default_membership_record_lifetime_seconds")]
    pub membership_record_lifetime_seconds: u64,
    #[serde(default = "default_membership_refresh_seconds")]
    pub membership_refresh_seconds: u64,
    #[serde(default = "default_membership_reconcile_seconds")]
    pub membership_reconcile_seconds: u64,
    #[serde(default = "default_peer_idle_timeout_seconds")]
    pub peer_idle_timeout_seconds: u64,
    #[serde(default = "default_peer_drain_timeout_seconds")]
    pub peer_drain_timeout_seconds: u64,
    #[serde(default = "default_checkpoint_timeout_seconds")]
    pub checkpoint_timeout_seconds: u64,
    #[serde(default = "default_cluster_clock_skew_seconds")]
    pub max_clock_skew_seconds: u64,

    /// How many peers may stop answering before this relay stops serving
    /// (task row M7-C225).
    #[serde(default = "default_tolerated_unreachable_peers")]
    pub tolerated_unreachable_peers: usize,

    /// How long this relay may take, when it is told to stop, to let its exits
    /// go to other relays first (task row M7-C266).
    #[serde(default)]
    pub leave_seconds: u64,

    /// How many exits a second this relay may let go to other relays while it
    /// holds more than a quarter above the average of all relays (task row
    /// M7-C269).
    #[serde(default)]
    pub even_out_per_second: u32,

    /// Up to how many connections this relay opens to its peers, and how many
    /// it takes from them (task row M7-C223).
    #[serde(default)]
    pub peer_links: Option<usize>,

    /// Optional successor peer certificate chain and private key for a live
    /// peer-key rotation (task row M8-C46).
    #[serde(default)]
    pub peer_tls_next_cert_chain: Option<PathBuf>,
    #[serde(default)]
    pub peer_tls_next_private_key: Option<PathBuf>,
    /// How long a staged successor's SPKI must stay approved by the verified
    /// record before new handshakes present it.
    #[serde(default)]
    pub peer_rekey_convergence_seconds: Option<u64>,
    /// How long the predecessor may keep serving after the switch before the
    /// relay retires it locally.
    #[serde(default)]
    pub peer_rekey_overlap_seconds: Option<u64>,

    /// What this relay reaches the other relays over (`docs/relay-mesh-http.md`).
    #[serde(
        default = "default_peer_transports",
        deserialize_with = "peer_carriers"
    )]
    pub peer_transport: Vec<PeerCarrier>,
    /// What this relay accepts from the others. Absent, what `peer_transport`
    /// names.
    #[serde(default, deserialize_with = "accepted_peer_carriers")]
    pub peer_accept: Option<Vec<PeerCarrier>>,
    /// How this relay slows down for loss when it sends to the others.
    #[serde(default)]
    pub peer_congestion: MasqueCongestion,
}

impl ClusterConfig {
    /// The transports this relay accepts from the others.
    #[must_use]
    pub fn accepted_peer_transports(&self) -> &[PeerCarrier] {
        self.peer_accept.as_deref().unwrap_or(&self.peer_transport)
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        validate_cluster_identifier(&self.deployment_id, "cluster.deployment_id")?;
        if self.peer_bind.port() == 0 {
            return Err("cluster.peer_bind must use a nonzero port");
        }
        let each_once = |transports: &[PeerCarrier]| {
            let twice = |(place, transport)| transports[..place].contains(transport);
            !transports.is_empty() && !transports.iter().enumerate().any(twice)
        };
        if !each_once(&self.peer_transport) {
            return Err("cluster.peer_transport must name at least one transport, and none twice");
        }
        if !each_once(self.accepted_peer_transports()) {
            return Err("cluster.peer_accept must name at least one transport, and none twice");
        }
        #[cfg(not(feature = "http3"))]
        if self.peer_transport.contains(&PeerCarrier::Http3)
            || self
                .accepted_peer_transports()
                .contains(&PeerCarrier::Http3)
        {
            return Err("HTTP/3 peer transport requires the http3 build feature");
        }
        #[cfg(not(feature = "http3"))]
        if self.peer_congestion != MasqueCongestion::Cubic {
            return Err("cluster.peer_congestion requires the http3 build feature");
        }
        if let Some(redis) = &self.redis_membership {
            self.validate_redis_membership(redis)?;
        } else {
            self.validate_operator_membership()?;
        }
        self.endpoint_policy.validate_policy()?;

        if let Some(node_id) = &self.node_id {
            validate_cluster_identifier(node_id, "cluster.node_id")?;
        }

        bounded_cluster_seconds(
            self.membership_record_lifetime_seconds,
            1,
            MAX_CLUSTER_RECORD_LIFETIME_SECONDS,
            "cluster.membership_record_lifetime_seconds must be 1..=60",
        )?;
        bounded_cluster_seconds(
            self.membership_refresh_seconds,
            1,
            MAX_CLUSTER_REFRESH_SECONDS,
            "cluster.membership_refresh_seconds must be 1..=20",
        )?;
        bounded_cluster_seconds(
            self.membership_reconcile_seconds,
            1,
            MAX_CLUSTER_RECONCILE_SECONDS,
            "cluster.membership_reconcile_seconds must be 1..=5",
        )?;
        bounded_cluster_seconds(
            self.peer_idle_timeout_seconds,
            1,
            MAX_CLUSTER_IDLE_TIMEOUT_SECONDS,
            "cluster.peer_idle_timeout_seconds must be 1..=60",
        )?;
        bounded_cluster_seconds(
            self.peer_drain_timeout_seconds,
            1,
            MAX_CLUSTER_DRAIN_SECONDS,
            "cluster.peer_drain_timeout_seconds must be 1..=30",
        )?;
        bounded_cluster_seconds(
            self.checkpoint_timeout_seconds,
            1,
            MAX_CLUSTER_CHECKPOINT_TIMEOUT_SECONDS,
            "cluster.checkpoint_timeout_seconds must be 1..=2",
        )?;
        if self.max_clock_skew_seconds > MAX_CLUSTER_CLOCK_SKEW_SECONDS {
            return Err("cluster.max_clock_skew_seconds must be 0..=5");
        }
        if self.leave_seconds > MAX_LEAVE_SECONDS {
            return Err("cluster.leave_seconds must be 0..=30");
        }
        if self.even_out_per_second > MAX_EVEN_OUT_PER_SECOND {
            return Err("cluster.even_out_per_second must be 0..=300");
        }
        if self.tolerated_unreachable_peers >= tunnel_cluster::membership::MAX_AUTHORIZED_NODES {
            return Err("cluster.tolerated_unreachable_peers must be 0..=31");
        }
        if self
            .peer_links
            .is_some_and(|links| !PEER_LINKS.contains(&links))
        {
            return Err("cluster.peer_links must be 16..=512");
        }
        if self.membership_refresh_seconds > self.membership_record_lifetime_seconds {
            return Err("cluster.membership_refresh_seconds must not exceed the record lifetime");
        }
        match (
            &self.peer_tls_next_cert_chain,
            &self.peer_tls_next_private_key,
        ) {
            (None, None) => {}
            (Some(chain), Some(key)) => {
                validate_config_path(chain, "cluster.peer_tls_next_cert_chain")?;
                validate_config_path(key, "cluster.peer_tls_next_private_key")?;
                if chain == &self.peer_tls_cert_chain || key == &self.peer_tls_private_key {
                    return Err(
                        "cluster.peer_tls_next_* must name files distinct from the current peer identity",
                    );
                }
            }
            _ => {
                return Err(
                    "cluster.peer_tls_next_cert_chain and cluster.peer_tls_next_private_key must be set together",
                );
            }
        }
        if let Some(seconds) = self.peer_rekey_convergence_seconds
            && (seconds < self.membership_reconcile_seconds.saturating_mul(2)
                || seconds > MAX_CLUSTER_REKEY_CONVERGENCE_SECONDS)
        {
            return Err(
                "cluster.peer_rekey_convergence_seconds must be at least twice the reconcile interval and at most 3600",
            );
        }
        if let Some(seconds) = self.peer_rekey_overlap_seconds
            && (seconds < self.peer_drain_timeout_seconds
                || seconds > MAX_CLUSTER_REKEY_OVERLAP_SECONDS)
        {
            return Err(
                "cluster.peer_rekey_overlap_seconds must be at least the peer drain timeout and at most 600",
            );
        }
        Ok(())
    }

    fn validate_operator_membership(&self) -> Result<(), &'static str> {
        validate_config_path(&self.peer_tls_cert_chain, "cluster.peer_tls_cert_chain")?;
        validate_config_path(&self.peer_tls_private_key, "cluster.peer_tls_private_key")?;
        validate_config_path(&self.peer_tls_client_ca, "cluster.peer_tls_client_ca")?;

        if self
            .membership_signer_public_key_path
            .as_ref()
            .is_none_or(|path| path.as_os_str().is_empty())
            && self
                .membership_signer_trust_path
                .as_ref()
                .is_none_or(|path| path.as_os_str().is_empty())
        {
            return Err("cluster requires a membership signer public-key or trust-bundle path");
        }
        if let Some(path) = &self.membership_signer_public_key_path {
            validate_config_path(path, "cluster.membership_signer_public_key_path")?;
            if self.membership_signer_trust_path.is_none()
                && self
                    .membership_signer_key_id
                    .as_deref()
                    .is_none_or(str::is_empty)
            {
                return Err(
                    "cluster.membership_signer_key_id is required with a direct public-key path",
                );
            }
        } else if self.membership_signer_key_id.is_some() {
            return Err("cluster.membership_signer_key_id requires a direct public-key path");
        }
        if let Some(key_id) = &self.membership_signer_key_id {
            validate_cluster_identifier(key_id, "cluster.membership_signer_key_id")?;
        }
        if let Some(path) = &self.membership_signer_trust_path {
            validate_config_path(path, "cluster.membership_signer_trust_path")?;
        }

        validate_https_endpoint(&self.checkpoint_authority_endpoint)?;
        validate_config_path(
            &self.checkpoint_authority_trust_path,
            "cluster.checkpoint_authority_trust_path",
        )?;
        match (
            &self.checkpoint_authority_client_cert_chain,
            &self.checkpoint_authority_client_private_key,
        ) {
            (Some(chain), Some(key)) => {
                validate_config_path(chain, "cluster.checkpoint_authority_client_cert_chain")?;
                validate_config_path(key, "cluster.checkpoint_authority_client_private_key")?;
            }
            (None, None) => {}
            _ => {
                return Err(
                    "cluster checkpoint authority client certificate and private key must be set together",
                );
            }
        }
        validate_config_path(
            &self.membership_version_state_path,
            "cluster.membership_version_state_path",
        )?;
        Ok(())
    }

    fn validate_redis_membership(&self, redis: &RedisMembershipConfig) -> Result<(), &'static str> {
        if !self.peer_tls_cert_chain.as_os_str().is_empty()
            || !self.peer_tls_private_key.as_os_str().is_empty()
            || !self.peer_tls_client_ca.as_os_str().is_empty()
            || self.membership_signer_public_key_path.is_some()
            || self.membership_signer_key_id.is_some()
            || self.membership_signer_trust_path.is_some()
            || !self.checkpoint_authority_endpoint.is_empty()
            || !self.checkpoint_authority_trust_path.as_os_str().is_empty()
            || self.checkpoint_authority_client_cert_chain.is_some()
            || self.checkpoint_authority_client_private_key.is_some()
            || !self.membership_version_state_path.as_os_str().is_empty()
            || self.peer_tls_next_cert_chain.is_some()
            || self.peer_tls_next_private_key.is_some()
            || self.peer_rekey_convergence_seconds.is_some()
            || self.peer_rekey_overlap_seconds.is_some()
        {
            return Err(
                "cluster.redis_membership cannot be mixed with operator trust or key files",
            );
        }
        if self.peer_transport != [PeerCarrier::Http2]
            || self.accepted_peer_transports() != [PeerCarrier::Http2]
        {
            return Err("cluster.redis_membership requires http2 peer transport and acceptance");
        }
        let address = redis.advertise;
        let private = match address.ip() {
            IpAddr::V4(ip) => ip.is_private() || ip.is_loopback(),
            IpAddr::V6(ip) => ip.is_unique_local() || ip.is_loopback(),
        };
        if !private
            || !self.endpoint_policy.require_private_ip
            || !self.endpoint_policy.allowed_ports.contains(&address.port())
            || !self.endpoint_policy.allowed_server_names.is_empty()
            || !self.endpoint_policy.allowed_hosts.is_empty()
            || self.peer_bind.port() == 0
        {
            return Err(
                "cluster.redis_membership requires private IPs and an allowed advertised port",
            );
        }
        if self.membership_refresh_seconds.saturating_mul(2)
            > self.membership_record_lifetime_seconds
            || self.membership_refresh_seconds
                + self.membership_reconcile_seconds
                + self.max_clock_skew_seconds
                >= self.membership_record_lifetime_seconds
        {
            return Err(
                "cluster.redis_membership needs time for two renewals and room to reconcile within clock skew",
            );
        }
        Ok(())
    }

    pub fn validate_for_serve(
        &self,
        node_id: &str,
        boot_id: &str,
        redis_namespace: &str,
        deployment_incarnation: &str,
    ) -> Result<(), &'static str> {
        self.validate()?;
        if node_id.trim().is_empty() {
            return Err("cluster mode requires a top-level node_id");
        }
        if let Some(cluster_node_id) = &self.node_id
            && cluster_node_id != node_id
        {
            return Err("cluster.node_id must match the relay node_id");
        }
        if !boot_id.trim().is_empty() {
            return Err(
                "cluster mode requires a fresh process boot_id; remove the configured legacy boot_id",
            );
        }
        if redis_namespace.trim().is_empty() || deployment_incarnation.trim().is_empty() {
            return Err(
                "cluster mode requires the existing Redis namespace and deployment incarnation",
            );
        }
        Ok(())
    }
}

fn bounded_cluster_seconds(
    value: u64,
    minimum: u64,
    maximum: u64,
    message: &'static str,
) -> Result<(), &'static str> {
    if !(minimum..=maximum).contains(&value) {
        return Err(message);
    }
    Ok(())
}

pub fn validate_cluster_identifier(value: &str, field: &'static str) -> Result<(), &'static str> {
    if value.trim().is_empty()
        || value.len() > 128
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err(field);
    }
    Ok(())
}

pub fn validate_config_path(path: &Path, field: &'static str) -> Result<(), &'static str> {
    if path.as_os_str().is_empty() {
        return Err(field);
    }
    Ok(())
}

fn validate_https_endpoint(endpoint: &str) -> Result<(), &'static str> {
    if endpoint.is_empty()
        || endpoint.len() > 2_048
        || endpoint
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err("cluster.checkpoint_authority_endpoint must be a bounded HTTPS URL");
    }
    let Some(rest) = endpoint.strip_prefix("https://") else {
        return Err("cluster.checkpoint_authority_endpoint must use https://");
    };
    if rest.is_empty() || rest.contains('?') || rest.contains('#') {
        return Err(
            "cluster.checkpoint_authority_endpoint must contain an authority without query or fragment",
        );
    }

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        return Err("cluster.checkpoint_authority_endpoint must not contain credentials");
    }

    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some(end) = bracketed.find(']') else {
            return Err("cluster.checkpoint_authority_endpoint has an invalid IPv6 host");
        };
        let host = &bracketed[..end];
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("cluster.checkpoint_authority_endpoint has an invalid IPv6 host");
        }
        let suffix = &bracketed[end + 1..];
        let port = if suffix.is_empty() {
            443
        } else {
            let Some(port) = suffix.strip_prefix(':') else {
                return Err("cluster.checkpoint_authority_endpoint has an invalid port");
            };
            parse_nonzero_port(port)?
        };
        (host, port)
    } else {
        if authority.matches(':').count() > 1 {
            return Err("cluster.checkpoint_authority_endpoint must bracket an IPv6 host");
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, parse_nonzero_port(port)?),
            None => (authority, 443),
        };
        if !validate_endpoint_host(host) {
            return Err("cluster.checkpoint_authority_endpoint has an invalid host");
        }
        (host, port)
    };

    let _ = (host, port);
    Ok(())
}

fn parse_nonzero_port(value: &str) -> Result<u16, &'static str> {
    let port = value
        .parse::<u16>()
        .map_err(|_| "cluster endpoint ports must be decimal values in 1..=65535")?;
    if port == 0 {
        return Err("cluster endpoint ports must be decimal values in 1..=65535");
    }
    Ok(port)
}

pub fn validate_endpoint_host(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 255
        || host.contains('%')
        || host
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.bytes().enumerate().all(|(index, byte)| {
                byte.is_ascii_alphanumeric()
                    || (byte == b'-' && index > 0 && index + 1 < label.len())
            })
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
    })
}

pub fn validate_server_name(server_name: &str) -> bool {
    validate_endpoint_host(server_name)
}
