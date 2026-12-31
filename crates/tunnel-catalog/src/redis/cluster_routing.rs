//! Conservative Redis Cluster routing for one catalog key slot.
//!
//! This module routes every catalog key for one configured scope to its one
//! current primary. It intentionally does not implement MOVED/ASK command
//! retries: a redirect fails that command, retires its lane, and a later
//! command performs one fresh, bounded topology discovery before it can run.

use std::{collections::HashSet, net::IpAddr, str::FromStr, sync::Arc};

use redis_transport::{
    Endpoint, Error, Exclusive, Factory, Fresh, Login, Request, SharedConfig, Stream, Value,
    Verified, Verify,
};
use rustls::ClientConfig;
use tokio::time::{Instant, timeout};

use super::{
    REDIS_CONNECT_TIMEOUT, REDIS_OPERATION_TIMEOUT,
    batch::BatchedConnection,
    connect::catalog_connection_error,
    connector::{self, Opening, Opens, RunId},
};
use crate::{
    CatalogError,
    error::{CatalogConnectionError, CatalogConnectionFailure, CatalogConnectionStage},
};

const REDIS_CLUSTER_SLOTS: u16 = 16_384;
const MAX_CLUSTER_RANGES: usize = 1_024;
const MAX_CLUSTER_NODES_BYTES: usize = 1024 * 1024;
const MAX_ALLOWED_HOSTS: usize = 64;
const MAX_PARTITION_BYTES: usize = 31;

/// Explicit Redis Cluster opt-in for one independently provisioned catalog
/// authorization realm.
///
/// Every key written by this catalog is placed under the hash tag
/// `{namespace:partition}`. Multiple partition configurations for one Redis
/// namespace therefore route independently, and must each be selected by the
/// operator before requests are served.
#[derive(Clone, Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisClusterConfig {
    /// This catalog's independently provisioned authorization partition.
    pub partition: String,
    /// Exact lower-case DNS names or canonical IP literals that may appear as
    /// the configuration seed or a discovered primary endpoint.
    pub allowed_hosts: Vec<String>,
}

impl RedisClusterConfig {
    /// Validate the partition name and exact primary/seed host allowlist.
    pub fn validate(&self) -> Result<(), CatalogError> {
        if self.partition.is_empty()
            || self.partition.len() > MAX_PARTITION_BYTES
            || !self
                .partition
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(CatalogError::InvalidInput("Redis Cluster partition"));
        }
        if self.allowed_hosts.is_empty() || self.allowed_hosts.len() > MAX_ALLOWED_HOSTS {
            return Err(CatalogError::InvalidInput("Redis Cluster host allowlist"));
        }
        let mut hosts = HashSet::with_capacity(self.allowed_hosts.len());
        for host in &self.allowed_hosts {
            if !valid_cluster_host(host) || !hosts.insert(host) {
                return Err(CatalogError::InvalidInput("Redis Cluster host allowlist"));
            }
        }
        Ok(())
    }

    /// The Redis Cluster slot selected by this namespace and partition.
    ///
    /// This uses the same `{namespace:partition}` hash tag as catalog keys,
    /// and is intended for configuration validation before any connection is
    /// opened.
    #[must_use]
    pub fn slot(&self, namespace: &str) -> u16 {
        hash_slot(format!("{namespace}:{}", self.partition).as_bytes())
    }

    /// Check one operator-supplied TLS configuration endpoint. No DNS,
    /// credentials file or Redis connections are needed for this preflight.
    pub fn validate_endpoint(&self, url: &str) -> Result<(), CatalogError> {
        self.validate()?;
        validate_cluster_endpoint(url, |host| {
            self.allowed_hosts.iter().any(|allowed| allowed == host)
        })
    }

    pub(super) fn key_prefix(&self, namespace: &str) -> String {
        format!(
            "tunnel-catalog:{namespace}:{{{namespace}:{}}}:",
            self.partition
        )
    }

    /// The namespace used in recovery observations, local version fences
    /// and signed approvals. The two identifier alphabets exclude colons.
    #[must_use]
    pub fn recovery_scope(&self, namespace: &str) -> String {
        format!("{namespace}:{}", self.partition)
    }
}

type PrimaryFilter = Arc<dyn Fn(&str, u16) -> bool + Send + Sync>;

/// Host policy for a cluster that must keep the catalog's existing
/// `tunnel-catalog:{namespace}:` key prefix. The suffix is an explicit DNS
/// trust boundary; it is checked against the TLS seed and each discovered
/// primary before the catalog opens a connection to it. A canonical IP
/// address permits only that exact address.
#[derive(Clone)]
pub struct RedisClusterNamespaceConfig {
    allowed_host_suffix: String,
    primary_filter: Option<PrimaryFilter>,
}

impl std::fmt::Debug for RedisClusterNamespaceConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RedisClusterNamespaceConfig")
            .field("allowed_host_suffix", &"configured")
            .finish()
    }
}

impl RedisClusterNamespaceConfig {
    /// Allow the exact canonical IP or a DNS subdomain of this suffix.
    /// Wildcard patterns are rejected. Callers that derive this from a
    /// provider endpoint should first validate the provider-specific suffix
    /// themselves.
    pub fn new(allowed_host_suffix: impl Into<String>) -> Result<Self, CatalogError> {
        let config = Self {
            allowed_host_suffix: allowed_host_suffix.into(),
            primary_filter: None,
        };
        if !valid_cluster_host(&config.allowed_host_suffix) {
            return Err(CatalogError::InvalidInput("Redis Cluster host suffix"));
        }
        Ok(config)
    }

    /// True for the same suffix and primary restriction. A callback is
    /// equivalent only to itself (including a clone of its configuration).
    #[must_use]
    pub fn same_policy(&self, other: &Self) -> bool {
        self.allowed_host_suffix == other.allowed_host_suffix
            && match (&self.primary_filter, &other.primary_filter) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
    }

    /// Restrict discovered primary endpoints further, on every discovery and
    /// recovery. This never widens the configured suffix or changes seed
    /// validation. For DNS-only deployments Redis may advertise an IP with a
    /// separate hostname. In this mode only the verified DNS name is used.
    /// The callback runs inline and should be cheap and non-blocking.
    #[must_use]
    pub fn with_primary_filter(
        mut self,
        filter: impl Fn(&str, u16) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.primary_filter = Some(Arc::new(filter));
        self
    }

    /// Check one verified TLS configuration endpoint for database zero.
    pub fn validate_endpoint(&self, url: &str) -> Result<(), CatalogError> {
        validate_cluster_endpoint(url, |host| self.allows_host(host))
    }

    fn validate(&self) -> Result<(), CatalogError> {
        if valid_cluster_host(&self.allowed_host_suffix) {
            Ok(())
        } else {
            Err(CatalogError::InvalidInput("Redis Cluster host suffix"))
        }
    }

    fn allows_host(&self, host: &str) -> bool {
        if self.allowed_host_suffix.parse::<IpAddr>().is_ok() {
            return host == self.allowed_host_suffix;
        }
        host.strip_suffix(&self.allowed_host_suffix)
            .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1)
    }
}

#[derive(Clone)]
pub(super) enum ClusterRoutingConfig {
    Partition(RedisClusterConfig),
    Namespace(RedisClusterNamespaceConfig),
}

impl ClusterRoutingConfig {
    pub(super) fn validate(&self) -> Result<(), CatalogError> {
        match self {
            Self::Partition(config) => config.validate(),
            Self::Namespace(config) => config.validate(),
        }
    }

    fn validate_endpoint(&self, url: &str) -> Result<(), CatalogError> {
        match self {
            Self::Partition(config) => config.validate_endpoint(url),
            Self::Namespace(config) => config.validate_endpoint(url),
        }
    }

    fn slot(&self, namespace: &str) -> u16 {
        match self {
            Self::Partition(config) => config.slot(namespace),
            Self::Namespace(_) => hash_slot(namespace.as_bytes()),
        }
    }

    fn key_prefix(&self, namespace: &str) -> String {
        match self {
            Self::Partition(config) => config.key_prefix(namespace),
            Self::Namespace(_) => format!("tunnel-catalog:{{{namespace}}}:"),
        }
    }

    fn recovery_scope(&self, namespace: &str) -> String {
        match self {
            Self::Partition(config) => config.recovery_scope(namespace),
            Self::Namespace(_) => namespace.to_owned(),
        }
    }

    fn allows_host(&self, host: &str) -> bool {
        match self {
            Self::Partition(config) => config.allowed_hosts.iter().any(|allowed| allowed == host),
            Self::Namespace(config) => config.allows_host(host),
        }
    }

    fn partition(&self) -> Option<&str> {
        match self {
            Self::Partition(config) => Some(&config.partition),
            Self::Namespace(_) => None,
        }
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Partition(_) => "partition",
            Self::Namespace(_) => "namespace",
        }
    }
}

fn validate_cluster_endpoint(
    url: &str,
    allows_host: impl FnOnce(&str) -> bool,
) -> Result<(), CatalogError> {
    let invalid = || CatalogError::InvalidInput("Redis Cluster TLS endpoint");
    let (host, port) = cluster_host_port(url).map_err(|_| invalid())?;
    if port == 0
        || !allows_host(&host)
        || ((host.ends_with(".cache.amazonaws.com") || host.ends_with(".cache.amazonaws.com.cn"))
            && (host.contains(".serverless.") || host.contains("-ro.")))
    {
        return Err(invalid());
    }
    Ok(())
}

fn cluster_host_port(url: &str) -> Result<(String, u16), ()> {
    let invalid = || ();
    let rest = url.strip_prefix("rediss://").ok_or_else(invalid)?;
    if url.len() > 2048
        || url
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        || rest.contains(['#', '?', '\\'])
    {
        return Err(());
    }
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    if !matches!(path, "" | "0") {
        return Err(());
    }
    if authority.matches('@').count() > 1 {
        return Err(());
    }
    let address = authority
        .rsplit_once('@')
        .map_or(authority, |(_, address)| address);
    let (host, raw_port) = if let Some(bracketed) = address.strip_prefix('[') {
        let (host, suffix) = bracketed.split_once(']').ok_or_else(invalid)?;
        let port = match suffix {
            "" => None,
            suffix => Some(suffix.strip_prefix(':').ok_or_else(invalid)?),
        };
        (host, port)
    } else {
        match address.split_once(':') {
            Some((host, port)) if !port.contains(':') => (host, Some(port)),
            Some(_) => return Err(()),
            None => (address, None),
        }
    };
    let port = match raw_port {
        Some(port) if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) => {
            port.parse::<u16>().map_err(|_| ())?
        }
        Some(_) => return Err(()),
        None => 6379,
    };
    if !valid_cluster_host(host) || port == 0 {
        return Err(());
    }
    Ok((host.to_owned(), port))
}

/// One route for one catalog slot. Discovery is deliberately repeated only
/// when a new lane is opened, and it is bounded to one seed, one topology
/// snapshot, and one verified primary connection.
pub(super) struct ClusterConnector {
    seed_endpoint: Endpoint,
    login: Login,
    tls: Option<Arc<ClientConfig>>,
    seed_host: String,
    seed_port: u16,
    config: ClusterRoutingConfig,
    slot: u16,
}

impl ClusterConnector {
    pub(super) fn new(
        redis_url: &str,
        tls: Option<&super::RedisTlsOptions>,
        config: ClusterRoutingConfig,
        namespace: &str,
    ) -> Result<Self, CatalogConnectionError> {
        config.validate_endpoint(redis_url).map_err(|error| {
            catalog_connection_error(CatalogConnectionStage::AuthorityProfile, error)
                .with_failure(CatalogConnectionFailure::Config)
        })?;
        let (seed_host, seed_port) = cluster_host_port(redis_url).map_err(|_| {
            catalog_connection_error(
                CatalogConnectionStage::AuthorityProfile,
                CatalogError::InvalidInput("Redis Cluster TLS endpoint"),
            )
            .with_failure(CatalogConnectionFailure::Config)
        })?;
        let (seed_endpoint, login, tls) =
            connector::transport_parts(redis_url, tls).map_err(|error| {
                catalog_connection_error(CatalogConnectionStage::TlsSetup, error)
                    .with_failure(CatalogConnectionFailure::Config)
            })?;
        Ok(Self {
            slot: config.slot(namespace),
            seed_endpoint,
            login,
            tls,
            seed_host,
            seed_port,
            config,
        })
    }

    pub(super) fn namespace_policy(&self, url: &str) -> Option<&RedisClusterNamespaceConfig> {
        let ClusterRoutingConfig::Namespace(route) = &self.config else {
            return None;
        };
        route.validate_endpoint(url).ok()?;
        let (host, port) = cluster_host_port(url).ok()?;
        (host == self.seed_host && port == self.seed_port).then_some(route)
    }

    pub(super) fn partition(&self) -> Option<&str> {
        self.config.partition()
    }

    pub(super) fn slot(&self) -> u16 {
        self.slot
    }

    pub(super) fn key_prefix(&self, namespace: &str) -> String {
        self.config.key_prefix(namespace)
    }

    pub(super) fn recovery_scope(&self, namespace: &str) -> String {
        self.config.recovery_scope(namespace)
    }

    pub(super) async fn open_for_recovery(
        &self,
    ) -> Result<(Exclusive<Stream, String>, String), CatalogConnectionError> {
        let owner = self.open_verified().await?;
        let authority_id = owner.identity().clone();
        Ok((owner.exclusive(), authority_id))
    }

    async fn open_verified(&self) -> Result<Verified<Stream, String>, CatalogConnectionError> {
        let discovery_budget = REDIS_CONNECT_TIMEOUT * 2 + REDIS_OPERATION_TIMEOUT * 10;
        timeout(discovery_budget, self.open_bounded())
            .await
            .map_err(|_| {
                catalog_connection_error(
                    CatalogConnectionStage::ConnectionEstablishment,
                    super::connect::redis_timeout(),
                )
            })?
    }

    async fn open_bounded(&self) -> Result<Verified<Stream, String>, CatalogConnectionError> {
        let checks = REDIS_OPERATION_TIMEOUT * 4;
        let seed_factory = Factory::new(
            self.seed_endpoint.clone(),
            self.login.clone(),
            SeedTopology {
                slot: self.slot,
                seed_host: self.seed_host.clone(),
                config: self.config.clone(),
            },
            connector::connect_config(),
        );
        let seed_deadline = Instant::now() + REDIS_CONNECT_TIMEOUT + checks;
        let seed = seed_factory
            .connect_with_verification_budget(seed_deadline, checks)
            .await
            .map_err(cluster_error)?;
        let owner = seed.identity().clone();
        drop(seed);

        let endpoint = Endpoint::new(&owner.host, owner.port, self.tls.clone())
            .map_err(|error| connector::stage(&error))?;
        let owner_factory = Factory::new(
            endpoint,
            self.login.clone(),
            OwnerTopology {
                owner,
                slot: self.slot,
            },
            connector::connect_config(),
        );
        let owner_deadline = Instant::now() + REDIS_CONNECT_TIMEOUT + checks;
        owner_factory
            .connect_with_verification_budget(owner_deadline, checks)
            .await
            .map_err(cluster_error)
    }
}

impl Opens for ClusterConnector {
    fn open(&self) -> Opening<'_> {
        Box::pin(async {
            let owner = self.open_verified().await?;
            let (shared, authority_id) = owner.share(SharedConfig {
                silence: REDIS_OPERATION_TIMEOUT,
                ..SharedConfig::default()
            });
            Ok((BatchedConnection::new(shared), authority_id))
        })
    }
}

impl std::fmt::Debug for ClusterConnector {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ClusterConnector")
            .field("route", &self.config.label())
            .field("slot", &self.slot)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ClusterValue {
    Array(Vec<ClusterValue>),
    Int(i64),
    BulkString(Vec<u8>),
    SimpleString(String),
    Nil,
}

fn owned_value(value: Value<'_>) -> Option<ClusterValue> {
    Some(match value {
        Value::Status(text) => ClusterValue::SimpleString(std::str::from_utf8(text).ok()?.into()),
        Value::Integer(number) => ClusterValue::Int(number),
        Value::Bulk(bytes) => ClusterValue::BulkString(bytes.to_vec()),
        Value::Null | Value::NullArray => ClusterValue::Nil,
        Value::Array(values) => {
            ClusterValue::Array(values.map(owned_value).collect::<Option<Vec<_>>>()?)
        }
        Value::Error(_) => return None,
    })
}

async fn cluster_reply(
    connection: &mut Fresh<'_>,
    request: Request,
) -> Result<ClusterValue, Error> {
    let reply = connection.run(request).await?;
    owned_value(reply.value()).ok_or_else(|| Error::refused("invalid Redis Cluster topology"))
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ClusterTarget {
    host: String,
    port: u16,
    node_id: String,
    config_epoch: u64,
}

struct SeedTopology {
    slot: u16,
    seed_host: String,
    config: ClusterRoutingConfig,
}

impl Verify for SeedTopology {
    type Identity = ClusterTarget;

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<Self::Identity, Error> {
        RunId.verify(connection).await?;
        let slots = cluster_reply(connection, Request::new("CLUSTER").arg("SLOTS")).await?;
        let ranges = parse_slot_ranges(&slots, &self.seed_host, &self.config)
            .map_err(|_| Error::refused("invalid Redis Cluster topology"))?;
        let owner = ranges
            .iter()
            .find(|range| range.start <= self.slot && self.slot <= range.end)
            .ok_or_else(|| Error::refused("invalid Redis Cluster topology"))?;
        let nodes = cluster_reply(connection, Request::new("CLUSTER").arg("NODES")).await?;
        let nodes = value_string(&nodes)
            .filter(|nodes| nodes.len() <= MAX_CLUSTER_NODES_BYTES)
            .ok_or_else(|| Error::refused("invalid Redis Cluster topology"))?;
        let config_epoch = owner_config_epoch(&nodes, &owner.node_id, self.slot)
            .map_err(|_| Error::refused("invalid Redis Cluster topology"))?;
        Ok(ClusterTarget {
            host: owner.host.clone(),
            port: owner.port,
            node_id: owner.node_id.clone(),
            config_epoch,
        })
    }
}

struct OwnerTopology {
    owner: ClusterTarget,
    slot: u16,
}

impl Verify for OwnerTopology {
    type Identity = String;

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<Self::Identity, Error> {
        let process_run_id = RunId.verify(connection).await?;
        if !valid_node_id(&process_run_id) {
            return Err(Error::refused("invalid Redis Cluster topology"));
        }
        let role = cluster_reply(connection, Request::new("ROLE")).await?;
        if !role_is_primary(&role) {
            return Err(Error::refused("invalid Redis Cluster topology"));
        }
        let node_id = cluster_reply(connection, Request::new("CLUSTER").arg("MYID")).await?;
        let node_id = value_string(&node_id)
            .ok_or_else(|| Error::refused("invalid Redis Cluster topology"))?;
        if node_id != self.owner.node_id {
            return Err(Error::refused("invalid Redis Cluster topology"));
        }
        let nodes = cluster_reply(connection, Request::new("CLUSTER").arg("NODES")).await?;
        let nodes = value_string(&nodes)
            .filter(|nodes| nodes.len() <= MAX_CLUSTER_NODES_BYTES)
            .ok_or_else(|| Error::refused("invalid Redis Cluster topology"))?;
        if owner_config_epoch(&nodes, &node_id, self.slot) != Ok(self.owner.config_epoch) {
            return Err(Error::refused("invalid Redis Cluster topology"));
        }
        let info = cluster_reply(connection, Request::new("CLUSTER").arg("INFO")).await?;
        let info =
            value_string(&info).ok_or_else(|| Error::refused("invalid Redis Cluster topology"))?;
        if !cluster_is_healthy(&info) {
            return Err(Error::refused("invalid Redis Cluster topology"));
        }
        Ok(format!(
            "cluster:{}:{}:{process_run_id}",
            self.owner.node_id, self.owner.config_epoch
        ))
    }
}

fn cluster_error(error: Error) -> CatalogConnectionError {
    if error.kind() == &redis_transport::Kind::Refused("invalid Redis Cluster topology") {
        topology_error()
    } else {
        connector::stage(&error)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SlotRange {
    start: u16,
    end: u16,
    host: String,
    port: u16,
    node_id: String,
}

// Redis 7 CLUSTER SLOTS may include optional networking metadata as a
// RESP2 flat array. Reject ambiguous alternate identities.
fn advertised_dns(metadata: &ClusterValue) -> Result<String, ()> {
    let mut name = None;
    let mut visit = |key: &ClusterValue, value: &ClusterValue| {
        if value_string(key).ok_or(())? == "hostname" {
            if name.is_some() {
                return Err(());
            }
            name = Some(value_string(value).ok_or(())?);
        }
        Ok(())
    };
    let ClusterValue::Array(entries) = metadata else {
        return Err(());
    };
    if entries.len() % 2 != 0 {
        return Err(());
    }
    for [key, value] in entries.as_chunks::<2>().0 {
        visit(key, value)?;
    }
    let name = name.ok_or(())?;
    if name.parse::<IpAddr>().is_ok() {
        return Err(());
    }
    Ok(name)
}

fn parse_slot_ranges(
    value: &ClusterValue,
    seed_host: &str,
    config: &ClusterRoutingConfig,
) -> Result<Vec<SlotRange>, ()> {
    let ClusterValue::Array(entries) = value else {
        return Err(());
    };
    if entries.is_empty() || entries.len() > MAX_CLUSTER_RANGES {
        return Err(());
    }
    let mut ranges = Vec::with_capacity(entries.len());
    for entry in entries {
        let ClusterValue::Array(fields) = entry else {
            return Err(());
        };
        if fields.len() < 3 || fields.len() > MAX_ALLOWED_HOSTS + 3 {
            return Err(());
        }
        let start = value_u16(&fields[0])?;
        let end = value_u16(&fields[1])?;
        if start > end || end >= REDIS_CLUSTER_SLOTS {
            return Err(());
        }
        let ClusterValue::Array(primary) = &fields[2] else {
            return Err(());
        };
        if primary.len() < 3 {
            return Err(());
        }
        // Redis specifies NULL host as the address used for the node that
        // answered CLUSTER SLOTS, here the already verified configuration seed.
        let mut host = match &primary[0] {
            ClusterValue::Nil => seed_host.to_owned(),
            value => value_string(value).ok_or(())?,
        };
        let filter = match config {
            ClusterRoutingConfig::Namespace(route) => route.primary_filter.as_ref(),
            ClusterRoutingConfig::Partition(_) => None,
        };
        if filter.is_some() && host.parse::<IpAddr>().is_ok() && !config.allows_host(&host) {
            host = advertised_dns(primary.get(3).ok_or(())?)?;
        }
        if !valid_cluster_host(&host) || !config.allows_host(&host) {
            return Err(());
        }
        let port = value_u16(&primary[1])?;
        if port == 0 || filter.is_some_and(|accept| !accept(&host, port)) {
            return Err(());
        }
        let node_id = value_string(&primary[2]).ok_or(())?;
        if !valid_node_id(&node_id) {
            return Err(());
        }
        ranges.push(SlotRange {
            start,
            end,
            host,
            port,
            node_id,
        });
    }
    ranges.sort_by_key(|range| range.start);
    let mut expected_start = 0_u16;
    for range in &ranges {
        if range.start != expected_start {
            return Err(());
        }
        expected_start = range.end.checked_add(1).ok_or(())?;
    }
    if expected_start != REDIS_CLUSTER_SLOTS {
        return Err(());
    }
    Ok(ranges)
}

fn owner_config_epoch(nodes: &str, owner_id: &str, slot: u16) -> Result<u64, ()> {
    let mut owner_epoch = None;
    for line in nodes.lines() {
        let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        if fields.len() < 8 || fields[0] != owner_id {
            continue;
        }
        let flags = fields[2].split(',').collect::<HashSet<_>>();
        if !flags.contains("master")
            || flags.contains("fail")
            || flags.contains("fail?")
            || flags.contains("handshake")
            || flags.contains("noaddr")
            || fields[7] != "connected"
        {
            return Err(());
        }
        let epoch = fields[6].parse::<u64>().map_err(|_| ())?;
        let mut owns_slot = false;
        for token in &fields[8..] {
            if token.starts_with('[') {
                if transition_involves_slot(token, slot) {
                    return Err(());
                }
                continue;
            }
            let (start, end) = parse_slot_token(token)?;
            if start <= slot && slot <= end {
                owns_slot = true;
            }
        }
        if !owns_slot || owner_epoch.replace(epoch).is_some() {
            return Err(());
        }
    }
    owner_epoch.ok_or(())
}

fn parse_slot_token(token: &str) -> Result<(u16, u16), ()> {
    let (start, end) = match token.split_once('-') {
        Some((start, end)) => (
            start.parse::<u16>().map_err(|_| ())?,
            end.parse::<u16>().map_err(|_| ())?,
        ),
        None => {
            let slot = token.parse::<u16>().map_err(|_| ())?;
            (slot, slot)
        }
    };
    if start > end || end >= REDIS_CLUSTER_SLOTS {
        return Err(());
    }
    Ok((start, end))
}

fn transition_involves_slot(token: &str, slot: u16) -> bool {
    let Some(inner) = token
        .strip_prefix('[')
        .and_then(|token| token.strip_suffix(']'))
    else {
        return true;
    };
    let Some((raw_slot, _)) = inner.split_once("->-").or_else(|| inner.split_once("-<-")) else {
        return true;
    };
    raw_slot
        .parse::<u16>()
        .map_or(true, |transition_slot| transition_slot == slot)
}

fn role_is_primary(value: &ClusterValue) -> bool {
    let ClusterValue::Array(fields) = value else {
        return false;
    };
    fields
        .first()
        .and_then(value_string)
        .is_some_and(|role| role == "master")
}

fn value_u16(value: &ClusterValue) -> Result<u16, ()> {
    match value {
        ClusterValue::Int(value) => u16::try_from(*value).map_err(|_| ()),
        _ => value_string(value)
            .ok_or(())?
            .parse::<u16>()
            .map_err(|_| ()),
    }
}

fn value_string(value: &ClusterValue) -> Option<String> {
    match value {
        ClusterValue::BulkString(bytes) => String::from_utf8(bytes.clone()).ok(),
        ClusterValue::SimpleString(text) => Some(text.clone()),
        _ => None,
    }
}

fn valid_cluster_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return false;
    }
    if let Ok(address) = IpAddr::from_str(host) {
        return address.to_string() == host;
    }
    if host.ends_with('.') || host != host.to_ascii_lowercase() {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            && label
                .as_bytes()
                .first()
                .is_some_and(|byte| byte.is_ascii_alphanumeric())
            && label
                .as_bytes()
                .last()
                .is_some_and(|byte| byte.is_ascii_alphanumeric())
    })
}

fn valid_node_id(node_id: &str) -> bool {
    node_id.len() == 40
        && node_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn cluster_is_healthy(info: &str) -> bool {
    let fields = info
        .lines()
        .filter_map(|line| line.split_once(':'))
        .collect::<std::collections::HashMap<_, _>>();
    let field = |name| fields.get(name).copied();
    field("cluster_state") == Some("ok")
        && field("cluster_slots_assigned") == Some("16384")
        && field("cluster_slots_ok") == Some("16384")
        && field("cluster_slots_pfail") == Some("0")
        && field("cluster_slots_fail") == Some("0")
}

pub(super) fn hash_slot(key: &[u8]) -> u16 {
    let hash_input = hash_tag(key).unwrap_or(key);
    let mut crc = 0_u16;
    for byte in hash_input {
        crc ^= u16::from(*byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc % REDIS_CLUSTER_SLOTS
}

fn hash_tag(key: &[u8]) -> Option<&[u8]> {
    let start = key.iter().position(|byte| *byte == b'{')? + 1;
    let length = key[start..].iter().position(|byte| *byte == b'}')?;
    (length > 0).then_some(&key[start..start + length])
}

fn topology_error() -> CatalogConnectionError {
    catalog_connection_error(
        CatalogConnectionStage::PrimaryIdentity,
        CatalogError::InvalidInput("Redis Cluster topology"),
    )
    .with_failure(CatalogConnectionFailure::InvalidReply)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn primary(host: &str, port: i64, node_id: &str) -> ClusterValue {
        ClusterValue::Array(vec![
            ClusterValue::BulkString(host.as_bytes().to_vec()),
            ClusterValue::Int(port),
            ClusterValue::BulkString(node_id.as_bytes().to_vec()),
        ])
    }

    fn range(start: i64, end: i64, host: &str, node_id: &str) -> ClusterValue {
        ClusterValue::Array(vec![
            ClusterValue::Int(start),
            ClusterValue::Int(end),
            primary(host, 6_379, node_id),
            // Replica data is intentionally ignored; no connection is ever
            // routed to a replica advertised by this field.
            primary("replica.untrusted.invalid", 6_380, &"b".repeat(40)),
        ])
    }

    #[test]
    fn config_rejects_ambiguous_partition_and_host_entries() {
        let good = RedisClusterConfig {
            partition: "east-1".into(),
            allowed_hosts: vec!["redis-a.example.test".into()],
        };
        assert!(good.validate().is_ok());
        let long_partition = "x".repeat(MAX_PARTITION_BYTES + 1);
        for partition in ["", "has:colon", "bad tag", long_partition.as_str()] {
            assert!(
                RedisClusterConfig {
                    partition: partition.to_owned(),
                    ..good.clone()
                }
                .validate()
                .is_err()
            );
        }
        for host in [
            "*.example.test",
            "Redis-A.example.test",
            "redis.example.test.",
        ] {
            assert!(
                RedisClusterConfig {
                    allowed_hosts: vec![host.into()],
                    ..good.clone()
                }
                .validate()
                .is_err()
            );
        }
        assert!(
            RedisClusterConfig {
                allowed_hosts: vec!["redis-a.example.test".into(); 2],
                ..good
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn config_rejects_unknown_fields() {
        let result = serde_json::from_str::<RedisClusterConfig>(
            r#"{"partition":"east","allowed_hosts":["redis.example.test"],"slot":7}"#,
        );
        assert!(result.is_err());
    }

    #[test]
    fn preflight_matches_runtime_tls_and_database_policy() {
        let profile = RedisClusterConfig {
            partition: "east".into(),
            allowed_hosts: vec!["cluster.example".into(), "127.0.0.1".into()],
        };
        for url in [
            "rediss://cluster.example",
            "rediss://cluster.example:6379/",
            "rediss://127.0.0.1:6379/0",
        ] {
            profile.validate_endpoint(url).unwrap();
        }
        for url in [
            "redis://cluster.example:6379/0",
            "rediss://unlisted.example:6379/0",
            "rediss://cluster.example:0/",
            "rediss://cluster.example:6379/1",
            "rediss://cluster.example:6379/0#insecure",
            "rediss://cluster.example:6379/0?protocol=3",
            "rediss://cluster.example:6379/../0",
            "rediss://cluster.example:6379/0\n",
        ] {
            assert!(profile.validate_endpoint(url).is_err());
        }
    }

    #[test]
    fn partition_slot_uses_the_literal_namespace_partition_hash_tag() {
        assert_eq!(hash_slot(b"123456789"), 12_739);
        let config = RedisClusterConfig {
            partition: "east".into(),
            allowed_hosts: vec!["redis.example.test".into()],
        };
        assert_eq!(config.slot("acme"), hash_slot(b"acme:east"));
        assert_eq!(
            config.key_prefix("acme"),
            "tunnel-catalog:acme:{acme:east}:"
        );
        let west = RedisClusterConfig {
            partition: "west".into(),
            ..config.clone()
        };
        assert_ne!(config.slot("acme"), west.slot("acme"));
    }

    #[test]
    fn cluster_slots_requires_full_nonoverlapping_coverage_and_allowlisted_primaries() {
        let allowed = vec!["redis-a.example.test".into(), "redis-b.example.test".into()];
        let first = "a".repeat(40);
        let second = "c".repeat(40);
        let reply = ClusterValue::Array(vec![
            range(0, 8_191, "redis-a.example.test", &first),
            range(8_192, 16_383, "redis-b.example.test", &second),
        ]);
        let config = ClusterRoutingConfig::Partition(RedisClusterConfig {
            partition: "east".into(),
            allowed_hosts: allowed,
        });
        let parsed = parse_slot_ranges(&reply, "seed.example.test", &config).expect("slots");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[1].node_id, second);

        let overlap = ClusterValue::Array(vec![
            range(0, 8_192, "redis-a.example.test", &first),
            range(8_192, 16_383, "redis-b.example.test", &second),
        ]);
        assert!(parse_slot_ranges(&overlap, "seed.example.test", &config).is_err());

        let untrusted_primary =
            ClusterValue::Array(vec![range(0, 16_383, "redis-outside.example.test", &first)]);
        assert!(parse_slot_ranges(&untrusted_primary, "seed.example.test", &config).is_err());
    }

    #[test]
    fn namespace_route_keeps_legacy_tag_and_checks_suffix_hosts() {
        let route =
            RedisClusterNamespaceConfig::new("cluster.example.test").expect("valid host suffix");
        let config = ClusterRoutingConfig::Namespace(route.clone());
        assert_eq!(config.slot("acme"), hash_slot(b"acme"));
        assert_eq!(config.key_prefix("acme"), "tunnel-catalog:{acme}:");
        assert_eq!(config.recovery_scope("acme"), "acme");
        assert!(
            route
                .validate_endpoint("rediss://clustercfg.cluster.example.test:6379/0")
                .is_ok()
        );
        assert!(
            route
                .validate_endpoint("rediss://cluster.example.test:6379/0")
                .is_err()
        );
        assert!(
            route
                .validate_endpoint("rediss://unrelated.example.test:6379/0")
                .is_err()
        );

        let primary = range(0, 16_383, "primary.cluster.example.test", &"a".repeat(40));
        assert!(parse_slot_ranges(&ClusterValue::Array(vec![primary]), "seed", &config).is_ok());
        let outside = range(0, 16_383, "primary.other.example.test", &"a".repeat(40));
        assert!(parse_slot_ranges(&ClusterValue::Array(vec![outside]), "seed", &config).is_err());
    }

    #[test]
    fn namespace_primary_filter_handles_dns_metadata_and_cannot_widen_trust() {
        use ClusterValue::{Array, Int, SimpleString};
        let route = RedisClusterNamespaceConfig::new("example.test").unwrap();
        let plain = ClusterRoutingConfig::Namespace(route.clone());
        let strict = ClusterRoutingConfig::Namespace(
            route.with_primary_filter(|name, port| name.starts_with("db-") && port == 6379),
        );
        let parse = |config: &ClusterRoutingConfig, host: &str, port: i64, meta| {
            let node = Array(vec![
                SimpleString(host.into()),
                Int(port),
                SimpleString("a".repeat(40)),
                meta,
            ]);
            parse_slot_ranges(
                &Array(vec![Array(vec![Int(0), Int(16383), node])]),
                "seed.example.test",
                config,
            )
        };
        let key = SimpleString("hostname".into());
        let dns = SimpleString("db-1.example.test".into());
        let v2 = Array(vec![key.clone(), dns.clone()]);
        assert!(parse(&plain, "192.0.2.4", 6379, v2.clone()).is_err());
        let ranges = parse(&strict, "192.0.2.4", 6379, v2.clone()).unwrap();
        assert_eq!(ranges[0].host, "db-1.example.test");
        assert!(parse(&strict, "db-1.example.test", 6379, ClusterValue::Nil).is_ok());
        for (host, port) in [
            ("db-1.invalid", 6379),
            ("other.example.test", 6379),
            ("db-1.example.test", 6380),
            ("192.0.2.4", 6380),
        ] {
            assert!(parse(&strict, host, port, v2.clone()).is_err());
        }
        for meta in [
            ClusterValue::Nil,
            Array(vec![key.clone()]),
            Array(vec![key.clone(), SimpleString("db-1.invalid".into())]),
            Array(vec![key.clone(), dns.clone(), key, dns]),
        ] {
            assert!(parse(&strict, "192.0.2.4", 6379, meta).is_err());
        }
    }

    #[test]
    fn namespace_route_accepts_a_loopback_cluster_fixture() {
        let route = RedisClusterNamespaceConfig::new("127.0.0.1").expect("loopback host");
        route
            .validate_endpoint("rediss://127.0.0.1:6379/0")
            .expect("loopback fixture endpoint");
        let config = ClusterRoutingConfig::Namespace(route);
        let primary = range(0, 16_383, "127.0.0.1", &"a".repeat(40));
        assert!(
            parse_slot_ranges(&ClusterValue::Array(vec![primary]), "127.0.0.1", &config).is_ok()
        );
    }

    #[test]
    fn cluster_nodes_fences_owner_epoch_and_rejects_in_progress_migration() {
        let node_id = "a".repeat(40);
        let nodes =
            format!("{node_id} 127.0.0.1:6379@16379 myself,master - 0 0 42 connected 0-16383\n");
        assert_eq!(owner_config_epoch(&nodes, &node_id, 12_000), Ok(42));
        let migrating = format!(
            "{node_id} 127.0.0.1:6379@16379 myself,master - 0 0 43 connected 0-16383 [12000->-{}]\n",
            "c".repeat(40)
        );
        assert!(owner_config_epoch(&migrating, &node_id, 12_000).is_err());
        assert!(transition_involves_slot("[12000->-node]", 12_000));
        assert!(!transition_involves_slot("[12000->-node]", 11_999));
    }

    #[test]
    fn cluster_health_refuses_unassigned_or_uncertain_slots() {
        let healthy = concat!(
            "cluster_state:ok\r\n",
            "cluster_slots_assigned:16384\r\n",
            "cluster_slots_ok:16384\r\n",
            "cluster_slots_pfail:0\r\n",
            "cluster_slots_fail:0\r\n"
        );
        assert!(cluster_is_healthy(healthy));
        assert!(!cluster_is_healthy(
            &healthy.replace("cluster_state:ok", "cluster_state:fail")
        ));
        assert!(!cluster_is_healthy(
            &healthy.replace("cluster_slots_pfail:0", "cluster_slots_pfail:1")
        ));
    }
}
