use std::{
    sync::{
        Arc, LazyLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use chrono::{DateTime, Utc};
use redis::FromRedisValue;
use uuid::Uuid;

use crate::{AuthenticatedConsumer, CatalogError, DeviceListFilter, memory::valid_fingerprint};
#[cfg(feature = "fleet-fixture")]
use crate::{
    CredentialRecord, FixtureDevice, GrantSpec, MembershipRecord, PrincipalIdentity, ServiceSpec,
    UserRecord,
};

mod addresses;
mod batch;
#[cfg(test)]
mod carriers;
mod catalog_impl;
mod cluster_routing;
mod connect;
mod connector;
mod crud;
mod device_changes;
#[cfg(feature = "fleet-fixture")]
mod fleet_fixture;
mod group_rebuild;
mod keys;
mod lane;
mod leases;
mod membership;
mod once;
mod peer_leases;
mod queries;
mod recovery;
mod recovery_fleet;
mod recovery_scanner;
mod recovery_schema;
mod renewals;
mod scripts;
mod service_owners;
mod standings;
#[cfg(test)]
mod tests;
mod transport;
mod witness;

#[cfg(test)]
use crate::error::{CatalogConnectionError, CatalogConnectionStage};
pub use addresses::{AddressAccess, AddressAddition, MAX_ADDRESS_NAME, PublicAddress};
pub use cluster_routing::{RedisClusterConfig, RedisClusterNamespaceConfig};
pub(crate) use connect::connection_config;
pub use connect::{RedisRunRebind, RedisTlsOptions, RedisTransport};
#[cfg(test)]
use connect::{build_catalog_client, connect_within, verify_connection_identity};
use connect::{
    catalog_connection_error, eval_command, open_verified_connection_with, parse_redis_run_id,
    redis_timeout,
};
use connector::Connector;
pub(crate) use crud::validate_fixture;
use crud::{NamespaceReservation, day2_reply};
#[cfg(test)]
use crud::{SeedOperations, seed_reply, seed_script};
pub use crud::{validate_device_addition, validate_service_addition, validate_user_addition};
#[cfg(test)]
use keys::key_component;
use keys::{
    bool_string, datetime_micros, indexed_group_id, is_fixture_namespace, optional_datetime,
    parse_datetime_micros, parse_u64_decimal, parse_uuid, validate_identifier,
};
pub use keys::{redis_partition_prefix, validate_redis_namespace};
use lane::{AuthorityLane, LaneGroup, RebindScope};
pub(crate) use lane::{
    CONTINUITY_MISMATCH, NAMESPACE_UNBOUND, PERSISTENCE_UNSOUND, RUN_BINDING_CHANGED,
};
pub use membership::RedisMembershipPublisher;
pub use peer_leases::{LivePeerLease, MAX_PEER_LEASE_TTL, MAX_PEER_LEASES, PeerLease};
#[cfg(test)]
use queries::parse_device_summaries;
use queries::{
    grant_args, parse_authorized_owner, parse_consumer_reply, parse_identity_reply,
    parse_owner_reply, parse_visibility_reply, parse_visible_grant,
};
pub use recovery::DurableCatalogObservation;
use scripts::{
    AUTHORIZE_SCRIPT, AUTHORIZED_OWNER_SCRIPT, AUTHORIZED_OWNER_SOURCE, CURRENT_OWNER_SCRIPT,
    CachedReadOnlyScript, DEVICE_CHALLENGE_SCRIPT, LIST_DEVICES_SCRIPT, LUA_DAY2_PRECONDITIONS,
    LUA_DECIMAL_HELPERS, RESOLVE_CONSUMER_SCRIPT, RESOLVE_DEVICE_SCRIPT,
    SCRIPT_ACTIVATE_FIRST_INCARNATION, SCRIPT_ACTIVATE_INCARNATION, SCRIPT_ADD_CREDENTIAL_BODY,
    SCRIPT_ADD_DEVICE_BODY, SCRIPT_ADD_SERVICE_BODY, SCRIPT_ADD_TENANT_BODY, SCRIPT_ADD_USER_BODY,
    SCRIPT_ADVANCE_CONTINUITY, SCRIPT_CLAIM_OWNER_BODY, SCRIPT_CLEAR_CONTINUITY,
    SCRIPT_CLEAR_NODE_FENCE, SCRIPT_CLEAR_RELAY_BEACON, SCRIPT_CLEAR_RELAY_DEPARTURE,
    SCRIPT_CONSUME_ATTACHMENT_TICKET, SCRIPT_CURRENT_OWNER, SCRIPT_ENSURE_INCARNATION,
    SCRIPT_ESTABLISH_NODE_FENCE, SCRIPT_ISSUE_ATTACHMENT_TICKET, SCRIPT_LIST_DEVICES,
    SCRIPT_OPERATOR_REBIND_RUN, SCRIPT_PUBLISH_MEMBERSHIP_DIRECTORY,
    SCRIPT_PUBLISH_RELAY_DEPARTURE, SCRIPT_READ_MEMBERSHIP_DIRECTORY, SCRIPT_READ_NODE_FENCE,
    SCRIPT_READ_RELAY_BEACON, SCRIPT_READ_RELAY_PRESENCE, SCRIPT_REFRESH_NODE_FENCE,
    SCRIPT_REFRESH_RELAY_BEACON, SCRIPT_RELEASE_OWNER, SCRIPT_REPLACE_DEVICE_KEY_BODY,
    SCRIPT_REPLACE_SERVICE_CAPABILITIES_BODY, SCRIPT_RESERVE_AND_WRITE_SEED,
    SCRIPT_RESOLVE_CONSUMER, SCRIPT_RESOLVE_DEVICE, SCRIPT_REVOKE_CREDENTIAL_BODY,
    SCRIPT_REVOKE_DEVICE_BODY, SCRIPT_REVOKE_GRANT_BODY, SCRIPT_SEED_CREDENTIAL,
    SCRIPT_UPSERT_GRANT_BODY, VISIBLE_GRANT_SCRIPT, VISIBLE_GRANT_SOURCE,
};
#[cfg(test)]
use scripts::{DEVICE_CHALLENGE_SOURCE, SCRIPT_AUTHORIZE};
pub use witness::RestartWitness;

/// A seed write Redis refused part-way, rolled back completely in the same
/// script (task row M6-C35).
pub(crate) const SEED_WRITE_ROLLED_BACK: &str = "Redis refused a seed write; nothing was written";

/// A seed write that failed part-way and whose in-script rollback stopped at
/// the scan bound or was refused: some written keys may remain and the
/// namespace was not reserved (task row M6-C35, PR #158 review).
pub(crate) const SEED_ROLLBACK_INCOMPLETE: &str = "a seed write failed and its rollback did not complete; keys it wrote may remain, the namespace was not reserved, and it must be inspected or discarded";

/// `serve`'s refusal of an activated namespace that `provision-catalog` has
/// not run on (task row M6-C34).
pub(crate) const NAMESPACE_UNPROVISIONED: &str =
    "namespace is activated but not provisioned; run provision-catalog first";

const MAX_SAFE_REDIS_TIME: i64 = 9_000_000_000_000_000;
const MAX_FIXTURE_RECORDS: usize = 4_096;

const MAX_CLEANUP_KEYS: usize = 100_000;
const MAX_SEED_SCAN_KEYS: usize = 100_000;
const DEFAULT_MAX_LIST_ITEMS: usize = 1_024;
const MAX_IDENTIFIER_BYTES: usize = 128;
/// Maximum accepted length of the authoritative Redis key namespace.
pub const MAX_REDIS_NAMESPACE_BYTES: usize = 96;
/// The reply deadline of one Redis authority command.
pub const REDIS_OPERATION_TIMEOUT: Duration = Duration::from_secs(2);

/// Which client currently owns one Redis catalog lane.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RedisLaneCarrier {
    /// The catalog's existing redis-rs connection and batcher.
    #[default]
    RedisRs,
    /// The opt-in bounded `redis-transport` connection.
    RedisTransport,
}

/// Bounded, payload-free state for one authorization or maintenance lane.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RedisLaneDiagnostics {
    /// Client currently selected for later use, including while reconnecting.
    pub carrier: RedisLaneCarrier,
    /// Whether the lane currently has a verified connection.
    pub connected: bool,
    /// Whether one lane-owned reconnect is in flight.
    pub reconnecting: bool,
    /// Reconnect attempts started by this lane since catalog construction.
    pub reconnect_attempts: u64,
    /// Queue and recovery counters for the active `redis-transport`
    /// connection. This is absent for redis-rs and while disconnected.
    pub connection: Option<redis_transport::DiagnosticsSnapshot>,
}

/// Fixed-size diagnostics for the six lanes that may use `redis-transport`.
///
/// The arrays follow the catalog's stable physical order within each lane
/// family. They contain no keys, endpoints, credentials, or payloads.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RedisTransportDiagnostics {
    /// The two owner renewal and device-check lanes.
    pub maintenance: [RedisLaneDiagnostics; 2],
    /// The four grant authorization lanes.
    pub authorization: [RedisLaneDiagnostics; 4],
    /// Number of lane-local protocol failures that returned to redis-rs.
    pub returned_to_redis_rs: u64,
}

/// Placeholder for the Redis run id in a script's arguments.  The lane that
/// runs the script replaces it with the run its connection was verified
/// against (see `AuthorityLane::query_eval` and `query_evalsha`), so a script's run fence never
/// carries a run the catalog has since moved away from (M6-C65).  It starts
/// with a control character and carries a per-process random suffix, and
/// `query_eval` refuses any other argument that starts with that character,
/// so no caller-supplied value can be taken for it.
fn bound_run_id() -> &'static str {
    static PLACEHOLDER: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PLACEHOLDER
        .get_or_init(|| format!("{BOUND_RUN_MARKER}bound-run-id-{}", Uuid::new_v4().simple()))
}

/// The first character of [`bound_run_id`].
const BOUND_RUN_MARKER: char = '\u{1}';

/// The budget for opening one authority connection: DNS resolution, TCP
/// connect, the TLS handshake and redis-rs's setup exchange (`AUTH`,
/// `CLIENT SETINFO`).  It is separate from the two-second per-command
/// [`REDIS_OPERATION_TIMEOUT`], and it is set explicitly both inside
/// redis-rs and around it (M6-C73): redis-rs's own default is one second and
/// covers DNS, and the first lookup on a fresh Fly machine was measured at
/// 2,038 ms, so the old budget expired before TCP connect began.  Ten seconds
/// is that cold lookup with about 4x headroom, and still bounded.
///
/// It governs the connections a catalog opens (the primary and its lanes),
/// recovery connections, and a lane reconnect inside a running relay.  A
/// lane reconnect runs as one single-flight task per lane, outside the lane
/// lock, with this full budget (M6-C74): callers wait for it at most their
/// own [`REDIS_OPERATION_TIMEOUT`] and fail closed with a timeout while it is
/// still in flight, so no caller queues behind a ten-second connect, and a
/// reconnect that outlives them is still installed for the next command.
pub(crate) const REDIS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
// The budget covers the measured 2,038 ms cold lookup with headroom and is
// separate from, and longer than, the per-command deadline (M6-C73).
const _: () = assert!(REDIS_CONNECT_TIMEOUT.as_millis() >= 4 * 2_038);
const _: () = assert!(REDIS_CONNECT_TIMEOUT.as_millis() > REDIS_OPERATION_TIMEOUT.as_millis());
const AUTHORIZATION_CONNECTIONS: usize = 4;
/// Physical lanes reserved for the relay's per-session maintenance reads
/// (`resolve_device`) and owner renewals (`renew_owner`).  Two lanes keep
/// that steady per-tick traffic off the catalog lane's atomic pipelines and
/// off the authorization lanes; the relay bounds how many sessions it
/// maintains per tick, so the lane count is a transport choice, not a
/// concurrency limit.
const MAINTENANCE_CONNECTIONS: usize = 2;
/// Physical connections for owner claims and releases.  Redis reads one TLS
/// record of about ten claims from each connection and then saves them all at
/// once, so with one connection a disk that takes 10 ms admitted about 650
/// devices a second (M6-C916).  A device always has the same one, which keeps
/// its release before its next claim.  A renewal names the exact token, so one
/// that arrives after the release renews nothing.
const OWNER_CONNECTIONS: usize = 4;
/// Every lane opened after the primary connection, for diagnostics and for
/// tests that stand in for Redis.
#[doc(hidden)]
pub const LANE_CONNECTIONS: usize =
    AUTHORIZATION_CONNECTIONS + MAINTENANCE_CONNECTIONS + OWNER_CONNECTIONS;
/// How far a caller's clock may run *ahead* of the authority before a
/// timestamped read is refused. This is the genuine clock-skew direction: the
/// scripts evaluate validity at `math.max(caller_at, now)`, so a caller ahead of
/// the authority would otherwise extend a validity window past its real expiry.
/// It is the one cluster-internal bound ([`crate::clock`], M7-C173).
const MAX_AUTHORITY_CLOCK_SKEW_US: i64 = crate::clock::MAX_CLUSTER_CLOCK_SKEW_US;
/// How far a caller's timestamp may lag the authority's clock before a
/// timestamped read is refused.
///
/// A script only ever sees the timestamp the caller sampled before dispatching
/// its command, so it cannot separate a slow caller clock from time the command
/// spent in flight. Bounding this direction below the authority deadline
/// therefore creates a latency band in which a reply the transport accepted is
/// deterministically refused, and refused as a `Conflict` rather than a timeout
/// -- the relay's maintenance tick escalates that into `AUTHORITY_UNAVAILABLE`
/// and closes a healthy session whose lease is still being renewed. The budget
/// is the authority deadline so that the deadline stays the single boundary
/// docs/cluster.md documents; a command in flight longer than that fails as a
/// `timeout` before any script runs. Lag needs no tighter bound to stay fail
/// closed: validity is evaluated at `math.max(caller_at, now)` and the returned
/// windows are translated back into the caller's frame, so a lagging caller
/// timestamp can only shorten a window, never extend one.
///
/// M7-C173: the budget is the authority deadline **plus** the cluster
/// clock-skew bound. Before, it was the deadline alone, so a relay whose clock
/// ran more than about one second behind Redis (two seconds minus the command's
/// flight time) was refused on every timestamped read although the accepted
/// skew was symmetric. With the skew added, a lagging clock is tolerated to the
/// same bound as a leading one, and a command in flight longer than the
/// deadline still fails as a `timeout` first.
const MAX_AUTHORITY_CALLER_LAG_US: i64 =
    REDIS_OPERATION_TIMEOUT.as_micros() as i64 + crate::clock::MAX_CLUSTER_CLOCK_SKEW_US;
const MAX_TICKET_INDEX_ITEMS: usize = crate::MAX_ATTACHMENT_TICKETS_PER_DEVICE;
const MAX_REDIS_TLS_PEM_BYTES: usize = 1024 * 1024;

/// The authoritative M1 catalog. Redis is the only durable state authority;
/// this type deliberately uses plain multiplexed connections and does not
/// enable redis-rs' reconnecting `ConnectionManager`. A connection error is
/// surfaced to the caller that observed it and authorization/ownership fail
/// closed; the failed command is never replayed. Each lane reconnects only
/// for a later command. Standalone Redis may explicitly adopt an allowed new
/// process run; Redis Cluster remains bound to its primary node ID, slot
/// config epoch and process run ID, and requires approval-gated recovery when
/// that identity changes. Redis that comes back empty or from an older
/// snapshot remains a fail-closed recovery event. The explicit
/// single-shard partition constructors accept a caller-selected TLS primary
/// and use [`redis_partition_prefix`] for one hash-tagged namespace; they do
/// not perform topology discovery or automatic promotion.
/// [`RedisCatalog::connect_cluster_staged`] is a separate opt-in path that
/// discovers the primary for one configured cluster slot and requires
/// approval-gated recovery when that authority identity changes.
#[derive(Clone)]
pub struct RedisCatalog {
    shared: Arc<CatalogResources>,
    prefix: Arc<str>,
    deployment_incarnation: Option<Arc<str>>,
    peer_lease_scope: Option<Arc<str>>,
    max_list_items: usize,
    fleet_recovery: bool,
    unpublished_group_index: bool,
}

/// Catalog handles keep their own configuration and share the connections
/// and the authority state that those connections observe.
struct CatalogResources {
    client: redis::Client,
    /// Opens a lane's connections with redis-rs.
    connector: Connector,
    /// Present only for explicit partitioned Redis Cluster mode. Recovery
    /// uses this router too; it never falls back to the configuration seed.
    cluster_router: Option<Arc<cluster_routing::ClusterConnector>>,
    /// The same with `redis-transport`, or why it can't.
    transport: Result<Connector, CatalogError>,
    connection: Arc<AuthorityLane>,
    /// Authorization snapshots use a bounded set of separate physical
    /// connections so a delayed atomic authorization EVAL cannot
    /// head-of-line block owner, recovery, or fixture transactions on the
    /// catalog connection (or every other authorization read). The Lua
    /// operation itself remains atomic on Redis; only its transport lanes are
    /// isolated.
    authorization_connections: Arc<Vec<AuthorityLane>>,
    authorization_next: Arc<AtomicUsize>,
    /// Maintenance identity reads and owner renewals use their own bounded
    /// lanes for the same reason: the relay's tick must never wait behind a
    /// seed, cleanup, membership publish, or authorization pipeline, and an
    /// authority deadline observed there must mean the authority stalled.
    maintenance_connections: Arc<Vec<AuthorityLane>>,
    maintenance_next: Arc<AtomicUsize>,
    /// One for each part of the devices.
    owner_connections: Arc<Vec<AuthorityLane>>,
    renewals: renewals::Renewals,
    namespace: String,
    /// Standalone recovery is namespace-scoped. Cluster recovery scopes
    /// approvals to `namespace:partition` so sibling partitions cannot share
    /// an operator approval.
    recovery_scope: String,
    /// The loss generation and Redis run binding every lane shares.
    lane_group: Arc<LaneGroup>,
}

impl std::fmt::Debug for RedisCatalog {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RedisCatalog")
            .field("namespace", &self.shared.namespace)
            .field(
                "deployment_incarnation_configured",
                &self.deployment_incarnation.is_some(),
            )
            .field("max_list_items", &self.max_list_items)
            .finish_non_exhaustive()
    }
}

impl RedisCatalog {
    pub fn namespace(&self) -> &str {
        &self.shared.namespace
    }

    /// Scope to use for external recovery approvals. A named cluster
    /// partition uses `redis_namespace:partition`; a namespace-routed cluster
    /// or standalone catalog uses the Redis namespace.
    pub fn recovery_scope(&self) -> &str {
        &self.shared.recovery_scope
    }

    /// Return the active namespace routing policy only for the verified
    /// TLS seed host and port. Standalone and named partitions return None.
    #[must_use]
    pub fn namespace_cluster_policy(&self, seed: &str) -> Option<&RedisClusterNamespaceConfig> {
        self.shared.cluster_router.as_ref()?.namespace_policy(seed)
    }

    /// Explicit named cluster partition selected for this catalog, if any.
    pub fn partition(&self) -> Option<&str> {
        self.shared
            .cluster_router
            .as_ref()
            .and_then(|router| router.partition())
    }

    pub(super) fn validate_cluster_keys(&self, keys: &[String]) -> Result<(), CatalogError> {
        let Some(router) = &self.shared.cluster_router else {
            return Ok(());
        };
        if keys.is_empty()
            || keys
                .iter()
                .any(|key| cluster_routing::hash_slot(key.as_bytes()) != router.slot())
        {
            return Err(CatalogError::InvalidInput(
                "Redis Cluster catalog keys must use the selected partition slot",
            ));
        }
        Ok(())
    }

    pub fn deployment_incarnation(&self) -> Option<&str> {
        self.deployment_incarnation.as_deref()
    }

    /// Select larger, finite limits for offline recovery of a fleet catalog.
    /// This does not alter request, seed, list, or live connection limits.
    #[must_use]
    pub fn with_fleet_recovery(mut self) -> Self {
        self.fleet_recovery = true;
        self
    }

    /// Allow recovery to activate an explicitly approved catalog whose exit
    /// node group index is known to be unpublished or incomplete. This only
    /// changes recovery observation validation and never enables live writes.
    #[must_use]
    pub fn with_unpublished_group_index(mut self) -> Self {
        self.unpublished_group_index = true;
        self
    }

    pub(super) fn recovery_allows_unpublished_group_index(&self) -> bool {
        self.unpublished_group_index
    }

    pub fn with_max_list_items(mut self, max_items: usize) -> Result<Self, CatalogError> {
        if !(1..=MAX_CLEANUP_KEYS).contains(&max_items) {
            return Err(CatalogError::InvalidInput("Redis list bound"));
        }
        self.max_list_items = max_items;
        Ok(self)
    }

    fn configured_incarnation(&self) -> Result<&str, CatalogError> {
        self.deployment_incarnation
            .as_deref()
            .ok_or(CatalogError::InvalidOwner)
    }

    async fn eval<T: FromRedisValue>(
        &self,
        script: &str,
        keys: &[String],
        args: &[String],
    ) -> Result<T, CatalogError> {
        self.eval_on(&self.shared.connection, script, keys, args)
            .await
    }

    /// Distribute periodic identity reads and lease work over the same
    /// bounded maintenance lanes, independently of foreground authorization.
    fn maintenance_lane(&self) -> &AuthorityLane {
        let lane = self.shared.maintenance_next.fetch_add(1, Ordering::Relaxed)
            % self.shared.maintenance_connections.len();
        &self.shared.maintenance_connections[lane]
    }

    async fn eval_maintenance<T: FromRedisValue>(
        &self,
        script: &str,
        keys: &[String],
        args: &[String],
    ) -> Result<T, CatalogError> {
        self.eval_on(self.maintenance_lane(), script, keys, args)
            .await
    }

    async fn eval_on<T: FromRedisValue>(
        &self,
        lane: &AuthorityLane,
        script: &str,
        keys: &[String],
        args: &[String],
    ) -> Result<T, CatalogError> {
        lane.query_eval(script, keys, args, false).await
    }

    /// Run one owner-affecting write script (`claim_owner`, `release_owner`)
    /// on the catalog lane.  A reply lost after dispatch is the typed
    /// [`CatalogError::WriteOutcomeUnknown`], never a replay.
    async fn eval_owner_write<T: FromRedisValue>(
        &self,
        device_id: Uuid,
        script: &str,
        keys: &[String],
        args: &[String],
    ) -> Result<T, CatalogError> {
        let lane = device_id.as_u128() % self.shared.owner_connections.len() as u128;
        self.shared.owner_connections[lane as usize]
            .query_eval(script, keys, args, true)
            .await
    }

    /// Run a catalog mutation on the catalog lane with the lost-reply
    /// contract required for durable writes.  Once Redis has dispatched the
    /// script, a missing reply is [`CatalogError::WriteOutcomeUnknown`]; the
    /// caller must reconcile by reading Redis and must never replay the
    /// mutation.
    async fn eval_durable_write<T: FromRedisValue>(
        &self,
        script: &str,
        keys: &[String],
        args: &[String],
    ) -> Result<T, CatalogError> {
        self.shared
            .connection
            .query_eval(script, keys, args, true)
            .await
    }
}
