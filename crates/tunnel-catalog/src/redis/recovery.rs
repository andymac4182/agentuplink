//! Bounded durable-catalog observation and approval-gated activation.
//!
//! Each recovery operation owns one physical Redis connection and uses
//! optimistic transactions. Fixed indexes and generation are watched before
//! enumeration. The standard profile also watches each discovered key. The
//! larger profile instead watches expiring keys and checks persistent data in
//! the final atomic script. Only definite conflicts permit a bounded retry.
//! A lost response never causes an automatic activation replay.
use super::command;

use std::time::Duration;

use chrono::Utc;
use redis_transport::{Exclusive, Reply, Request, Stream};
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use crate::{
    CatalogError,
    recovery::{VerifiedRecoveryApproval, durable_catalog_digest},
};

use super::connector::RecoveryLease;
use super::recovery_schema::{
    DEFAULT_SNAPSHOT_LIMITS, FLEET_SNAPSHOT_LIMITS, SnapshotLimits, ValidatedCatalogSnapshot,
};
use super::{
    REDIS_OPERATION_TIMEOUT, RedisCatalog, datetime_micros, parse_redis_run_id, redis_timeout,
};
use super::{recovery_fleet, recovery_scanner};

const MAX_RECOVERY_ATTEMPTS: usize = 3;
const MAX_RECOVERY_OPERATION_DURATION: Duration = Duration::from_secs(10);
const FLEET_RECOVERY_OPERATION_DURATION: Duration = Duration::from_secs(180);
const MAX_WATCH_KEYS_PER_COMMAND: usize = 512;
const UNPUBLISHED_GROUP_INDEX_DIGEST_DOMAIN: &[u8] =
    b"agent-uplink/recovery/unpublished-group-index/v1\0";

const SCRIPT_ACTIVATE_RECOVERY: &str = r#"
local current = redis.call('GET', KEYS[1])
local current_run = redis.call('GET', KEYS[3])
local current_generation = redis.call('GET', KEYS[4]) or '0'
local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000000 + tonumber(clock[2])
local not_before = tonumber(ARGV[4])
local expires_at = tonumber(ARGV[5])
if not not_before or not expires_at then return {'approval_time_invalid'} end
if now < not_before then return {'approval_not_yet_valid'} end
if now > expires_at then return {'approval_expired'} end
if current and current == ARGV[2] and current_run ~= ARGV[3] then return {'mismatch'} end
if current_generation ~= ARGV[6] then return {'generation_mismatch'} end
local cursor = '0'
local examined = 0
repeat
  local result = redis.call('SCAN', cursor, 'MATCH', ARGV[1] .. 'coord:owner:*', 'COUNT', 256)
  cursor = result[1]
  for _, key in ipairs(result[2]) do
    examined = examined + 1
    if examined > 100000 then return {'bound'} end
    if redis.call('EXISTS', key) == 1 then return {'busy'} end
  end
until cursor == '0'
if current and current == ARGV[2] and current_run == ARGV[3] then return {'ok'} end
redis.call('SET', KEYS[1], ARGV[2])
redis.call('SET', KEYS[3], ARGV[3])
return {'ok'}
"#;

/// A bounded, stable observation of the durable catalog.
///
/// The observation exposes only the digest and bounded counters.  The
/// canonical bytes are retained inside the recovery operation and are never
/// treated as a catalog cache or authorization snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DurableCatalogObservation {
    catalog_digest: String,
    redis_run_id: String,
    catalog_generation: String,
    key_count: usize,
    byte_count: usize,
}

impl DurableCatalogObservation {
    /// Lower-case SHA-256 of the canonical durable catalog observation.
    pub fn catalog_digest(&self) -> &str {
        &self.catalog_digest
    }

    /// The authority identity observed with this digest. Standalone Redis
    /// uses `INFO server`'s run ID; Redis Cluster uses the partition slot's
    /// primary node ID, slot config epoch and process run ID.
    pub fn redis_run_id(&self) -> &str {
        &self.redis_run_id
    }

    /// The live Redis durable-mutation generation observed with this digest.
    /// This is a concurrency fence only; it is not part of the signed digest
    /// or an external rollback/checkpoint authority.
    pub fn catalog_generation(&self) -> &str {
        &self.catalog_generation
    }

    /// Number of durable keys represented by the observation.
    pub fn key_count(&self) -> usize {
        self.key_count
    }

    /// Number of canonical observation bytes hashed.
    pub fn byte_count(&self) -> usize {
        self.byte_count
    }
}

impl RedisCatalog {
    pub(super) fn recovery_snapshot_limits(&self) -> SnapshotLimits {
        if self.fleet_recovery {
            FLEET_SNAPSHOT_LIMITS
        } else {
            DEFAULT_SNAPSHOT_LIMITS
        }
    }

    fn recovery_operation_duration(&self) -> Duration {
        if self.fleet_recovery {
            FLEET_RECOVERY_OPERATION_DURATION
        } else {
            MAX_RECOVERY_OPERATION_DURATION
        }
    }

    /// Read a bounded, live durable-catalog digest without activating an
    /// incarnation.  A concurrent mutation causes a bounded retry; a stable
    /// observation is returned only after the same connection's `EXEC` probe
    /// confirms that watched keys did not change.
    pub async fn observe_durable_catalog(&self) -> Result<DurableCatalogObservation, CatalogError> {
        let mut connection = open_recovery_connection(self).await?;
        let authority_id = connection.authority_id.clone();
        let result = tokio::time::timeout(self.recovery_operation_duration(), async {
            for _attempt in 0..MAX_RECOVERY_ATTEMPTS {
                let result = collect_observation(self, &mut connection, &authority_id).await;
                match result {
                    Ok(Some(observation)) => return Ok(observation),
                    Ok(None) => continue,
                    Err(error) => return Err(error),
                }
            }
            Err(CatalogError::Conflict(
                "recovery catalog changed during bounded observation",
            ))
        })
        .await;
        match result {
            Ok(result) => {
                if result.is_err() {
                    unwatch_best_effort(&mut connection).await;
                }
                result
            }
            Err(_) => {
                unwatch_best_effort(&mut connection).await;
                Err(CatalogError::Conflict("recovery observation deadline"))
            }
        }
    }

    /// Activate the configured incarnation only after an externally verified
    /// recovery approval matches a fresh durable-catalog digest and live Redis
    /// run identity.  Only watch conflicts are retried, at most three times;
    /// this method never reconnects or retries a Redis connection failure.
    pub async fn activate_deployment_incarnation_with_approval(
        &self,
        approval: &VerifiedRecoveryApproval,
    ) -> Result<(), CatalogError> {
        let incarnation = self.configured_incarnation()?.to_owned();
        if approval.redis_namespace() != self.recovery_scope() {
            return Err(CatalogError::Conflict("recovery approval Redis namespace"));
        }
        if approval.deployment_incarnation() != incarnation {
            return Err(CatalogError::Conflict("recovery approval incarnation"));
        }

        let mut connection = open_recovery_connection(self).await?;
        let authority_id = connection.authority_id.clone();
        if self.shared.cluster_router.is_some()
            && self.shared.lane_group.binding().run_id() != authority_id
        {
            return Err(CatalogError::Conflict(
                "Redis Cluster recovery requires a catalog connected to the current authority",
            ));
        }
        let mut exec_in_flight = false;
        let result = tokio::time::timeout(self.recovery_operation_duration(), async {
            for _attempt in 0..MAX_RECOVERY_ATTEMPTS {
                match activate_once(
                    self,
                    &mut connection,
                    approval,
                    &incarnation,
                    &authority_id,
                    &mut exec_in_flight,
                )
                .await
                {
                    Ok(ActivationResult::Committed) => return Ok(()),
                    Ok(ActivationResult::WatchConflict) => continue,
                    Err(error) => return Err(error),
                }
            }
            Err(CatalogError::Conflict(
                "recovery catalog changed during bounded activation",
            ))
        })
        .await;
        match result {
            Ok(result) => {
                if result.is_err() {
                    unwatch_best_effort(&mut connection).await;
                }
                result
            }
            Err(_) => {
                unwatch_best_effort(&mut connection).await;
                if exec_in_flight {
                    Err(CatalogError::Conflict(
                        "recovery activation outcome unknown",
                    ))
                } else {
                    Err(CatalogError::Conflict("recovery activation deadline"))
                }
            }
        }
    }
}

enum ActivationResult {
    Committed,
    WatchConflict,
}

/// One dedicated, verified connection for the entire recovery operation.
/// WATCH and the final transaction therefore remain on the same physical
/// socket. Every request keeps the short ordinary operation deadline unless
/// the explicit fleet final-check allowance is passed.
pub(super) struct RecoveryConnection {
    channel: RecoveryChannel,
    deadline: Instant,
    authority_id: String,
}

enum RecoveryChannel {
    Lease(Box<RecoveryLease>),
    Cluster(Box<Exclusive<Stream, String>>),
}

impl RecoveryConnection {
    pub(super) async fn run(
        &mut self,
        request: Request,
        timeout: Duration,
    ) -> Result<Reply, CatalogError> {
        let now = Instant::now();
        if now >= self.deadline {
            return Err(CatalogError::Database(redis_timeout()));
        }
        let deadline = (now + timeout).min(self.deadline);
        let result = match &mut self.channel {
            RecoveryChannel::Lease(lease) => lease.run(request, deadline).await,
            RecoveryChannel::Cluster(connection) => connection.run(request, deadline).await,
        };
        result.map_err(CatalogError::from)
    }
}

pub(super) async fn open_recovery_connection(
    catalog: &RedisCatalog,
) -> Result<RecoveryConnection, CatalogError> {
    let deadline = Instant::now() + catalog.recovery_operation_duration();
    if let Some(router) = &catalog.shared.cluster_router {
        let (connection, authority_id) = router
            .open_for_recovery()
            .await
            .map_err(crate::CatalogConnectionError::into_catalog_error)?;
        return Ok(RecoveryConnection {
            channel: RecoveryChannel::Cluster(Box::new(connection)),
            deadline,
            authority_id,
        });
    }
    let lease = catalog
        .shared
        .connectors
        .recovery_lease(Instant::now() + super::REDIS_CONNECT_TIMEOUT)
        .await?;
    let authority_id = lease.identity().cloned().ok_or(CatalogError::Conflict(
        "recovery Redis identity unavailable",
    ))?;
    Ok(RecoveryConnection {
        channel: RecoveryChannel::Lease(Box::new(lease)),
        deadline,
        authority_id,
    })
}

#[cfg(test)]
pub(super) async fn open_test_connection(
    redis_url: &str,
) -> Result<RecoveryConnection, CatalogError> {
    let connector = super::connector::Connector::transport(redis_url, None)?;
    let lease = connector
        .recovery_lease(Instant::now() + super::REDIS_CONNECT_TIMEOUT)
        .await?;
    let authority_id = lease.identity().cloned().ok_or(CatalogError::Conflict(
        "recovery Redis identity unavailable",
    ))?;
    Ok(RecoveryConnection {
        channel: RecoveryChannel::Lease(Box::new(lease)),
        deadline: Instant::now() + FLEET_RECOVERY_OPERATION_DURATION,
        authority_id,
    })
}

async fn collect_observation(
    catalog: &RedisCatalog,
    connection: &mut RecoveryConnection,
    authority_id: &str,
) -> Result<Option<DurableCatalogObservation>, CatalogError> {
    let Some(observation) = recovery_scanner::collect_full_observation(
        catalog,
        connection,
        true,
        catalog.recovery_snapshot_limits(),
    )
    .await?
    else {
        return Ok(None);
    };
    if current_recovery_identity(catalog, connection).await? != authority_id {
        return Ok(None);
    }
    let mut summary = observation.summary;
    summary.redis_run_id = authority_id.to_owned();
    Ok(Some(summary))
}

async fn current_recovery_identity(
    catalog: &RedisCatalog,
    connection: &mut RecoveryConnection,
) -> Result<String, CatalogError> {
    if let Some(router) = &catalog.shared.cluster_router {
        let (_, authority_id) = router
            .open_for_recovery()
            .await
            .map_err(crate::CatalogConnectionError::into_catalog_error)?;
        Ok(authority_id)
    } else {
        live_redis_run_id(connection).await
    }
}

async fn activate_once(
    catalog: &RedisCatalog,
    connection: &mut RecoveryConnection,
    approval: &VerifiedRecoveryApproval,
    incarnation: &str,
    authority_id: &str,
    exec_in_flight: &mut bool,
) -> Result<ActivationResult, CatalogError> {
    let process_run_id = live_redis_run_id(connection).await?;
    if authority_id != approval.redis_run_id()
        || current_recovery_identity(catalog, connection).await? != authority_id
    {
        return Err(CatalogError::Conflict("recovery approval Redis run id"));
    }
    check_approval_window(approval)?;

    let Some(observation) = recovery_scanner::collect_full_observation(
        catalog,
        connection,
        false,
        catalog.recovery_snapshot_limits(),
    )
    .await?
    else {
        return Ok(ActivationResult::WatchConflict);
    };
    let recovery_scanner::FullObservation {
        summary,
        fleet_check,
    } = observation;
    if summary.catalog_digest() != approval.catalog_digest() {
        unwatch_best_effort(connection).await;
        return Err(CatalogError::Conflict("recovery approval catalog digest"));
    }

    if summary.redis_run_id() != process_run_id
        || current_recovery_identity(catalog, connection).await? != authority_id
    {
        unwatch_best_effort(connection).await;
        return Err(CatalogError::Conflict("recovery approval Redis run id"));
    }
    let mut summary = summary;
    summary.redis_run_id = authority_id.to_owned();
    check_approval_window(approval)?;

    let not_before = datetime_micros(approval.not_before())?;
    let expires_at = datetime_micros(approval.expires_at())?;
    let mut command = command::command("EVAL");
    if let Some(check) = &fleet_check {
        command
            .arg(format!(
                "{}\nif not fleet_unchanged(4, 6) then return {{'generation_mismatch'}} end\n{}",
                recovery_fleet::check_script(),
                SCRIPT_ACTIVATE_RECOVERY
            ))
            .arg(4 + check.len());
    } else {
        command.arg(SCRIPT_ACTIVATE_RECOVERY).arg(4_i64);
    }
    command
        .arg(catalog.active_incarnation_key())
        .arg(catalog.tenants_index())
        .arg(catalog.redis_run_id_key())
        .arg(catalog.catalog_generation_key());
    if let Some(check) = &fleet_check {
        check.keys(&mut command);
    }
    command
        .arg(catalog.prefix.as_ref())
        .arg(incarnation)
        .arg(summary.redis_run_id())
        .arg(not_before.to_string())
        .arg(expires_at.to_string())
        .arg(summary.catalog_generation());
    let large = fleet_check.is_some();
    if let Some(check) = fleet_check {
        check.values(&mut command);
    }
    let mut pipeline = command::pipeline();
    pipeline.atomic().add_command(command);
    *exec_in_flight = true;
    let pipeline_result = if large {
        recovery_fleet::final_transaction(connection, pipeline).await
    } else {
        query_pipeline(connection, pipeline).await
    };
    *exec_in_flight = false;
    let response: Option<Vec<Vec<String>>> = match pipeline_result {
        Ok(response) => response,
        Err(_error) => {
            unwatch_best_effort(connection).await;
            return Err(CatalogError::Conflict(
                "recovery activation outcome unknown",
            ));
        }
    };
    let Some(mut replies) = response else {
        return Ok(ActivationResult::WatchConflict);
    };
    if replies.len() != 1 {
        return Err(CatalogError::Serialization(
            "invalid recovery activation transaction reply".into(),
        ));
    }
    let reply = replies.pop().unwrap_or_default();
    match reply.first().map(String::as_str) {
        Some("ok") => Ok(ActivationResult::Committed),
        Some("busy") => Err(CatalogError::OwnerBusy),
        Some("bound") => Err(CatalogError::Conflict("owner lease scan bound")),
        Some("mismatch") => Err(CatalogError::Conflict("active deployment incarnation")),
        Some("generation_mismatch") => Ok(ActivationResult::WatchConflict),
        Some("approval_not_yet_valid") => {
            Err(CatalogError::Conflict("recovery approval not yet valid"))
        }
        Some("approval_expired") => Err(CatalogError::Conflict("recovery approval expired")),
        Some("approval_time_invalid") => {
            Err(CatalogError::Conflict("recovery approval time invalid"))
        }
        _ => Err(CatalogError::Conflict(
            "recovery activation outcome unknown",
        )),
    }
}

fn check_approval_window(approval: &VerifiedRecoveryApproval) -> Result<(), CatalogError> {
    let now = Utc::now();
    if now < approval.not_before() {
        return Err(CatalogError::Conflict("recovery approval not yet valid"));
    }
    if now > approval.expires_at() {
        return Err(CatalogError::Conflict("recovery approval expired"));
    }
    Ok(())
}

pub(super) fn recovery_root_keys(catalog: &RedisCatalog) -> Vec<String> {
    let mut keys = vec![
        catalog.active_incarnation_key(),
        catalog.redis_run_id_key(),
        catalog.catalog_generation_key(),
        format!("{}meta:exit_node_group_index", catalog.prefix),
        catalog.tenants_index(),
        catalog.users_index(),
        catalog.identities_index(),
    ];
    keys.sort();
    keys.dedup();
    keys
}

pub(super) fn observation_from_snapshot(
    snapshot: ValidatedCatalogSnapshot,
    redis_run_id: String,
    catalog_generation: String,
    unpublished_group_index: bool,
) -> DurableCatalogObservation {
    DurableCatalogObservation {
        catalog_digest: catalog_digest_for_mode(
            snapshot.canonical_bytes(),
            unpublished_group_index,
        ),
        redis_run_id,
        catalog_generation,
        key_count: snapshot.durable_key_count(),
        byte_count: snapshot.canonical_byte_count(),
    }
}

fn catalog_digest_for_mode(canonical_bytes: &[u8], unpublished_group_index: bool) -> String {
    if !unpublished_group_index {
        return durable_catalog_digest(canonical_bytes);
    }

    let mut hasher = Sha256::new();
    hasher.update(UNPUBLISHED_GROUP_INDEX_DIGEST_DOMAIN);
    hasher.update(canonical_bytes);
    let digest = hasher.finalize();
    let hex = b"0123456789abcdef";
    let mut encoded = String::with_capacity(digest.len() * 2);
    for &byte in digest.iter() {
        encoded.push(hex[(byte >> 4) as usize] as char);
        encoded.push(hex[(byte & 0x0f) as usize] as char);
    }
    encoded
}

pub(super) async fn watch_keys(
    connection: &mut RecoveryConnection,
    keys: &[String],
) -> Result<(), CatalogError> {
    if keys.is_empty() {
        return Err(CatalogError::Conflict("recovery catalog watch roots"));
    }
    for batch in keys.chunks(MAX_WATCH_KEYS_PER_COMMAND) {
        let mut command = command::command("WATCH");
        command.arg(batch);
        query_command::<()>(connection, command).await?;
    }
    Ok(())
}

pub(super) async fn live_redis_run_id(
    connection: &mut RecoveryConnection,
) -> Result<String, CatalogError> {
    let mut command = command::command("INFO");
    command.arg("server");
    let info: String = query_command(connection, command).await?;
    parse_redis_run_id(&info)
}

pub(super) async fn exec_probe(connection: &mut RecoveryConnection) -> Result<bool, CatalogError> {
    let mut pipeline = command::pipeline();
    pipeline.atomic().cmd("PING");
    let response: Option<Vec<String>> = query_pipeline(connection, pipeline).await?;
    Ok(response
        .as_ref()
        .is_some_and(|reply| reply.len() == 1 && reply[0] == "PONG"))
}

pub(super) async fn unwatch_best_effort(connection: &mut RecoveryConnection) {
    let command = command::command("UNWATCH");
    let _ = connection
        .run(command.request(), REDIS_OPERATION_TIMEOUT)
        .await;
}

pub(super) async fn query_command<T: for<'a> redis_transport::Decode<'a>>(
    connection: &mut RecoveryConnection,
    command: command::Command,
) -> Result<T, CatalogError> {
    let reply = connection
        .run(command.request(), REDIS_OPERATION_TIMEOUT)
        .await?;
    command::decode(reply.value()).map_err(CatalogError::from)
}

pub(super) async fn query_pipeline<T: for<'a> redis_transport::Decode<'a>>(
    connection: &mut RecoveryConnection,
    pipeline: command::Pipeline,
) -> Result<T, CatalogError> {
    if !pipeline.is_atomic() {
        return Err(CatalogError::InvalidInput(
            "recovery transaction requires a dedicated Redis lease",
        ));
    }
    query_pipeline_before(connection, pipeline, REDIS_OPERATION_TIMEOUT).await
}

pub(super) async fn query_pipeline_before<T: for<'a> redis_transport::Decode<'a>>(
    connection: &mut RecoveryConnection,
    pipeline: command::Pipeline,
    timeout: Duration,
) -> Result<T, CatalogError> {
    let Some((request, ignored)) = pipeline.transaction_request() else {
        return Err(CatalogError::Serialization(
            "empty recovery Redis pipeline".into(),
        ));
    };
    let reply = connection.run(request, timeout).await?;
    let mut values = reply.values();
    // MULTI and each queued command are individual top-level replies; the
    // last one is EXEC's nested result (or its null watch conflict).
    for _ in 0..=ignored.len() {
        let value = values.next().ok_or_else(|| {
            CatalogError::Serialization("recovery transaction reply shape".into())
        })?;
        command::decode::<()>(value).map_err(CatalogError::from)?;
    }
    let exec = values
        .next()
        .ok_or_else(|| CatalogError::Serialization("recovery transaction reply shape".into()))?;
    if values.next().is_some() {
        return Err(CatalogError::Serialization(
            "recovery transaction reply shape".into(),
        ));
    }
    command::decode(exec).map_err(CatalogError::from)
}

pub(super) async fn query_pipeline_reply(
    connection: &mut RecoveryConnection,
    pipeline: command::Pipeline,
) -> Result<(Reply, Vec<bool>), CatalogError> {
    if pipeline.is_atomic() {
        return Err(CatalogError::InvalidInput(
            "recovery reply pipeline must not be atomic",
        ));
    }
    let Some((request, ignored)) = pipeline.request() else {
        return Err(CatalogError::Serialization(
            "empty recovery Redis pipeline".into(),
        ));
    };
    let reply = connection.run(request, REDIS_OPERATION_TIMEOUT).await?;
    Ok((reply, ignored))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpublished_digest_domain_rejects_ordinary_approval_digest() {
        let canonical = b"bounded canonical catalog";
        let ordinary = catalog_digest_for_mode(canonical, false);
        let unpublished = catalog_digest_for_mode(canonical, true);

        assert_eq!(ordinary, durable_catalog_digest(canonical));
        assert_ne!(ordinary, unpublished);
        assert_ne!(
            catalog_digest_for_mode(canonical, false),
            catalog_digest_for_mode(canonical, true)
        );
    }
}
