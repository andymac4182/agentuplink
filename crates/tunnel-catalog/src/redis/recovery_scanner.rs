//! Staged full-namespace reader for recovery.
//!
//! The Redis I/O is separate from the schema owner: Redis applies bounded
//! reads, while `validate_observed_catalog_with_limits` decides which keys are durable,
//! ephemeral, orphaned, or unknown and owns canonical encoding.
use super::command;

use std::collections::BTreeSet;

use crate::{
    CatalogError,
    redis::recovery_schema::{
        MAX_RECOVERY_SNAPSHOT_VALUE_BYTES, ObservedRedisKey, ObservedRedisType, ObservedRedisValue,
        SnapshotLimits, validate_observed_catalog_with_limits,
    },
};

use super::recovery::{
    DurableCatalogObservation, RecoveryConnection, exec_probe, live_redis_run_id,
    observation_from_snapshot, query_command, query_pipeline_reply, recovery_root_keys,
    unwatch_best_effort, watch_keys,
};
use super::{RedisCatalog, recovery_fleet::FleetCheck};

pub(super) const MAX_SCAN_BATCH_KEYS: usize = 512;
pub(super) const MAX_SCAN_BATCH_BYTES: usize = 4 * 1024 * 1024;
const MAX_PIPELINE_KEYS: usize = 512;
const MAX_PIPELINE_REPLY_BYTES: usize = 32 * 1024 * 1024;
const MAX_RECOVERY_HASH_FIELDS: usize = 8_192;
const MAX_RECOVERY_ZSET_MEMBERS: usize = 8_192;

const SCRIPT_SCAN_BOUNDED: &str = r#"
local cursor = ARGV[1]
local pattern = ARGV[2]
local max_keys = tonumber(ARGV[3])
local max_key_bytes = tonumber(ARGV[4])
local max_batch_bytes = tonumber(ARGV[5])
local count = ARGV[6]
local result = redis.call('SCAN', cursor, 'MATCH', pattern, 'COUNT', count)
local keys = result[2]
if #keys > max_keys then return {'bound'} end
local bytes = 0
local response = {'ok', result[1]}
for _, key in ipairs(keys) do
  if #key == 0 or #key > max_key_bytes then return {'bound'} end
  bytes = bytes + #key
  if bytes > max_batch_bytes then return {'bound'} end
  response[#response + 1] = key
end
return response
"#;

// Keep the cursor walk inside one script so a record cannot be assembled
// across writes. COUNT is a hint. Compact collections can arrive in a
// single page, so check every item and the running total. Stop on excess
// bytes before reading further pages of an oversized collection.
const SCRIPT_READ_COLLECTION_BOUNDED: &str = r#"
local max_items = tonumber(ARGV[1])
local max_bytes = tonumber(ARGV[2])
local max_value = tonumber(ARGV[3])
local stride = tonumber(ARGV[4])
local hash = stride == 2
local count = redis.call(hash and 'HLEN' or 'SCARD', KEYS[1])
if count == 0 then return {'missing'} end
if count > max_items then return {'bound'} end
local cursor, pages, total = '0', 0, 0
local result, seen = {'ok'}, {}
repeat
  pages = pages + 1
  if pages > count + 1 then return {'bound'} end
  local values
  if count <= 32 then
    values = redis.call(hash and 'HGETALL' or 'SMEMBERS', KEYS[1])
  else
    local page = redis.call(hash and 'HSCAN' or 'SSCAN', KEYS[1], cursor, 'COUNT', 32)
    cursor = page[1]
    values = page[2]
  end
  if #values % stride ~= 0 then return {'invalid'} end
  for index = 1, #values, stride do
    local id = values[index]
    if #id > max_value then return {'bound'} end
    if not seen[id] then
      for n = index, index + stride - 1 do
        local value = values[n]
        total = total + #value
        if #value > max_value or total > max_bytes then return {'bound'} end
        result[#result + 1] = value
      end
      seen[id] = true
    end
  end
until cursor == '0'
if #result - 1 ~= count * stride then return {'invalid'} end
return result
"#;

const SCRIPT_READ_STRING_BOUNDED: &str = r#"
local max_bytes = tonumber(ARGV[1])
local max_value = tonumber(ARGV[2])
if redis.call('EXISTS', KEYS[1]) == 0 then return {'missing'} end
local length = redis.call('STRLEN', KEYS[1])
if length > max_value or length > max_bytes then return {'bound'} end
local value = redis.call('GET', KEYS[1])
if not value then return {'missing'} end
if #value > max_value or #value > max_bytes then return {'bound'} end
return {'ok', value}
"#;

const SCRIPT_READ_ZSET_BOUNDED: &str = r#"
local max_members = tonumber(ARGV[1])
local max_bytes = tonumber(ARGV[2])
local max_value = tonumber(ARGV[3])
if redis.call('EXISTS', KEYS[1]) == 0 then return {'missing'} end
local count = redis.call('ZCARD', KEYS[1])
if count > max_members then return {'bound'} end
local result, total = {'ok'}, 0
for first = 0, count - 1, 32 do
  local values = redis.call('ZRANGE', KEYS[1], first, first + 31, 'WITHSCORES')
  for _, value in ipairs(values) do
    total = total + #value
    if #value > max_value or total > max_bytes then return {'bound'} end
    result[#result + 1] = value
  end
end
if #result - 1 ~= count * 2 then return {'invalid'} end
return result
"#;

/// A stable full-namespace read, plus the live concurrency fence values that
/// are deliberately kept outside the signed catalog digest.
pub(super) struct FullObservation {
    pub summary: DurableCatalogObservation,
    pub fleet_check: Option<FleetCheck>,
}

/// Read the namespace on one connection. Keep the roots watched across
/// both scans and close the read/commit gap for every discovered key,
/// using either WATCH or the final fleet comparison.
pub(super) async fn collect_full_observation(
    catalog: &RedisCatalog,
    connection: &mut RecoveryConnection,
    finish_watch: bool,
    limits: SnapshotLimits,
) -> Result<Option<FullObservation>, CatalogError> {
    let run_id = live_redis_run_id(connection).await?;
    let generation = read_catalog_generation(catalog, connection).await?;
    let roots = recovery_root_keys(catalog);
    watch_keys(connection, &roots).await?;

    let keys = scan_namespace(connection, &catalog.prefix, limits).await?;
    // A ticket hash expires on its own. Its sorted-set digest may remain
    // until another issue prunes the index, so classify it against the
    // watched primary's clock when any ticket key is present.
    let ticket_prefix = format!("{}coord:tickets:", catalog.prefix);
    let ticket_cutoff_ms = if keys.iter().any(|key| key.starts_with(&ticket_prefix)) {
        let clock: Vec<String> = query_command(connection, command::command("TIME")).await?;
        super::leases::parse_authority_time(&clock)?.timestamp_millis()
    } else {
        0
    };
    if !catalog.fleet_recovery && !keys.is_empty() {
        watch_keys(connection, &keys).await?;
    }
    let metadata = read_key_metadata(connection, &keys).await?;
    if catalog.fleet_recovery {
        let expiring: Vec<_> = metadata
            .iter()
            .filter(|(_, _, ttl)| *ttl >= 0)
            .map(|(key, _, _)| key.clone())
            .collect();
        if !expiring.is_empty() {
            watch_keys(connection, &expiring).await?;
        }
    }
    let Some(observed) =
        read_observed_values(connection, &metadata, &catalog.prefix, limits).await?
    else {
        unwatch_best_effort(connection).await;
        return Ok(None);
    };

    drop(metadata);
    if scan_namespace(connection, &catalog.prefix, limits).await? != keys {
        unwatch_best_effort(connection).await;
        return Ok(None);
    }
    drop(keys);
    let ending_run_id = live_redis_run_id(connection).await?;
    let ending_generation = read_catalog_generation(catalog, connection).await?;
    if ending_run_id != run_id || ending_generation != generation {
        unwatch_best_effort(connection).await;
        return Ok(None);
    }

    let snapshot = validate_observed_catalog_with_limits(
        &catalog.prefix,
        &observed,
        &limits,
        catalog.recovery_allows_unpublished_group_index(),
        ticket_cutoff_ms,
    )
    .map_err(|error| CatalogError::Serialization(error.to_string()))?;
    let snapshot_generation = snapshot
        .catalog_generation()
        .unwrap_or_default()
        .to_string();
    if snapshot_generation != generation {
        unwatch_best_effort(connection).await;
        return Ok(None);
    }
    // Discard the canonical byte stream before allocating a potentially
    // large final Redis command. Only the digest and counters are needed.
    let summary = observation_from_snapshot(
        snapshot,
        run_id,
        generation,
        catalog.recovery_allows_unpublished_group_index(),
    );
    let mut fleet_check = catalog
        .fleet_recovery
        .then(|| FleetCheck::new(observed))
        .transpose()?;
    if finish_watch {
        let unchanged = match fleet_check.take() {
            Some(check) => check.probe(connection, &catalog.prefix).await?,
            None => exec_probe(connection).await?,
        };
        if !unchanged {
            unwatch_best_effort(connection).await;
            return Ok(None);
        }
    }
    Ok(Some(FullObservation {
        summary,
        fleet_check,
    }))
}

/// Bounded scan of the selected namespace. Redis `COUNT` is a hint, so every
/// returned batch is checked before it is appended to the bounded key set.
async fn scan_namespace(
    connection: &mut RecoveryConnection,
    prefix: &str,
    limits: SnapshotLimits,
) -> Result<Vec<String>, CatalogError> {
    let mut cursor = 0_u64;
    let mut keys = BTreeSet::new();
    let mut key_bytes = 0_usize;
    let pattern = format!("{prefix}*");
    loop {
        let mut command = command::command("EVAL");
        command
            .arg(SCRIPT_SCAN_BOUNDED)
            .arg(0_i64)
            .arg(cursor)
            .arg(&pattern)
            .arg(MAX_SCAN_BATCH_KEYS as i64)
            .arg(limits.max_value_bytes as i64)
            .arg(MAX_SCAN_BATCH_BYTES as i64)
            // COUNT can overshoot. Leave room under the independent hard
            // limit even when the entire database belongs to one fleet.
            .arg((MAX_SCAN_BATCH_KEYS / 2) as i64);
        let reply: Vec<String> = query_command(connection, command).await?;
        if reply.first().map(String::as_str) == Some("bound") {
            return Err(CatalogError::Conflict(
                "recovery namespace scan batch bound",
            ));
        }
        if reply.first().map(String::as_str) != Some("ok") || reply.len() < 2 {
            return Err(CatalogError::Serialization(
                "recovery namespace scan reply shape".into(),
            ));
        }
        let next = reply[1]
            .parse::<u64>()
            .map_err(|_| CatalogError::Serialization("recovery namespace scan cursor".into()))?;
        let batch = &reply[2..];
        if batch.len() > MAX_SCAN_BATCH_KEYS {
            return Err(CatalogError::Conflict(
                "recovery namespace scan batch bound",
            ));
        }
        for key in batch {
            if key.len() > limits.max_value_bytes || key.is_empty() || !key.starts_with(prefix) {
                return Err(CatalogError::Serialization(
                    "recovery namespace key shape".into(),
                ));
            }
            key_bytes = key_bytes
                .checked_add(key.len())
                .ok_or(CatalogError::Conflict("recovery namespace key bound"))?;
            if key_bytes > limits.max_total_bytes {
                return Err(CatalogError::Conflict("recovery namespace key bound"));
            }
            keys.insert(key.clone());
            if keys.len() > limits.max_keys {
                return Err(CatalogError::Conflict("recovery namespace key bound"));
            }
        }
        if next == 0 {
            break;
        }
        cursor = next;
    }
    Ok(keys.into_iter().collect())
}

/// Fetch TYPE and PTTL only. The value commands are deliberately separate so
/// no collection page is fetched before its cardinality bound is known.
async fn read_key_metadata(
    connection: &mut RecoveryConnection,
    keys: &[String],
) -> Result<Vec<(String, String, i64)>, CatalogError> {
    let mut metadata = Vec::with_capacity(keys.len());
    for batch in keys.chunks(MAX_PIPELINE_KEYS) {
        let mut pipeline = command::pipeline();
        for key in batch {
            pipeline.cmd("TYPE").arg(key);
            pipeline.cmd("PTTL").arg(key);
        }
        let (reply, ignored) = query_pipeline_reply(connection, pipeline).await?;
        if ignored.iter().any(|ignored| *ignored) {
            return Err(CatalogError::Serialization(
                "recovery namespace metadata ignored reply".into(),
            ));
        }
        let replies = reply.values();
        if replies.len() != batch.len().saturating_mul(2) {
            return Err(CatalogError::Serialization(
                "recovery namespace metadata shape".into(),
            ));
        }
        let mut replies = replies;
        for key in batch {
            let redis_type_value = replies.next().ok_or_else(|| {
                CatalogError::Serialization("recovery namespace metadata shape".into())
            })?;
            let ttl_value = replies.next().ok_or_else(|| {
                CatalogError::Serialization("recovery namespace metadata shape".into())
            })?;
            let redis_type =
                command::decode::<String>(redis_type_value).map_err(CatalogError::from)?;
            let ttl_ms = command::decode::<i64>(ttl_value).map_err(CatalogError::from)?;
            if ttl_ms == -2 || redis_type == "none" {
                return Err(CatalogError::Conflict("recovery namespace key disappeared"));
            }
            metadata.push((key.clone(), redis_type, ttl_ms));
        }
    }
    Ok(metadata)
}

async fn read_observed_values(
    connection: &mut RecoveryConnection,
    metadata: &[(String, String, i64)],
    prefix: &str,
    limits: SnapshotLimits,
) -> Result<Option<Vec<ObservedRedisKey>>, CatalogError> {
    let mut observed = Vec::with_capacity(metadata.len());
    // Reserve the complete namespace-key portion before fetching any values.
    // This keeps every later value budget honest even when a batch contains
    // several fallback reads.
    let mut total_bytes = charge_namespace_key_bytes(metadata, limits)?;
    for batch in metadata.chunks(MAX_PIPELINE_KEYS) {
        let batch_limit = pipeline_batch_limit(total_bytes, batch.len(), limits);
        let requests: Vec<_> = batch
            .iter()
            .map(|(key, redis_type, ttl_ms)| {
                read_request(
                    key,
                    redis_type,
                    *ttl_ms,
                    prefix,
                    total_bytes,
                    limits,
                    batch_limit,
                )
            })
            .collect::<Result<_, _>>()?;
        let mut pipeline = command::pipeline();
        for request in &requests {
            append_read_command(&mut pipeline, request, &request.batch_arguments);
        }
        let (reply, ignored) = query_pipeline_reply(connection, pipeline).await?;
        if ignored.iter().any(|ignored| *ignored) {
            return Err(CatalogError::Serialization(
                "recovery namespace value ignored reply".into(),
            ));
        }
        let replies = reply.values();
        if replies.len() != requests.len() {
            return Err(CatalogError::Serialization(
                "recovery namespace value pipeline shape".into(),
            ));
        }
        let mut decoded = vec![None; requests.len()];
        let mut fallback_indices = Vec::new();
        // Decode and charge every successful pipeline reply first. A later
        // fallback must see those bytes even when it appears after a bound
        // reply in the same pipeline.
        for (index, value) in replies.enumerate() {
            let reply = command::decode::<Vec<String>>(value).map_err(CatalogError::from)?;
            if reply.first().map(String::as_str) == Some("bound") {
                fallback_indices.push(index);
                continue;
            }
            let Some(values) = parse_bounded_values(reply)? else {
                return Ok(None);
            };
            let (value, bytes) = decode_observed_value(requests[index].redis_type, values)?;
            add_total_bytes(&mut total_bytes, bytes, limits)?;
            decoded[index] = Some(value);
        }
        for index in fallback_indices {
            let request = &requests[index];
            // Rebuild the full request from the bytes consumed so far: a
            // prior successful result or fallback must reduce this
            // collection's own type/per-collection bound as well.
            let fallback = read_request(
                request.key,
                request.redis_type,
                request.ttl_ms,
                prefix,
                total_bytes,
                limits,
                0,
            )?;
            let Some(values) = read_bounded_reply(
                connection,
                fallback.script,
                fallback.key,
                &fallback.arguments,
            )
            .await?
            else {
                return Ok(None);
            };
            let (value, bytes) = decode_observed_value(request.redis_type, values)?;
            add_total_bytes(&mut total_bytes, bytes, limits)?;
            decoded[index] = Some(value);
        }
        for (request, value) in requests.into_iter().zip(decoded) {
            let value = value.ok_or_else(|| {
                CatalogError::Serialization("recovery namespace value pipeline shape".into())
            })?;
            observed.push(ObservedRedisKey {
                key: request.key.to_owned(),
                redis_type: observed_type(request.redis_type)?,
                ttl_ms: request.ttl_ms,
                value,
            });
        }
    }
    Ok(Some(observed))
}

fn charge_namespace_key_bytes(
    metadata: &[(String, String, i64)],
    limits: SnapshotLimits,
) -> Result<usize, CatalogError> {
    let mut total_bytes = 0_usize;
    for (key, _, _) in metadata {
        add_total_bytes(&mut total_bytes, key.len(), limits)?;
    }
    Ok(total_bytes)
}

fn pipeline_batch_limit(total_bytes: usize, batch_len: usize, limits: SnapshotLimits) -> usize {
    if batch_len == 0 {
        return 0;
    }
    let remaining = remaining_value_bytes(total_bytes, limits);
    (MAX_PIPELINE_REPLY_BYTES / batch_len).min(remaining / batch_len)
}

struct ReadRequest<'a> {
    key: &'a str,
    redis_type: &'a str,
    ttl_ms: i64,
    script: &'static str,
    arguments: Vec<i64>,
    batch_arguments: Vec<i64>,
}

fn read_request<'a>(
    key: &'a str,
    redis_type: &'a str,
    ttl_ms: i64,
    prefix: &str,
    total_bytes: usize,
    limits: SnapshotLimits,
    batch_limit: usize,
) -> Result<ReadRequest<'a>, CatalogError> {
    let remaining = remaining_value_bytes(total_bytes, limits);
    let (script, arguments, bytes_index) = match redis_type {
        "hash" => (
            SCRIPT_READ_COLLECTION_BOUNDED,
            vec![
                MAX_RECOVERY_HASH_FIELDS as i64,
                remaining as i64,
                limits.max_value_bytes as i64,
                2,
            ],
            1,
        ),
        "set" => (
            SCRIPT_READ_COLLECTION_BOUNDED,
            vec![
                limits.max_set_members as i64,
                limits.set_bytes_for(prefix, key).min(remaining) as i64,
                limits.max_value_bytes as i64,
                1,
            ],
            1,
        ),
        "string" => (
            SCRIPT_READ_STRING_BOUNDED,
            vec![remaining as i64, limits.max_value_bytes as i64],
            0,
        ),
        "zset" => (
            SCRIPT_READ_ZSET_BOUNDED,
            vec![
                MAX_RECOVERY_ZSET_MEMBERS as i64,
                remaining as i64,
                limits.max_value_bytes as i64,
            ],
            1,
        ),
        _ => {
            return Err(CatalogError::Serialization(
                "recovery namespace Redis type".into(),
            ));
        }
    };
    let mut batch_arguments = arguments.clone();
    batch_arguments[bytes_index] = batch_arguments[bytes_index].min(batch_limit as i64);
    Ok(ReadRequest {
        key,
        redis_type,
        ttl_ms,
        script,
        arguments,
        batch_arguments,
    })
}

fn append_read_command(
    pipeline: &mut command::Pipeline,
    request: &ReadRequest<'_>,
    arguments: &[i64],
) {
    pipeline
        .cmd("EVAL")
        .arg(request.script)
        .arg(1_i64)
        .arg(request.key);
    for argument in arguments {
        pipeline.arg(*argument);
    }
}

fn parse_bounded_values(values: Vec<String>) -> Result<Option<Vec<String>>, CatalogError> {
    match values.first().map(String::as_str) {
        Some("missing") => Ok(None),
        Some("bound") => Err(CatalogError::Conflict("recovery value bound")),
        Some("invalid") => Err(CatalogError::Serialization(
            "recovery bounded reply shape".into(),
        )),
        Some("ok") => Ok(Some(values.into_iter().skip(1).collect())),
        _ => Err(CatalogError::Serialization(
            "recovery bounded reply marker".into(),
        )),
    }
}

fn decode_observed_value(
    redis_type: &str,
    values: Vec<String>,
) -> Result<(ObservedRedisValue, usize), CatalogError> {
    let bytes = reply_bytes(&values)?;
    match redis_type {
        "hash" | "zset" => {
            if !values.len().is_multiple_of(2) {
                return Err(CatalogError::Serialization(
                    "recovery paired reply shape".into(),
                ));
            }
            let mut fields = Vec::with_capacity(values.len() / 2);
            let mut values = values.into_iter();
            while let (Some(key), Some(value)) = (values.next(), values.next()) {
                fields.push((key, value));
            }
            fields.sort_unstable();
            let result = if redis_type == "hash" {
                ObservedRedisValue::Hash(fields)
            } else {
                ObservedRedisValue::Zset(fields)
            };
            Ok((result, bytes))
        }
        "set" => {
            let mut members = values;
            members.sort();
            members.dedup();
            Ok((ObservedRedisValue::Set(members), bytes))
        }
        "string" => {
            let [value]: [String; 1] = values
                .try_into()
                .map_err(|_| CatalogError::Serialization("recovery string reply shape".into()))?;
            Ok((ObservedRedisValue::String(value), bytes))
        }
        _ => Err(CatalogError::Serialization(
            "recovery namespace Redis type".into(),
        )),
    }
}

fn observed_type(redis_type: &str) -> Result<ObservedRedisType, CatalogError> {
    match redis_type {
        "hash" => Ok(ObservedRedisType::Hash),
        "set" => Ok(ObservedRedisType::Set),
        "string" => Ok(ObservedRedisType::String),
        "zset" => Ok(ObservedRedisType::Zset),
        _ => Err(CatalogError::Serialization(
            "recovery namespace Redis type".into(),
        )),
    }
}

async fn read_bounded_reply(
    connection: &mut RecoveryConnection,
    script: &str,
    key: &str,
    arguments: &[i64],
) -> Result<Option<Vec<String>>, CatalogError> {
    let mut command = command::command("EVAL");
    command.arg(script).arg(1_i64).arg(key);
    for argument in arguments {
        command.arg(*argument);
    }
    let reply: Vec<String> = query_command(connection, command).await?;
    if reply.is_empty() {
        return Err(CatalogError::Serialization(
            "recovery bounded reply shape".into(),
        ));
    }
    parse_bounded_values(reply)
}

fn reply_bytes(values: &[String]) -> Result<usize, CatalogError> {
    values.iter().try_fold(0_usize, |total, value| {
        total
            .checked_add(value.len())
            .ok_or(CatalogError::Conflict("recovery namespace value bound"))
    })
}

fn add_total_bytes(
    total: &mut usize,
    amount: usize,
    limits: SnapshotLimits,
) -> Result<(), CatalogError> {
    *total = total
        .checked_add(amount)
        .ok_or(CatalogError::Conflict("recovery namespace value bound"))?;
    if *total > limits.max_total_bytes {
        return Err(CatalogError::Conflict("recovery namespace value bound"));
    }
    Ok(())
}

fn remaining_value_bytes(total: usize, limits: SnapshotLimits) -> usize {
    limits.max_total_bytes.saturating_sub(total)
}

async fn read_catalog_generation(
    catalog: &RedisCatalog,
    connection: &mut RecoveryConnection,
) -> Result<String, CatalogError> {
    let mut command = command::command("GET");
    command.arg(catalog.catalog_generation_key());
    let value: Option<String> = query_command(connection, command).await?;
    let Some(value) = value else {
        return Ok("0".into());
    };
    if value.len() > MAX_RECOVERY_SNAPSHOT_VALUE_BYTES {
        return Err(CatalogError::Conflict("recovery generation bound"));
    }
    let generation = value
        .parse::<u64>()
        .map_err(|_| CatalogError::Serialization("recovery generation encoding".into()))?;
    Ok(generation.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
    async fn later_successes_reduce_earlier_fallback_budgets_before_redis_sends_them() {
        let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").unwrap();
        let mut connection = super::super::recovery::open_test_connection(&url)
            .await
            .unwrap();
        let prefix = format!("tunnel-catalog:test-budget-{}:", uuid::Uuid::new_v4());
        let mut metadata = Vec::new();
        let mut expected = Vec::new();
        for (name, width) in [("a", 33), ("b", 33), ("c", 30)] {
            let key = format!("{prefix}{name}");
            let value = name.repeat(width);
            let mut write = command::command("SADD");
            write.arg(&key).arg(&value);
            query_command::<i64>(&mut connection, write).await.unwrap();
            expected.push(ObservedRedisKey::set(&key, -1, vec![value]));
            metadata.push((key, "set".to_owned(), -1));
        }
        let mut limits = super::super::recovery_schema::FLEET_SNAPSHOT_LIMITS;
        limits.max_total_bytes = charge_namespace_key_bytes(&metadata, limits).unwrap() + 96;
        // Only C fits its 32-byte pipeline share. Both fallbacks should
        // succeed in place without changing observation order.
        let observed = read_observed_values(&mut connection, &metadata, &prefix, limits)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(observed, expected);
        limits.max_total_bytes -= 1;
        // B must be rejected by Lua before sending the 33 bytes. Failing
        // later in the client's total-byte check would be a different error.
        let result = read_observed_values(&mut connection, &metadata, &prefix, limits).await;
        let mut delete = command::command("DEL");
        for (key, _, _) in &metadata {
            delete.arg(key);
        }
        query_command::<i64>(&mut connection, delete).await.unwrap();
        assert!(matches!(
            result,
            Err(CatalogError::Conflict("recovery value bound"))
        ));
    }

    #[test]
    fn recovery_value_budget_charges_keys_and_rebuilds_fallback_bounds() {
        const PREFIX: &str = "tunnel-catalog:test-budget:";
        let limits = |max_total_bytes| SnapshotLimits {
            max_keys: 16,
            max_set_members: 32,
            max_value_bytes: 256,
            max_total_bytes,
            max_canonical_bytes: max_total_bytes,
            max_set_bytes: 40,
            max_root_device_set_bytes: 40,
        };
        let exact = limits(99);
        let one_byte_short = limits(98);
        let metadata = vec![
            ("a".to_owned(), "set".to_owned(), -1),
            ("b".to_owned(), "set".to_owned(), -1),
            ("c".to_owned(), "set".to_owned(), -1),
        ];
        let key_bytes = charge_namespace_key_bytes(&metadata, exact).unwrap();
        assert_eq!(key_bytes, 3);
        assert_eq!(pipeline_batch_limit(key_bytes, metadata.len(), exact), 32);
        assert_eq!(
            pipeline_batch_limit(key_bytes, metadata.len(), one_byte_short),
            31
        );

        // The first and third values are larger than the pipeline slice and
        // therefore use fallback reads. The middle value fits the pipeline.
        let pipeline_limit = pipeline_batch_limit(key_bytes, metadata.len(), exact);
        let first = read_request("a", "set", -1, PREFIX, key_bytes, exact, pipeline_limit).unwrap();
        assert_eq!(first.arguments[1], 40, "per-set cap applies to fallback");
        assert_eq!(first.batch_arguments[1], 32);

        let mut total = key_bytes;
        add_total_bytes(&mut total, 33, exact).unwrap();
        let middle = read_request("b", "set", -1, PREFIX, total, exact, pipeline_limit).unwrap();
        assert_eq!(middle.arguments[1], 40);
        assert_eq!(middle.batch_arguments[1], 32);
        add_total_bytes(&mut total, 30, exact).unwrap();

        let third = read_request("c", "set", -1, PREFIX, total, exact, pipeline_limit).unwrap();
        assert_eq!(total, 66, "key, fallback, and pipelined bytes are charged");
        assert_eq!(
            third.arguments[1], 33,
            "prior results reduce fallback budget"
        );
        assert_eq!(third.batch_arguments[1], 32);
        add_total_bytes(&mut total, 33, exact).unwrap();
        assert_eq!(total, exact.max_total_bytes);

        let short_pipeline_limit = pipeline_batch_limit(key_bytes, metadata.len(), one_byte_short);
        let mut short_total = key_bytes;
        add_total_bytes(&mut short_total, 33, one_byte_short).unwrap();
        add_total_bytes(&mut short_total, 30, one_byte_short).unwrap();
        let short_third = read_request(
            "c",
            "set",
            -1,
            PREFIX,
            short_total,
            one_byte_short,
            short_pipeline_limit,
        )
        .unwrap();
        assert_eq!(short_third.arguments[1], 32);
        assert!(add_total_bytes(&mut short_total, 33, one_byte_short).is_err());
    }

    #[tokio::test]
    #[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
    async fn recovery_collection_pages_share_one_exact_reply_budget() {
        let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").unwrap();
        let mut connection = super::super::recovery::open_test_connection(&url)
            .await
            .unwrap();
        let prefix = format!("tunnel-catalog:test-paged-{}:", uuid::Uuid::new_v4());
        for (kind, name, width) in [("hash", "HSET", 2), ("set", "SADD", 1), ("zset", "ZADD", 2)] {
            let key = format!("{prefix}{kind}");
            let mut write = command::command(name);
            write.arg(&key);
            let mut expected = Vec::new();
            // Enough entries to cross both the scan hint and compact encodings.
            for i in 0..1_025 {
                let member = format!("key-{i:04}");
                let other = i.to_string();
                if kind == "zset" {
                    write.arg(&other);
                }
                write.arg(&member);
                if kind == "hash" {
                    write.arg(&other);
                }
                expected.push(member);
                if width == 2 {
                    expected.push(other);
                }
            }
            assert_eq!(
                query_command::<i64>(&mut connection, write).await.unwrap(),
                1_025
            );
            let total = reply_bytes(&expected).unwrap();
            let request = read_request(
                &key,
                kind,
                -1,
                &prefix,
                0,
                super::super::recovery_schema::FLEET_SNAPSHOT_LIMITS,
                total - 1,
            )
            .unwrap();
            assert!(
                matches!(
                    read_bounded_reply(
                        &mut connection,
                        request.script,
                        &key,
                        &request.batch_arguments
                    )
                    .await,
                    Err(CatalogError::Conflict("recovery value bound"))
                ),
                "cumulative budget for {kind}"
            );
            let mut exact = request.arguments;
            exact[1] = total as i64;
            let actual = read_bounded_reply(&mut connection, request.script, &key, &exact)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(actual.len(), expected.len());
            assert_eq!(
                decode_observed_value(kind, actual).unwrap(),
                decode_observed_value(kind, expected).unwrap()
            );
            exact[2] = 7;
            assert!(
                matches!(
                    read_bounded_reply(&mut connection, request.script, &key, &exact).await,
                    Err(CatalogError::Conflict("recovery value bound"))
                ),
                "individual value budget for {kind}"
            );
            let mut delete = command::command("DEL");
            delete.arg(key);
            query_command::<i64>(&mut connection, delete).await.unwrap();
        }
    }
}
