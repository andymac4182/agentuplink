//! Offline rebuild of the derived exit-node-group index.
//!
//! This module is intentionally not part of the serving path. The operator
//! must stop catalog writers and owner-bearing relays before invoking the
//! rebuild. The readiness marker is absent while this method runs, so a
//! partial rebuild remains invisible to legacy readers.
use super::command;

use serde_json::Value;
use uuid::Uuid;

use super::{CatalogError, LUA_DECIMAL_HELPERS, RedisCatalog, bound_run_id};

const PAGE_SIZE: usize = 256;
// SCAN and SSCAN may return extra entries from the last hash bucket.
const SCAN_HINT: usize = PAGE_SIZE / 2;
const DEVICE_BATCH_SIZE: usize = 128;
const SMALL_SERVICE_SET_LIMIT: usize = 64;
const MAX_REBUILD_ITEMS: usize = 250_000;
// Keep namespace key pages aligned with the fleet recovery scanner's key
// bound and keep every UUID index page bounded by its canonical member size.
const RECOVERY_MAX_KEY_BYTES: usize = super::recovery_schema::MAX_RECOVERY_SNAPSHOT_VALUE_BYTES;
const RECOVERY_SCAN_BATCH_BYTES: usize = 4 * 1024 * 1024;
const CANONICAL_UUID_BYTES: usize = 36;
const UUID_SCAN_BATCH_BYTES: usize = PAGE_SIZE * CANONICAL_UUID_BYTES;

#[derive(Default)]
struct RebuildBudget {
    scanned_items: usize,
}

impl RebuildBudget {
    fn add(&mut self, count: usize, message: &'static str) -> Result<(), CatalogError> {
        self.scanned_items = self
            .scanned_items
            // Charge empty SCAN pages too: other namespaces may dominate
            // the Redis database even when this one is small.
            .checked_add(count.max(1))
            .ok_or(CatalogError::RevisionOverflow)?;
        if self.scanned_items > MAX_REBUILD_ITEMS {
            return Err(CatalogError::Conflict(message));
        }
        Ok(())
    }

    fn add_scaled(
        &mut self,
        count: usize,
        multiplier: usize,
        message: &'static str,
    ) -> Result<(), CatalogError> {
        let total = count
            .checked_mul(multiplier)
            .ok_or(CatalogError::RevisionOverflow)?;
        self.add(total, message)
    }
}

/// Bounded SSCAN page. Redis COUNT is only a hint, so the script checks the
/// returned page before handing it to Rust.
const SCRIPT_SCAN_SET_PAGE: &str = r#"
local result = redis.call('SSCAN', KEYS[1], ARGV[1], 'COUNT', ARGV[3])
local max_items = tonumber(ARGV[2])
local max_item_bytes = tonumber(ARGV[4])
local max_batch_bytes = tonumber(ARGV[5])
if not max_items or not max_item_bytes or not max_batch_bytes
   or #result[2] > max_items then return {'bound'} end
local bytes = 0
local reply = {'ok', result[1]}
for _, value in ipairs(result[2]) do
  if #value == 0 or #value > max_item_bytes then return {'bound'} end
  bytes = bytes + #value
  if bytes > max_batch_bytes then return {'bound'} end
  reply[#reply + 1] = value
end
return reply
"#;

/// Bounded namespace scan used only for the exact derived-index family.
const SCRIPT_SCAN_KEYS_PAGE: &str = r#"
local result = redis.call('SCAN', ARGV[1], 'MATCH', ARGV[2], 'COUNT', ARGV[4])
local max_items = tonumber(ARGV[3])
local max_item_bytes = tonumber(ARGV[5])
local max_batch_bytes = tonumber(ARGV[6])
if not max_items or not max_item_bytes or not max_batch_bytes
   or #result[2] > max_items then return {'bound'} end
local bytes = 0
local reply = {'ok', result[1]}
for _, value in ipairs(result[2]) do
  if #value == 0 or #value > max_item_bytes then return {'bound'} end
  bytes = bytes + #value
  if bytes > max_batch_bytes then return {'bound'} end
  reply[#reply + 1] = value
end
return reply
"#;

/// Capture the metadata fence before an owner scan. The generation is read
/// first because owner claims advance it atomically.
const SCRIPT_CAPTURE_REBUILD_STATE: &str = r#"
if redis.call('GET', KEYS[1]) ~= ARGV[1]
   or redis.call('GET', KEYS[2]) ~= ARGV[2] then return {'authority'} end
if redis.call('GET', KEYS[3]) ~= '1' then return {'unprovisioned'} end
local generation = redis.call('GET', KEYS[4])
if not generation or generation == '' or string.find(generation, '[^0-9]') then
  return {'corrupt'}
end
return {'ok', generation}
"#;

/// Shared guard for every derived-key mutation. The caller supplies the
/// generation captured by the rebuild. The marker must be absent while the
/// derived sets are being changed.
const LUA_REBUILD_GUARD: &str = r#"
local function rebuild_guard(KEYS, ARGV)
  if redis.call('GET', KEYS[1]) ~= ARGV[1]
     or redis.call('GET', KEYS[2]) ~= ARGV[2] then return 'authority' end
  if redis.call('GET', KEYS[3]) ~= '1' then return 'unprovisioned' end
  if redis.call('GET', KEYS[4]) ~= ARGV[3] then return 'generation' end
  if redis.call('EXISTS', KEYS[5]) == 1 then return 'marker' end
  return nil
end
"#;

/// Start the generation-fenced rebuild after the Rust owner scan. The
/// expected generation closes the race between that scan and this mutation.
const SCRIPT_BEGIN_REBUILD: &str = r#"
local active = redis.call('GET', KEYS[1])
local run = redis.call('GET', KEYS[2])
if active ~= ARGV[1] or run ~= ARGV[2] then return {'authority'} end
if redis.call('GET', KEYS[3]) ~= '1' then return {'unprovisioned'} end
if redis.call('GET', KEYS[4]) ~= ARGV[3] then return {'generation'} end
local next_generation = decimal_increment(ARGV[3])
if not next_generation then return {'overflow'} end
redis.call('DEL', KEYS[5])
commit_generation(KEYS[4], next_generation, nil, 'kept')
return {'ok', next_generation}
"#;

/// Delete one bounded page of stale derived keys under the same fence as the
/// deletion. The Rust side validates every key's exact namespace shape first.
const SCRIPT_DELETE_GROUP_PAGE: &str = r#"
local refusal = rebuild_guard(KEYS, ARGV)
if refusal then return {refusal} end
local deleted = 0
for index = 6, #KEYS do
  deleted = deleted + redis.call('DEL', KEYS[index])
end
return {'ok', tostring(deleted)}
"#;

/// Add one bounded page of derived edges under the same fence as SADD. The
/// returned count is the count Redis actually added, so duplicate scan
/// results cannot inflate the reported edge count.
const SCRIPT_ADD_GROUP_PAGE: &str = r#"
local refusal = rebuild_guard(KEYS, ARGV)
if refusal then return {refusal} end
if #ARGV ~= 3 + (#KEYS - 5) then return {'shape'} end
local added = 0
for index = 6, #KEYS do
  added = added + redis.call('SADD', KEYS[index], ARGV[index - 2])
end
return {'ok', tostring(added)}
"#;

/// Finalize only if the complete rebuild still owns the generation. The
/// marker is the sole readiness transition and remains absent otherwise.
const SCRIPT_FINISH_REBUILD: &str = r#"
local refusal = rebuild_guard(KEYS, ARGV)
if refusal then return {refusal} end
redis.call('SET', KEYS[5], ARGV[3])
return {'ok'}
"#;

impl RedisCatalog {
    /// Rebuild the derived exit-node-group to devices index from the
    /// authoritative tenant/device/service indexes.
    ///
    /// This is an explicit offline operation. It never retries a failed
    /// write, and it leaves the readiness marker absent on every definite
    /// failure. If Redis reports an unknown outcome for the start/finalize
    /// fence, the error is returned unchanged so the operator can reconcile
    /// the marker and generation rather than replaying the operation.
    pub async fn rebuild_exit_node_group_index(&self) -> Result<usize, CatalogError> {
        let incarnation = self.configured_incarnation()?.to_owned();
        let observed_generation = self.capture_rebuild_generation(&incarnation).await?;
        let mut budget = RebuildBudget::default();
        self.assert_no_owner_leases(&incarnation, &observed_generation, &mut budget)
            .await?;
        let generation = self
            .begin_rebuild(&incarnation, &observed_generation)
            .await?;
        self.clear_group_index(&incarnation, &generation, &mut budget)
            .await?;

        let mut tenant_cursor = 0_u64;
        let mut edge_count = 0_usize;
        let tenants_key = self.tenants_index();
        loop {
            let (next, tenants) = self.scan_set_page(&tenants_key, tenant_cursor).await?;
            budget.add(tenants.len(), "exit-node group rebuild scan bound")?;
            for tenant in tenants {
                let tenant = parse_canonical_uuid(&tenant, "tenant index")?;
                self.validate_tenant_binding(tenant).await?;
                edge_count = edge_count
                    .checked_add(
                        self.rebuild_tenant(tenant, &incarnation, &generation, &mut budget)
                            .await?,
                    )
                    .ok_or(CatalogError::RevisionOverflow)?;
            }
            if next == 0 {
                break;
            }
            tenant_cursor = next;
        }

        self.validate_source_index_completeness(&incarnation, &generation, &mut budget)
            .await?;
        self.assert_no_owner_leases(&incarnation, &generation, &mut budget)
            .await?;
        self.finish_rebuild(&incarnation, &generation).await?;
        Ok(edge_count)
    }

    async fn capture_rebuild_generation(&self, incarnation: &str) -> Result<String, CatalogError> {
        let reply: Vec<String> = self
            .eval(
                SCRIPT_CAPTURE_REBUILD_STATE,
                &[
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                    self.fixture_seed_guard_key(),
                    self.catalog_generation_key(),
                ],
                &[incarnation.to_owned(), bound_run_id().to_owned()],
            )
            .await?;
        match reply.as_slice() {
            [status, generation] if status == "ok" => Ok(generation.clone()),
            [status] => Err(rebuild_status_error(status)),
            _ => Err(CatalogError::Serialization(
                "invalid exit-node group rebuild state reply".into(),
            )),
        }
    }

    async fn assert_no_owner_leases(
        &self,
        incarnation: &str,
        expected_generation: &str,
        budget: &mut RebuildBudget,
    ) -> Result<(), CatalogError> {
        // Capture the generation before SCAN. Every owner claim advances this
        // fence, so the ending check can reject a claim that races the page
        // walk without trusting the cursor snapshot.
        self.assert_rebuild_generation(incarnation, expected_generation)
            .await?;
        let owner_pattern = format!("{}coord:owner:*", self.prefix);
        let mut cursor = 0_u64;
        loop {
            let (next, owners) = self.scan_key_page(&owner_pattern, cursor).await?;
            budget.add(owners.len(), "exit-node group owner scan bound")?;
            // A SCAN duplicate is harmless here: one owner is enough to
            // refuse the operation, and no owner cardinality is reported.
            if !owners.is_empty() {
                return Err(CatalogError::Conflict(
                    "exit-node group rebuild owner lease",
                ));
            }
            if next == 0 {
                break;
            }
            cursor = next;
        }
        self.assert_rebuild_generation(incarnation, expected_generation)
            .await
    }

    async fn assert_rebuild_generation(
        &self,
        incarnation: &str,
        expected_generation: &str,
    ) -> Result<(), CatalogError> {
        let actual_generation = self.capture_rebuild_generation(incarnation).await?;
        if actual_generation != expected_generation {
            return Err(CatalogError::Conflict(
                "exit-node group rebuild catalog changed",
            ));
        }
        Ok(())
    }

    /// Check the reverse direction of the two source indexes. The normal
    /// rebuild walks index members and validates their hashes; these scans
    /// catch a raw device/service hash that was left out of its index.
    async fn validate_source_index_completeness(
        &self,
        incarnation: &str,
        generation: &str,
        budget: &mut RebuildBudget,
    ) -> Result<(), CatalogError> {
        self.assert_rebuild_generation(incarnation, generation)
            .await?;

        let device_family = format!("{}device:", self.prefix);
        let device_pattern = format!("{device_family}*");
        let mut cursor = 0_u64;
        loop {
            let (next, keys) = self.scan_key_page(&device_pattern, cursor).await?;
            self.validate_device_source_page(&device_family, &keys, budget)
                .await?;
            if next == 0 {
                break;
            }
            cursor = next;
        }

        let service_family = format!("{}service:", self.prefix);
        let service_pattern = format!("{service_family}*");
        cursor = 0;
        loop {
            let (next, keys) = self.scan_key_page(&service_pattern, cursor).await?;
            self.validate_service_source_page(&service_family, &keys, budget)
                .await?;
            if next == 0 {
                break;
            }
            cursor = next;
        }

        self.assert_rebuild_generation(incarnation, generation)
            .await
    }

    async fn validate_device_source_page(
        &self,
        family: &str,
        keys: &[String],
        budget: &mut RebuildBudget,
    ) -> Result<(), CatalogError> {
        budget.add_scaled(keys.len(), 2, "exit-node group device index bound")?;
        let records = keys
            .iter()
            .map(|key| parse_source_key(family, key, 2, "device source key"))
            .collect::<Result<Vec<_>, _>>()?;
        if records.is_empty() {
            return Ok(());
        }

        let mut pipeline = command::pipeline();
        for ids in &records {
            let tenant = ids[0];
            let device = ids[1];
            pipeline
                .cmd("SISMEMBER")
                .arg(self.tenants_index())
                .arg(tenant.to_string());
            pipeline
                .cmd("SISMEMBER")
                .arg(self.devices_index(tenant))
                .arg(device.to_string());
        }
        let replies: Vec<i64> = self.shared.connection.query_pipeline(&pipeline).await?;
        let expected = records
            .len()
            .checked_mul(2)
            .ok_or(CatalogError::RevisionOverflow)?;
        if replies.len() != expected || replies.iter().any(|value| *value != 1) {
            return Err(CatalogError::Serialization(
                "device hash missing source index edge".into(),
            ));
        }
        Ok(())
    }

    async fn validate_service_source_page(
        &self,
        family: &str,
        keys: &[String],
        budget: &mut RebuildBudget,
    ) -> Result<(), CatalogError> {
        budget.add_scaled(keys.len(), 3, "exit-node group service index bound")?;
        let records = keys
            .iter()
            .map(|key| parse_source_key(family, key, 3, "service source key"))
            .collect::<Result<Vec<_>, _>>()?;
        if records.is_empty() {
            return Ok(());
        }

        let mut pipeline = command::pipeline();
        for ids in &records {
            let tenant = ids[0];
            let device = ids[1];
            let service = ids[2];
            pipeline
                .cmd("SISMEMBER")
                .arg(self.tenants_index())
                .arg(tenant.to_string());
            pipeline
                .cmd("SISMEMBER")
                .arg(self.devices_index(tenant))
                .arg(device.to_string());
            pipeline
                .cmd("SISMEMBER")
                .arg(self.services_index(tenant, device))
                .arg(service.to_string());
        }
        let replies: Vec<i64> = self.shared.connection.query_pipeline(&pipeline).await?;
        let expected = records
            .len()
            .checked_mul(3)
            .ok_or(CatalogError::RevisionOverflow)?;
        if replies.len() != expected || replies.iter().any(|value| *value != 1) {
            return Err(CatalogError::Serialization(
                "service hash missing source index edge".into(),
            ));
        }
        Ok(())
    }

    async fn begin_rebuild(
        &self,
        incarnation: &str,
        expected_generation: &str,
    ) -> Result<String, CatalogError> {
        let reply: Vec<String> = self
            .eval_durable_write(
                &format!("{LUA_DECIMAL_HELPERS}{SCRIPT_BEGIN_REBUILD}"),
                &[
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                    self.fixture_seed_guard_key(),
                    self.catalog_generation_key(),
                    self.group_index_marker_key(),
                ],
                &[
                    incarnation.to_owned(),
                    bound_run_id().to_owned(),
                    expected_generation.to_owned(),
                ],
            )
            .await?;
        match reply.as_slice() {
            [status, generation] if status == "ok" => Ok(generation.clone()),
            [status] => Err(rebuild_status_error(status)),
            _ => Err(CatalogError::Serialization(
                "invalid exit-node group rebuild start reply".into(),
            )),
        }
    }

    async fn finish_rebuild(
        &self,
        incarnation: &str,
        generation: &str,
    ) -> Result<(), CatalogError> {
        let reply: Vec<String> = self
            .eval_durable_write(
                &format!("{LUA_REBUILD_GUARD}{SCRIPT_FINISH_REBUILD}"),
                &[
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                    self.fixture_seed_guard_key(),
                    self.catalog_generation_key(),
                    self.group_index_marker_key(),
                ],
                &[
                    incarnation.to_owned(),
                    bound_run_id().to_owned(),
                    generation.to_owned(),
                ],
            )
            .await?;
        match reply.as_slice() {
            [status] if status == "ok" => Ok(()),
            [status] => Err(rebuild_status_error(status)),
            _ => Err(CatalogError::Serialization(
                "invalid exit-node group rebuild finish reply".into(),
            )),
        }
    }

    async fn clear_group_index(
        &self,
        incarnation: &str,
        generation: &str,
        budget: &mut RebuildBudget,
    ) -> Result<(), CatalogError> {
        let family = self.group_index_prefix();
        let pattern = format!("{family}*");
        let mut cursor = 0_u64;
        loop {
            let (next, keys) = self.scan_key_page(&pattern, cursor).await?;
            budget.add(keys.len(), "exit-node group index clear bound")?;
            if !keys.is_empty() {
                for key in &keys {
                    validate_group_index_key(&family, key)?;
                }
                let mut derived_keys = self.rebuild_fence_keys();
                derived_keys.extend(keys);
                let reply: Vec<String> = self
                    .eval_durable_write(
                        &format!("{LUA_REBUILD_GUARD}{SCRIPT_DELETE_GROUP_PAGE}"),
                        &derived_keys,
                        &[
                            incarnation.to_owned(),
                            bound_run_id().to_owned(),
                            generation.to_owned(),
                        ],
                    )
                    .await?;
                match reply.as_slice() {
                    [status, _deleted] if status == "ok" => {}
                    [status] => return Err(rebuild_status_error(status)),
                    _ => {
                        return Err(CatalogError::Serialization(
                            "invalid exit-node group index delete reply".into(),
                        ));
                    }
                }
            }
            if next == 0 {
                break;
            }
            cursor = next;
        }
        Ok(())
    }

    async fn rebuild_tenant(
        &self,
        tenant: Uuid,
        incarnation: &str,
        generation: &str,
        budget: &mut RebuildBudget,
    ) -> Result<usize, CatalogError> {
        let mut cursor = 0_u64;
        let mut edges = 0_usize;
        let devices_key = self.devices_index(tenant);
        loop {
            let (next, devices) = self.scan_set_page(&devices_key, cursor).await?;
            budget.add(devices.len(), "exit-node group rebuild scan bound")?;
            let device_ids = devices
                .iter()
                .map(|device| parse_canonical_uuid(device, "device index"))
                .collect::<Result<Vec<_>, _>>()?;
            self.validate_device_bindings(tenant, &device_ids).await?;
            for batch in device_ids.chunks(DEVICE_BATCH_SIZE) {
                edges = edges
                    .checked_add(
                        self.rebuild_device_batch(tenant, batch, incarnation, generation, budget)
                            .await?,
                    )
                    .ok_or(CatalogError::RevisionOverflow)?;
            }
            if next == 0 {
                break;
            }
            cursor = next;
        }
        Ok(edges)
    }

    async fn rebuild_device_batch(
        &self,
        tenant: Uuid,
        devices: &[Uuid],
        incarnation: &str,
        generation: &str,
        budget: &mut RebuildBudget,
    ) -> Result<usize, CatalogError> {
        let Some(service_sets) = self.read_small_service_sets(tenant, devices).await? else {
            let mut edges = 0_usize;
            for device in devices {
                edges = edges
                    .checked_add(
                        self.rebuild_device(tenant, *device, incarnation, generation, budget)
                            .await?,
                    )
                    .ok_or(CatalogError::RevisionOverflow)?;
            }
            return Ok(edges);
        };

        let mut entries = Vec::new();
        for (device, services) in devices.iter().zip(service_sets) {
            budget.add(services.len(), "exit-node group rebuild scan bound")?;
            for service in services {
                entries.push((*device, parse_canonical_uuid(&service, "service index")?));
            }
        }
        self.index_service_entries(tenant, &entries, incarnation, generation)
            .await
    }

    async fn rebuild_device(
        &self,
        tenant: Uuid,
        device: Uuid,
        incarnation: &str,
        generation: &str,
        budget: &mut RebuildBudget,
    ) -> Result<usize, CatalogError> {
        let service_index = self.services_index(tenant, device);
        let mut cursor = 0_u64;
        let mut edges = 0_usize;
        loop {
            let (next, services) = self.scan_set_page(&service_index, cursor).await?;
            budget.add(services.len(), "exit-node group rebuild scan bound")?;
            let entries = services
                .iter()
                .map(|service| Ok((device, parse_canonical_uuid(service, "service index")?)))
                .collect::<Result<Vec<_>, CatalogError>>()?;
            edges = edges
                .checked_add(
                    self.index_service_entries(tenant, &entries, incarnation, generation)
                        .await?,
                )
                .ok_or(CatalogError::RevisionOverflow)?;
            if next == 0 {
                break;
            }
            cursor = next;
        }
        Ok(edges)
    }

    async fn index_service_entries(
        &self,
        tenant: Uuid,
        entries: &[(Uuid, Uuid)],
        incarnation: &str,
        generation: &str,
    ) -> Result<usize, CatalogError> {
        let mut pending = Vec::with_capacity(PAGE_SIZE);
        let mut added = 0_usize;
        for batch in entries.chunks(PAGE_SIZE) {
            let rows = self.read_service_bindings(tenant, batch).await?;
            for ((device, service), fields) in batch.iter().zip(rows) {
                let capabilities = required_field(&fields, 3, "service capabilities")?;
                let capabilities: Value = serde_json::from_str(capabilities).map_err(|_| {
                    CatalogError::Serialization("invalid service capabilities JSON".into())
                })?;
                if let Some(group) = super::indexed_group_id(&capabilities) {
                    pending.push((
                        self.exit_node_group_key(tenant, *service, group),
                        device.to_string(),
                    ));
                    if pending.len() == PAGE_SIZE {
                        added = added
                            .checked_add(
                                self.write_group_edges(&pending, incarnation, generation)
                                    .await?,
                            )
                            .ok_or(CatalogError::RevisionOverflow)?;
                        pending.clear();
                    }
                }
            }
        }
        if !pending.is_empty() {
            added = added
                .checked_add(
                    self.write_group_edges(&pending, incarnation, generation)
                        .await?,
                )
                .ok_or(CatalogError::RevisionOverflow)?;
        }
        Ok(added)
    }

    async fn write_group_edges(
        &self,
        edges: &[(String, String)],
        incarnation: &str,
        generation: &str,
    ) -> Result<usize, CatalogError> {
        let mut keys = self.rebuild_fence_keys();
        let mut args = vec![
            incarnation.to_owned(),
            bound_run_id().to_owned(),
            generation.to_owned(),
        ];
        for (key, device) in edges {
            keys.push(key.clone());
            args.push(device.clone());
        }
        let reply: Vec<String> = self
            .eval_durable_write(
                &format!("{LUA_REBUILD_GUARD}{SCRIPT_ADD_GROUP_PAGE}"),
                &keys,
                &args,
            )
            .await?;
        match reply.as_slice() {
            [status, added] if status == "ok" => added
                .parse::<usize>()
                .map_err(|_| CatalogError::Serialization("invalid SADD count".into())),
            [status] => Err(rebuild_status_error(status)),
            _ => Err(CatalogError::Serialization(
                "invalid exit-node group index add reply".into(),
            )),
        }
    }

    async fn validate_tenant_binding(&self, tenant: Uuid) -> Result<(), CatalogError> {
        let mut command = command::command("HMGET");
        command.arg(self.tenant_key(tenant)).arg("tenant_id");
        let fields: Vec<Option<String>> = self.shared.connection.query(&command).await?;
        let expected = tenant.to_string();
        if fields.first().and_then(Option::as_deref) != Some(expected.as_str()) {
            return Err(CatalogError::Serialization(
                "tenant index/hash binding mismatch".into(),
            ));
        }
        Ok(())
    }

    async fn validate_device_bindings(
        &self,
        tenant: Uuid,
        devices: &[Uuid],
    ) -> Result<(), CatalogError> {
        if devices.is_empty() {
            return Ok(());
        }
        let mut pipeline = command::pipeline();
        for device in devices {
            pipeline
                .cmd("HMGET")
                .arg(self.device_key(tenant, *device))
                .arg("tenant_id")
                .arg("device_id");
        }
        let rows: Vec<Vec<Option<String>>> =
            self.shared.connection.query_pipeline(&pipeline).await?;
        if rows.len() != devices.len() {
            return Err(CatalogError::Serialization(
                "device binding reply shape".into(),
            ));
        }
        let tenant = tenant.to_string();
        for (device, fields) in devices.iter().zip(rows) {
            let device = device.to_string();
            if fields.first().and_then(Option::as_deref) != Some(tenant.as_str())
                || fields.get(1).and_then(Option::as_deref) != Some(device.as_str())
            {
                return Err(CatalogError::Serialization(
                    "device index/hash binding mismatch".into(),
                ));
            }
        }
        Ok(())
    }

    async fn read_small_service_sets(
        &self,
        tenant: Uuid,
        devices: &[Uuid],
    ) -> Result<Option<Vec<Vec<String>>>, CatalogError> {
        if devices.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let mut counts_pipeline = command::pipeline();
        for device in devices {
            counts_pipeline
                .cmd("SCARD")
                .arg(self.services_index(tenant, *device));
        }
        let counts: Vec<usize> = self
            .shared
            .connection
            .query_pipeline(&counts_pipeline)
            .await?;
        if counts.len() != devices.len() {
            return Err(CatalogError::Serialization(
                "service index count reply shape".into(),
            ));
        }
        if counts.iter().any(|count| *count > SMALL_SERVICE_SET_LIMIT) {
            return Ok(None);
        }

        let mut members_pipeline = command::pipeline();
        for device in devices {
            members_pipeline
                .cmd("SMEMBERS")
                .arg(self.services_index(tenant, *device));
        }
        let members: Vec<Vec<String>> = self
            .shared
            .connection
            .query_pipeline(&members_pipeline)
            .await?;
        if members.len() != devices.len()
            || members
                .iter()
                .any(|services| services.len() > SMALL_SERVICE_SET_LIMIT)
        {
            return Err(CatalogError::Conflict(
                "exit-node group rebuild service page bound",
            ));
        }
        Ok(Some(members))
    }

    async fn read_service_bindings(
        &self,
        tenant: Uuid,
        entries: &[(Uuid, Uuid)],
    ) -> Result<Vec<Vec<Option<String>>>, CatalogError> {
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        let mut pipeline = command::pipeline();
        for (device, service) in entries {
            pipeline
                .cmd("HMGET")
                .arg(self.service_key(tenant, *device, *service))
                .arg("tenant_id")
                .arg("device_id")
                .arg("service_id")
                .arg("capabilities");
        }
        let rows: Vec<Vec<Option<String>>> =
            self.shared.connection.query_pipeline(&pipeline).await?;
        if rows.len() != entries.len() {
            return Err(CatalogError::Serialization(
                "service binding reply shape".into(),
            ));
        }
        let tenant = tenant.to_string();
        for ((device, service), fields) in entries.iter().zip(&rows) {
            let device = device.to_string();
            let service = service.to_string();
            if fields.first().and_then(Option::as_deref) != Some(tenant.as_str())
                || fields.get(1).and_then(Option::as_deref) != Some(device.as_str())
                || fields.get(2).and_then(Option::as_deref) != Some(service.as_str())
            {
                return Err(CatalogError::Serialization(
                    "service index/hash binding mismatch".into(),
                ));
            }
            required_field(fields, 3, "service capabilities")?;
        }
        Ok(rows)
    }

    fn rebuild_fence_keys(&self) -> Vec<String> {
        vec![
            self.active_incarnation_key(),
            self.redis_run_id_key(),
            self.fixture_seed_guard_key(),
            self.catalog_generation_key(),
            self.group_index_marker_key(),
        ]
    }

    async fn scan_set_page(
        &self,
        key: &str,
        cursor: u64,
    ) -> Result<(u64, Vec<String>), CatalogError> {
        let reply: Vec<String> = self
            .eval(
                SCRIPT_SCAN_SET_PAGE,
                &[key.to_owned()],
                &[
                    cursor.to_string(),
                    PAGE_SIZE.to_string(),
                    SCAN_HINT.to_string(),
                    CANONICAL_UUID_BYTES.to_string(),
                    UUID_SCAN_BATCH_BYTES.to_string(),
                ],
            )
            .await?;
        decode_scan_reply(reply, "exit-node group rebuild set scan")
    }

    async fn scan_key_page(
        &self,
        pattern: &str,
        cursor: u64,
    ) -> Result<(u64, Vec<String>), CatalogError> {
        let reply: Vec<String> = self
            .eval(
                SCRIPT_SCAN_KEYS_PAGE,
                &[],
                &[
                    cursor.to_string(),
                    pattern.to_owned(),
                    PAGE_SIZE.to_string(),
                    SCAN_HINT.to_string(),
                    RECOVERY_MAX_KEY_BYTES.to_string(),
                    RECOVERY_SCAN_BATCH_BYTES.to_string(),
                ],
            )
            .await?;
        decode_scan_reply(reply, "exit-node group rebuild key scan")
    }

    fn group_index_marker_key(&self) -> String {
        format!("{}meta:exit_node_group_index", self.prefix)
    }

    fn group_index_prefix(&self) -> String {
        format!("{}idx:exit_node_group:", self.prefix)
    }
}

fn parse_source_key(
    family: &str,
    key: &str,
    components: usize,
    field: &'static str,
) -> Result<Vec<Uuid>, CatalogError> {
    let tail = key
        .strip_prefix(family)
        .ok_or_else(|| CatalogError::Serialization(field.into()))?;
    let parts: Vec<_> = tail.split(':').collect();
    if parts.len() != components {
        return Err(CatalogError::Serialization(field.into()));
    }
    parts
        .into_iter()
        .map(|part| parse_canonical_uuid(part, field))
        .collect()
}

fn parse_canonical_uuid(value: &str, field: &'static str) -> Result<Uuid, CatalogError> {
    let parsed = Uuid::parse_str(value).map_err(|_| CatalogError::Serialization(field.into()))?;
    if parsed.is_nil() || parsed.to_string() != value {
        return Err(CatalogError::Serialization(field.into()));
    }
    Ok(parsed)
}

fn required_field<'a>(
    fields: &'a [Option<String>],
    index: usize,
    field: &'static str,
) -> Result<&'a str, CatalogError> {
    fields
        .get(index)
        .and_then(Option::as_deref)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| CatalogError::Serialization(field.into()))
}

fn validate_group_index_key(family: &str, key: &str) -> Result<(), CatalogError> {
    let tail = key
        .strip_prefix(family)
        .ok_or_else(|| CatalogError::Serialization("exit-node group index key scope".into()))?;
    let parts: Vec<&str> = tail.split(':').collect();
    if parts.len() != 3 {
        return Err(CatalogError::Serialization(
            "exit-node group index key shape".into(),
        ));
    }
    for part in parts {
        parse_canonical_uuid(part, "exit-node group index key UUID")?;
    }
    Ok(())
}

fn decode_scan_reply(
    reply: Vec<String>,
    operation: &'static str,
) -> Result<(u64, Vec<String>), CatalogError> {
    if reply.first().map(String::as_str) == Some("bound") {
        return Err(CatalogError::Conflict(operation));
    }
    if reply.first().map(String::as_str) != Some("ok") || reply.len() < 2 {
        return Err(CatalogError::Serialization(operation.into()));
    }
    let cursor = reply[1]
        .parse::<u64>()
        .map_err(|_| CatalogError::Serialization(operation.into()))?;
    Ok((cursor, reply[2..].to_vec()))
}

fn rebuild_status_error(status: &str) -> CatalogError {
    match status {
        "authority" => CatalogError::Conflict("exit-node group rebuild authority fence"),
        "unprovisioned" => CatalogError::Conflict(super::NAMESPACE_UNPROVISIONED),
        "owner" => CatalogError::Conflict("exit-node group rebuild owner lease"),
        "owner_bound" => CatalogError::Conflict("exit-node group rebuild owner scan bound"),
        "generation" => CatalogError::Conflict("exit-node group rebuild catalog changed"),
        "marker" => CatalogError::Conflict("exit-node group rebuild marker changed"),
        "overflow" => CatalogError::RevisionOverflow,
        "corrupt" => CatalogError::Serialization("corrupt catalog generation".into()),
        _ => CatalogError::Serialization("invalid exit-node group rebuild status".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_rebuild_pages_share_the_generation_and_marker_fence() {
        assert!(LUA_REBUILD_GUARD.contains("KEYS[4]"));
        assert!(LUA_REBUILD_GUARD.contains("ARGV[3]"));
        assert!(LUA_REBUILD_GUARD.contains("KEYS[5]"));
        assert!(SCRIPT_DELETE_GROUP_PAGE.contains("rebuild_guard(KEYS, ARGV)"));
        assert!(SCRIPT_ADD_GROUP_PAGE.contains("rebuild_guard(KEYS, ARGV)"));
        assert!(
            SCRIPT_BEGIN_REBUILD.contains("redis.call('GET', KEYS[4]) ~= ARGV[3]"),
            "a second rebuild must invalidate the stale first begin"
        );
    }

    #[test]
    fn rebuild_requires_exact_provision_marker_and_bounded_scan_items() {
        for source in [
            SCRIPT_CAPTURE_REBUILD_STATE,
            LUA_REBUILD_GUARD,
            SCRIPT_BEGIN_REBUILD,
        ] {
            assert!(source.contains("redis.call('GET', KEYS[3]) ~= '1'"));
        }
        for source in [SCRIPT_SCAN_SET_PAGE, SCRIPT_SCAN_KEYS_PAGE] {
            assert!(source.contains("#value > max_item_bytes"));
            assert!(source.contains("bytes > max_batch_bytes"));
        }
    }

    #[test]
    fn source_key_parser_requires_canonical_non_nil_components() {
        let family = "tunnel-catalog:test:device:";
        let key = format!(
            "{family}11111111-1111-1111-1111-111111111111:abcdefab-cdef-abcd-efab-cdefabcdefab"
        );
        assert_eq!(
            parse_source_key(family, &key, 2, "source").unwrap().len(),
            2
        );
        assert!(parse_source_key(
            family,
            &format!(
                "{family}11111111-1111-1111-1111-111111111111:ABCDEFAB-CDEF-ABCD-EFAB-CDEFABCDEFAB"
            ),
            2,
            "source"
        )
        .is_err());
        assert!(parse_source_key(
            family,
            &format!(
                "{family}00000000-0000-0000-0000-000000000000:abcdefab-cdef-abcd-efab-cdefabcdefab"
            ),
            2,
            "source"
        )
        .is_err());
    }
}
