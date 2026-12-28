//! Lua scripts and cached read-only script descriptors for [`super::RedisCatalog`].

use std::sync::LazyLock;

/// The Redis script identifier and its only valid fallback source. Neither
/// caches a query result. The redis-rs invocation helper would need SCRIPT
/// LOAD permission on a cache miss, so the lane issues the commands itself.
pub(super) struct CachedReadOnlyScript {
    pub(super) source: &'static str,
    pub(super) hash: String,
}

impl CachedReadOnlyScript {
    pub(super) fn new(source: &'static str) -> Self {
        Self {
            source,
            hash: redis::Script::new(source).get_hash().to_owned(),
        }
    }
}

pub(super) static RESOLVE_DEVICE_SCRIPT: LazyLock<CachedReadOnlyScript> =
    LazyLock::new(|| CachedReadOnlyScript::new(SCRIPT_RESOLVE_DEVICE));
pub(super) static RESOLVE_CONSUMER_SCRIPT: LazyLock<CachedReadOnlyScript> =
    LazyLock::new(|| CachedReadOnlyScript::new(SCRIPT_RESOLVE_CONSUMER));
pub(super) static AUTHORIZE_SCRIPT: LazyLock<CachedReadOnlyScript> =
    LazyLock::new(|| CachedReadOnlyScript::new(SCRIPT_AUTHORIZE));
pub(super) static LIST_DEVICES_SCRIPT: LazyLock<CachedReadOnlyScript> =
    LazyLock::new(|| CachedReadOnlyScript::new(SCRIPT_LIST_DEVICES));
pub(super) static CURRENT_OWNER_SCRIPT: LazyLock<CachedReadOnlyScript> =
    LazyLock::new(|| CachedReadOnlyScript::new(SCRIPT_CURRENT_OWNER));

// An exact lookup keeps the full indexed device read and a fresh grant.
// KEYS[1..5] address the grant, KEYS[6] the device service index.
// ARGV[1..12] hold the complete visibility query, ARGV[13..16] the grant
// query and ARGV[17] the selected service. Never query an orphaned grant.
pub(super) static VISIBLE_GRANT_SOURCE: LazyLock<String> = LazyLock::new(|| {
    [
        "local function visible(KEYS, ARGV)\n",
        SCRIPT_LIST_DEVICES,
        "end\nlocal function authorize(KEYS, ARGV)\n",
        SCRIPT_AUTHORIZE,
        r#"
end
local devices = visible({KEYS[3], KEYS[2]}, ARGV)
if devices[1] ~= 'ok' or devices[2] == '0'
   or redis.call('SISMEMBER', KEYS[6], ARGV[17]) == 0 then
  return {devices, {'none'}}
end
return {devices, authorize(KEYS, {ARGV[13], ARGV[14], ARGV[15], ARGV[16]})}
"#,
    ]
    .concat()
});
pub(super) static VISIBLE_GRANT_SCRIPT: LazyLock<CachedReadOnlyScript> =
    LazyLock::new(|| CachedReadOnlyScript::new(&VISIBLE_GRANT_SOURCE));

// Look up presence only for a member that permits this operation. Rust
// independently decodes the grant and validates it before using the owner.
// The membership and grant scripts retain the ordinary clock checks.
pub(super) static AUTHORIZED_OWNER_SOURCE: LazyLock<String> = LazyLock::new(|| {
    [
        "local function authorize(KEYS, ARGV)\n",
        SCRIPT_AUTHORIZE,
        "end\nlocal function owner(KEYS, ARGV)\n",
        SCRIPT_CURRENT_OWNER,
        r#"
end
local grant = authorize(KEYS, ARGV)
if grant[1] ~= 'ok' then return {grant} end
-- Leave malformed permissions to the same typed Rust decoder as an
-- ordinary grant. Presence stays unread until the operation matches.
local ok, permissions = pcall(cjson.decode, grant[3])
if not ok or type(permissions) ~= 'table'
   or type(permissions.operations) ~= 'table' then return {grant} end
for _, operation in ipairs(permissions.operations) do
  if operation == ARGV[7] then
    return {grant, owner({KEYS[6], KEYS[4], KEYS[7], KEYS[8]}, {ARGV[5], ARGV[6]})}
  end
end
return {grant}
"#,
    ]
    .concat()
});
pub(super) static AUTHORIZED_OWNER_SCRIPT: LazyLock<CachedReadOnlyScript> =
    LazyLock::new(|| CachedReadOnlyScript::new(&AUTHORIZED_OWNER_SOURCE));

// The three read-only bodies are also used individually. Give each exactly
// the same KEYS/ARGV layout in the combined script. Returning nested arrays
// keeps denials and authority errors distinguishable from missing records.
pub(super) static DEVICE_CHALLENGE_SOURCE: LazyLock<String> = LazyLock::new(|| {
    [
        "local function authorize(KEYS, ARGV)\n",
        SCRIPT_AUTHORIZE,
        "end\nlocal function owner(KEYS, ARGV)\n",
        SCRIPT_CURRENT_OWNER,
        "end\nlocal function resolve(KEYS, ARGV)\n",
        SCRIPT_RESOLVE_DEVICE,
        r#"
end
local grant = authorize(KEYS, ARGV)
if grant[1] ~= 'ok' then return {grant} end
local claim = owner({KEYS[6], KEYS[4], KEYS[7], KEYS[8]}, {ARGV[5], ARGV[6]})
if claim[1] == 'authority' or ARGV[7] == '' then return {grant, claim, {'none'}} end
local identity = resolve({KEYS[9]}, {ARGV[7], ARGV[1], ARGV[8], ARGV[3], ARGV[4]})
if identity[1] == 'ok' and (identity[2] ~= ARGV[9] or identity[3] ~= ARGV[10] or identity[6] ~= ARGV[7]) then
  identity = {'none'}
end
return {grant, claim, identity}
"#,
    ].concat()
});
pub(super) static DEVICE_CHALLENGE_SCRIPT: LazyLock<CachedReadOnlyScript> =
    LazyLock::new(|| CachedReadOnlyScript::new(&DEVICE_CHALLENGE_SOURCE));

/// The one-shot seed (task rows M6-C21, M6-C35).  `KEYS`: the reservation,
/// the active incarnation, the Redis run binding, the continuity token and the
/// catalog generation.  `ARGV[1]` is the namespace prefix, `ARGV[2]` the scan
/// bound, and the rest the operation list `SeedOperations` builds.  It is
/// appended to the decimal helpers and to `seed_credential` and
/// `upsert_grant`, which wrap `SCRIPT_SEED_CREDENTIAL` and
/// `SCRIPT_UPSERT_GRANT_BODY` unchanged.
///
/// The namespace must hold nothing but the incarnation, run and continuity
/// keys.  Every operation then runs inside `pcall`; the first refusal or
/// Redis error deletes every other key under the prefix -- all written by
/// this script, since the namespace held none of them when it started and no
/// other client runs meanwhile -- and the reservation is never set.
pub(super) const SCRIPT_RESERVE_AND_WRITE_SEED: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 1 then return {'used'} end
local function scan_namespace(visit)
  local cursor = '0'
  local examined = 0
  local limit = tonumber(ARGV[2])
  repeat
    local result = redis.call('SCAN', cursor, 'MATCH', ARGV[1] .. '*', 'COUNT', 256)
    cursor = result[1]
    for _, key in ipairs(result[2]) do
      examined = examined + 1
      if examined > limit then return 'bound' end
      if key ~= KEYS[2] and key ~= KEYS[3] and key ~= KEYS[4] then
        local outcome = visit(key)
        if outcome then return outcome end
      end
    end
  until cursor == '0'
  return nil
end
local occupied = scan_namespace(function(key)
  if key ~= KEYS[1] then return 'occupied' end
  return nil
end)
if occupied then return {occupied} end
local refusal = nil
local ok, err = pcall(function()
  local i = 3
  while i <= #ARGV do
    local kind = ARGV[i]
    local key_count = tonumber(ARGV[i + 1])
    local arg_count = tonumber(ARGV[i + 2])
    i = i + 3
    local keys = {}
    for j = 1, key_count do keys[j] = ARGV[i]; i = i + 1 end
    local args = {}
    for j = 1, arg_count do args[j] = ARGV[i]; i = i + 1 end
    if kind == 'cmd' then
      redis.call(unpack(args))
    elseif kind == 'gen' then
      local next_generation, group_index = advance_generation(KEYS[5])
      if not next_generation then refusal = {'refused', 'generation', 'overflow'}; return end
      commit_generation(KEYS[5], next_generation, group_index)
    elseif kind == 'credential' then
      local reply = seed_credential(keys, args)
      if reply[1] ~= 'ok' then refusal = {'refused', 'credential', reply[1]}; return end
    elseif kind == 'grant' then
      local reply = upsert_grant(keys, args)
      if reply[1] ~= 'ok' then refusal = {'refused', 'grant', reply[1]}; return end
    else
      refusal = {'refused', 'operation', kind}
      return
    end
  end
  -- Publish only after the entire seed (including grants) succeeded.
  redis.call('SET', ARGV[1] .. 'meta:exit_node_group_index', redis.call('GET', KEYS[5]))
end)
if ok and not refusal then
  redis.call('SET', KEYS[1], '1')
  return {'ok'}
end
-- Roll back: every key but the incarnation, run and continuity keys was
-- written by this script.  Bounded by the same scan limit.  A rollback that
-- reaches the bound, or that Redis refuses, has its own reply: keys may
-- remain, so it must never be reported as "nothing was written".  The
-- reservation is not set in either case.
local rolled, rollback = pcall(scan_namespace, function(key)
  redis.call('DEL', key)
  return nil
end)
if not rolled then return {'rollback_failed'} end
if rollback then return {'rollback_bound'} end
if not ok then return {'error'} end
return refusal
"#;

pub(super) const SCRIPT_ENSURE_INCARNATION: &str = r#"
local current = redis.call('GET', KEYS[1])
local current_run = redis.call('GET', KEYS[3])
if not current or not current_run then return {'unbound'} end
if current ~= ARGV[1] then return {'mismatch'} end
if current_run ~= ARGV[2] then return {'run'} end
return {'ok'}
"#;

/// First activation only: refuse an existing incarnation or run binding, then
/// refuse any other key under the prefix, and only then bind both.
pub(super) const SCRIPT_ACTIVATE_FIRST_INCARNATION: &str = r#"
if redis.call('EXISTS', KEYS[1]) == 1 or redis.call('EXISTS', KEYS[2]) == 1 then
  return {'active'}
end
local cursor = '0'
local examined = 0
local limit = tonumber(ARGV[4])
repeat
  local result = redis.call('SCAN', cursor, 'MATCH', ARGV[1] .. '*', 'COUNT', 256)
  cursor = result[1]
  for _, key in ipairs(result[2]) do
    examined = examined + 1
    if examined > limit then return {'bound'} end
    return {'occupied'}
  end
until cursor == '0'
redis.call('SET', KEYS[1], ARGV[2])
redis.call('SET', KEYS[2], ARGV[3])
return {'ok'}
"#;

pub(super) const SCRIPT_ACTIVATE_INCARNATION: &str = r#"
local current = redis.call('GET', KEYS[1])
local current_run = redis.call('GET', KEYS[3])
if current and current == ARGV[2] and current_run == ARGV[3] then return {'ok'} end
if current and current == ARGV[2] and current_run ~= ARGV[3] then return {'mismatch'} end
-- Owner leases are ephemeral keys.  Do not consult durable device hashes:
-- doing so would make old M1 owner fields a second authority.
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
redis.call('SET', KEYS[1], ARGV[2])
redis.call('SET', KEYS[3], ARGV[3])
return {'ok'}
"#;

/// KEYS: incarnation, run, group transition, then (groups only) directory
/// legacy continuity and provisioning guard. ARGV: incarnation, verified run, node limit.
/// The group command only stages the transition. Keeping the old binding
/// also keeps a restarted, unmodified relay out until the authority publishes.
pub(super) const SCRIPT_OPERATOR_REBIND_RUN: &str = r#"
local incarnation = redis.call('GET', KEYS[1])
local run = redis.call('GET', KEYS[2])
if not incarnation or not run then return {'unbound'} end
if incarnation ~= ARGV[1] then return {'incarnation'} end
local proof = redis.call('GET', KEYS[3])
if not ARGV[3] then
  if run == ARGV[2] then return {'current', run} end
  if proof then return {'group'} end
  redis.call('SET', KEYS[2], ARGV[2])
  return {'rebound', run, ARGV[2]}
end
if #run ~= 40 or not run:match('^[a-f0-9]+$') or
   #ARGV[2] ~= 40 or not ARGV[2]:match('^[a-f0-9]+$') or
   (redis.call('GET', KEYS[5]) or ''):match('^group:') then return {'invalid'} end
if proof then
  local previous, target, floor = proof:match('^group:([a-f0-9]+):([a-f0-9]+):(%d+)$')
  if not previous or #previous ~= 40 or #target ~= 40 or previous == target or
     (#floor > 1 and floor:sub(1, 1) == '0') or #floor > 20 or
     (#floor == 20 and floor >= '18446744073709551615') then return {'invalid'} end
  if target ~= run then
    if previous == run and target == ARGV[2] then return {'pending', previous, target} end
    -- A second interruption before a member committed the first transition.
    -- Never suggest a source run the authority may not have approved.
    return {'interrupted'}
  end
end
if run == ARGV[2] then return {'current', run} end
if redis.call('GET', KEYS[6]) ~= '1' then return {'unprovisioned'} end
if redis.call('HLEN', KEYS[4]) > tonumber(ARGV[3]) then return {'invalid'} end
local floor = '0'
local entries = redis.call('HGETALL', KEYS[4])
for i = 2, #entries, 2 do
  local ok, value = pcall(cjson.decode, entries[i])
  if not ok or type(value) ~= 'table' or type(value.version) ~= 'string' then
    return {'invalid'}
  end
  local version = value.version
  if not version:match('^[1-9]%d*$') or #version > 20 or
     (#version == 20 and version >= '18446744073709551615') then return {'invalid'} end
  if #version > #floor or (#version == #floor and version > floor) then floor = version end
end
redis.call('SET', KEYS[3], 'group:' .. run .. ':' .. ARGV[2] .. ':' .. floor)
return {'staged', run, ARGV[2]}
"#;

/// A single relay's continuity token (M6-C65).  KEYS[1] active incarnation,
/// [2] run binding, [3] continuity token; ARGV[1] configured incarnation,
/// [2] the run the connection verified, [3] the new token.
pub(super) const SCRIPT_ADVANCE_CONTINUITY: &str = r#"
local incarnation = redis.call('GET', KEYS[1])
local run = redis.call('GET', KEYS[2])
if not incarnation or not run then return {'unbound'} end
if incarnation ~= ARGV[1] then return {'incarnation'} end
if run ~= ARGV[2] then return {'run'} end
redis.call('SET', KEYS[3], ARGV[3])
return {'ok'}
"#;

pub(super) const SCRIPT_CLEAR_CONTINUITY: &str = r#"
local incarnation = redis.call('GET', KEYS[1])
local run = redis.call('GET', KEYS[2])
if not incarnation or not run then return {'unbound'} end
if incarnation ~= ARGV[1] or run ~= ARGV[2] then return {'run'} end
redis.call('DEL', KEYS[3])
return {'ok'}
"#;

pub(super) const SCRIPT_RESOLVE_DEVICE: &str = r#"
-- A stored date is whole microseconds. Anything else is no date: 'nan' is
-- never over in a comparison, and 'inf' never ends.
local function date(v)
  return v and #v <= 19 and string.find(v, '^%-?%d+$') and tonumber(v) or nil
end
local credential_key = redis.call('GET', KEYS[1])
if not credential_key then return {'none'} end
local credential = redis.call('HMGET', credential_key,
  'credential_id', 'device_id', 'tenant_id', 'active', 'not_before_us',
  'expires_at_us', 'revoked_at_us', 'spki_fingerprint')
local credential_id, device_id, tenant_id = credential[1] or '', credential[2] or '', credential[3] or ''
if credential_id == '' or device_id == '' or tenant_id == '' then return {'none'} end
local device_key = ARGV[3] .. 'device:' .. tenant_id .. ':' .. device_id
local caller_at = tonumber(ARGV[2])
local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000000 + tonumber(clock[2])
if not caller_at or caller_at - now > tonumber(ARGV[4])
   or now - caller_at > tonumber(ARGV[5]) then return {'clock_skew'} end
local at = math.max(caller_at, now)
local translation = math.max(0, now - caller_at)
local device = redis.call('HMGET', device_key,
  'active', 'owner_user_id', 'device_version', 'owner_epoch', 'last_seen_at_us')
local active, device_active = credential[4], device[1]
local not_before, expires = date(credential[5]), date(credential[6])
local revoked_at = credential[7] or ''
if active ~= '1' or device_active ~= '1' or revoked_at ~= '' then return {'none'} end
if not not_before or not expires or expires <= at then return {'none'} end
-- M6-C32 review: a credential that is not valid *yet* is not an unknown or
-- refused identity.  A relay clock a few seconds behind the issuer's reaches
-- it, and it heals by itself, so it must not share 'none' with a revoked,
-- expired or unknown credential, which a device is told never to retry.
if not_before > at then return {'not_yet_valid'} end
return {
  'ok', tenant_id, device_id, device[2] or '', credential_id,
  credential[8] or '', string.format('%.0f', not_before - translation),
  string.format('%.0f', expires - translation), revoked_at,
  device_active, active, device[3] or '',
  redis.call('GET', ARGV[3] .. 'coord:epoch:' .. tenant_id .. ':' .. device_id) or device[4] or '',
  device[5] or ''
}
"#;

pub(super) const SCRIPT_RESOLVE_CONSUMER: &str = r#"
local function h(key, field)
  return redis.call('HGET', key, field) or ''
end
local user = h(KEYS[1], 'user_id')
if user == '' then return {'none'} end
local requested = ARGV[2]
local function valid(tenant)
  local membership = ARGV[1] .. 'membership:' .. tenant .. ':' .. user
  local tenant_key = ARGV[1] .. 'tenant:' .. tenant
  if h(membership, 'active') == '1' and h(tenant_key, 'active') == '1' then return true end
  return false
end
if requested ~= '' then
  if valid(requested) then return {'ok', requested, user} end
  return {'none'}
end
local matches = {}
for _, tenant in ipairs(redis.call('SMEMBERS', ARGV[1] .. 'idx:user_tenants:' .. user)) do
  if valid(tenant) then table.insert(matches, tenant) end
end
if #matches == 0 then return {'none'} end
if #matches > 1 then return {'conflict'} end
return {'ok', matches[1], user}
"#;

pub(super) const SCRIPT_AUTHORIZE: &str = r#"
-- A stored date is whole microseconds. Anything else is no date: 'nan' is
-- never over in a comparison, and 'inf' never ends.
local function date(v)
  return v and #v <= 19 and string.find(v, '^%-?%d+$') and tonumber(v) or nil
end
for i = 2, 5 do
  if redis.call('HGET', KEYS[i], 'active') ~= '1' then return {'none'} end
end
local grant = redis.call('HMGET', KEYS[1],
  'active', 'expires_at_us', 'revision', 'permissions', 'constraints')
if grant[1] ~= '1' then return {'none'} end
local at = tonumber(ARGV[1])
local start = tonumber(ARGV[2])
local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000000 + tonumber(clock[2])
if not at or at - now > tonumber(ARGV[3])
   or now - at > tonumber(ARGV[4]) then return {'clock_skew'} end
local effective_at = math.max(at, now)
local expiry_string = grant[2] or ''
local expiry
if expiry_string ~= '' then
  expiry = date(expiry_string)
  if not expiry or expiry <= effective_at then return {'none'} end
end
local valid = start + 5000000
if expiry then
  -- Convert an authority-clock expiry to the caller's wall-clock frame. A
  -- Redis clock ahead of the caller must never extend the returned deadline.
  local translation = math.max(0, now - at)
  valid = math.min(valid, expiry - translation)
end
if valid <= at then return {'none'} end
return {'ok', grant[3] or '', grant[4] or '', grant[5] or '', string.format('%.0f', valid)}
"#;

pub(super) const SCRIPT_LIST_DEVICES: &str = r#"
-- A stored date is whole microseconds. Anything else is no date: 'nan' is
-- never over in a comparison, and 'inf' never ends.
local function date(v)
  return v and #v <= 19 and string.find(v, '^%-?%d+$') and tonumber(v) or nil
end
local function h(key, field)
  return redis.call('HGET', key, field) or ''
end
if h(KEYS[1], 'active') ~= '1' or h(KEYS[2], 'active') ~= '1' then return {'none'} end
local prefix = ARGV[1]
local tenant = ARGV[2]
local principal = ARGV[3]
local requested_service = ARGV[4]
local requested_owner = ARGV[5]
local include_inactive = ARGV[6] == '1'
local caller_at = tonumber(ARGV[7])
local requested_device = ARGV[12] or ''
local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000000 + tonumber(clock[2])
if not caller_at or caller_at - now > tonumber(ARGV[10])
   or now - caller_at > tonumber(ARGV[11]) then return {'clock_skew'} end
local at = math.max(caller_at, now)
local max_devices = tonumber(ARGV[8])
local max_services = tonumber(ARGV[9])
local output = {'ok', '0'}
local device_count = 0
local service_total = 0
-- A targeted read must still observe the authoritative index. A leftover
-- hash alone never makes a device or service visible.
local function members(key, requested)
  if requested == '' then return redis.call('SMEMBERS', key) end
  if redis.call('SISMEMBER', key, requested) == 1 then return {requested} end
  return {}
end
local devices_key = prefix .. 'idx:devices:' .. tenant
local candidates
-- KEYS[3] is an optional tenant/service/group reverse set. This script
-- also serves pins and plain listings, which never supply the third key.
-- No partial list can participate in round robin. Check the bound before
-- fetching a group, even when a malformed index contains unrelated UUIDs.
if KEYS[3] and requested_device == '' and requested_service ~= '' then
  local marker = redis.call('GET', prefix .. 'meta:exit_node_group_index')
  if marker and marker == redis.call('GET', prefix .. 'meta:catalog_generation') then
    if redis.call('SCARD', KEYS[3]) > max_devices then return {'bound'} end
    candidates = {}
    for _, id in ipairs(redis.call('SMEMBERS', KEYS[3])) do
      if redis.call('SISMEMBER', devices_key, id) == 1 then candidates[#candidates + 1] = id end
    end
  elseif redis.call('SCARD', devices_key) > max_devices then
    -- A legacy namespace must be indexed before serving fleet traffic.
    -- A wrong or absent group must not trigger an unbounded tenant scan.
    return {'index_required'}
  end
end
if not candidates then candidates = members(devices_key, requested_device) end
for _, device_id in ipairs(candidates) do
  local device_key = prefix .. 'device:' .. tenant .. ':' .. device_id
  local device_values = redis.call('HMGET', device_key, 'active', 'owner_user_id', 'display_name', 'last_seen_at_us')
  local device_active = device_values[1] or ''
  local owner = device_values[2] or ''
  if (include_inactive or device_active == '1') and (requested_owner == '' or requested_owner == owner) then
    local services = {}
    local max_revision = '0'
    local service_index = prefix .. 'idx:services:' .. tenant .. ':' .. device_id
    for _, service_id in ipairs(members(service_index, requested_service)) do
      local grant_key = prefix .. 'grant:' .. tenant .. ':' .. principal .. ':' .. device_id .. ':' .. service_id
      local grant = redis.call('HMGET', grant_key, 'active', 'expires_at_us', 'revision')
      local expiry = grant[2] or ''
      if grant[1] == '1' and (expiry == '' or (date(expiry) and date(expiry) > at)) then
        local service_key = prefix .. 'service:' .. tenant .. ':' .. device_id .. ':' .. service_id
        local service = redis.call('HMGET', service_key, 'active', 'service_type', 'display_name', 'capabilities', 'version')
        if include_inactive or service[1] == '1' then
          service_total = service_total + 1
          if service_total > max_services then return {'bound'} end
          local revision = grant[3] or ''
          if #revision > #max_revision or (#revision == #max_revision and revision > max_revision) then max_revision = revision end
          table.insert(services, {service_id, service[2] or '', service[3] or '', service[4] or '', service[5] or '', service[1] or ''})
        end
      end
    end
    if #services > 0 then
      device_count = device_count + 1
      if device_count > max_devices then return {'bound'} end
      output[#output + 1] = tenant
      output[#output + 1] = device_id
      output[#output + 1] = owner
      output[#output + 1] = device_values[3] or ''
      output[#output + 1] = device_active
      output[#output + 1] = device_values[4] or ''
      output[#output + 1] = max_revision
      output[#output + 1] = tostring(#services)
      for _, service in ipairs(services) do
        for _, value in ipairs(service) do output[#output + 1] = value end
      end
    end
  end
end
output[2] = tostring(device_count)
return output
"#;

pub(super) const LUA_DECIMAL_HELPERS: &str = r#"
local MAX_U64 = '18446744073709551615'
local function normalize_decimal(value)
  if not value or value == '' then return '0' end
  if string.find(value, '[^0-9]') then return nil end
  value = string.gsub(value, '^0+', '')
  if value == '' then return '0' end
  return value
end
local function decimal_compare(a, b)
  a = normalize_decimal(a)
  b = normalize_decimal(b)
  if not a or not b then return nil end
  if #a < #b then return -1 end
  if #a > #b then return 1 end
  if a < b then return -1 end
  if a > b then return 1 end
  return 0
end
local function decimal_increment(value)
  value = normalize_decimal(value)
  if not value or decimal_compare(value, MAX_U64) >= 0 then return nil end
  local chars = {}
  local carry = 1
  for index = #value, 1, -1 do
    local digit = string.byte(value, index) - 48 + carry
    if digit >= 10 then digit = digit - 10; carry = 1 else carry = 0 end
    chars[index] = string.char(48 + digit)
  end
  if carry == 1 then table.insert(chars, 1, '1') end
  return table.concat(chars)
end

-- A pre-index writer advances the catalog generation alone. Once a
-- generation was skipped, subsequent writers must never promote an
-- incomplete index. A fenced rebuild or a fresh seed can make it current.
local function advance_generation(key, current)
  current = current or redis.call('GET', key)
  local next_generation = decimal_increment(current)
  if not current then return next_generation, nil end
  local index = string.sub(key, 1, -1 - #'meta:catalog_generation') .. 'meta:exit_node_group_index'
  if redis.call('GET', index) ~= current then return next_generation, nil end
  return next_generation, index
end
-- What the advance to `generation` did to the devices that were known before
-- it (device_changes.rs): 'kept' leaves all as they were, and '<tenant>:<id>'
-- is the one it changed.  An advance that is not noted counts as a change of
-- any of them, which is also what is left when noting it fails.
local function note_devices(key, generation, devices)
  local at = string.sub(key, 1, -1 - #'meta:catalog_generation') .. 'coord:device_changes'
  local ttl = 600000
  pcall(function()
    if devices == 'kept' then
      redis.call('INCR', at .. ':kept')
    elseif #generation <= 15 then
      local number = string.format('%.0f',
        tonumber(generation) - tonumber(redis.call('GET', at .. ':kept') or '0'))
      redis.call('ZADD', at, number, number .. ':' .. devices)
      redis.call('ZREMRANGEBYRANK', at, 0, -4097)
      redis.call('PEXPIRE', at, ttl)
    end
    redis.call('PEXPIRE', at .. ':kept', ttl)
  end)
end
-- `devices`: see note_devices.  Nothing is noted for a caller that omits it.
local function commit_generation(key, generation, index, devices)
  redis.call('SET', key, generation)
  if index then redis.call('SET', index, generation) end
  if devices then note_devices(key, generation, devices) end
end
"#;

pub(super) const SCRIPT_UPSERT_GRANT_BODY: &str = r#"
local function h(key, field)
  return redis.call('HGET', key, field) or ''
end
local at = tonumber(ARGV[1])
if h(KEYS[2], 'active') ~= '1' or h(KEYS[3], 'active') ~= '1'
   or h(KEYS[4], 'active') == '' or h(KEYS[5], 'active') ~= '1' then return {'none'} end
if ARGV[4] ~= '' and (not tonumber(ARGV[4]) or tonumber(ARGV[4]) <= at) then return {'expired'} end
local old = h(KEYS[1], 'revision')
local revision = '1'
if old ~= '' then
  revision = decimal_increment(old)
  if not revision then return {'overflow'} end
end
local next_generation, group_index = advance_generation(KEYS[7])
if not next_generation then return {'overflow'} end
redis.call('HSET', KEYS[1], 'tenant_id', h(KEYS[3], 'tenant_id'), 'principal_id', h(KEYS[2], 'user_id'), 'device_id', h(KEYS[4], 'device_id'), 'service_id', h(KEYS[5], 'service_id'), 'revision', revision, 'permissions', ARGV[2], 'constraints', ARGV[3], 'expires_at_us', ARGV[4], 'active', ARGV[5], 'revoked_at_us', '')
redis.call('SADD', KEYS[6], KEYS[1])
commit_generation(KEYS[7], next_generation, group_index, 'kept')
return {'ok', revision}
"#;

pub(super) const SCRIPT_REVOKE_GRANT_BODY: &str = r#"
local revision = redis.call('HGET', KEYS[1], 'revision')
if not revision then return {'none'} end
local next_revision = decimal_increment(revision)
if not next_revision then return {'overflow'} end
local next_generation, group_index = advance_generation(KEYS[2])
if not next_generation then return {'overflow'} end
redis.call('HSET', KEYS[1], 'revision', next_revision, 'active', '0', 'revoked_at_us', ARGV[1])
commit_generation(KEYS[2], next_generation, group_index, 'kept')
return {'ok', next_revision}
"#;

/// KEYS[1] device, [2] its credentials, [3] its grants, [4] owner, [5] owner
/// epoch, [6] generation, [7] its public address, [8] the tenant's addresses.
/// ARGV[1] namespace prefix, [2] tenant, [3] device, [4] now, [5] what the
/// keys of the tenant's address names start with.  A device that never joined
/// has version 0.
pub(super) const SCRIPT_REVOKE_DEVICE_BODY: &str = r#"
local function h(key, field)
  return redis.call('HGET', key, field) or ''
end
local address_name = h(KEYS[7], 'name')
local function end_address()
  if address_name == '' then return end
  redis.call('DEL', KEYS[7], ARGV[5] .. address_name)
  redis.call('SREM', KEYS[8], ARGV[3])
end
if h(KEYS[1], 'device_id') == '' then
  if address_name == '' then return {'none'} end
  local next_generation, group_index = advance_generation(KEYS[6])
  if not next_generation then return {'overflow'} end
  end_address()
  commit_generation(KEYS[6], next_generation, group_index, ARGV[2] .. ':' .. ARGV[3])
  return {'ok', '0'}
end
local device_version = decimal_increment(h(KEYS[1], 'device_version'))
local owner_epoch = decimal_increment(redis.call('GET', KEYS[5]) or h(KEYS[1], 'owner_epoch'))
local next_generation, group_index = advance_generation(KEYS[6])
if not device_version or not owner_epoch or not next_generation then return {'overflow'} end
local grants = redis.call('SMEMBERS', KEYS[3])
local next_revisions = {}
for _, grant_key in ipairs(grants) do
  local next_revision = decimal_increment(h(grant_key, 'revision'))
  if not next_revision then return {'overflow'} end
  next_revisions[grant_key] = next_revision
end
redis.call('HSET', KEYS[1], 'active', '0', 'device_version', device_version)
redis.call('SET', KEYS[5], owner_epoch)
commit_generation(KEYS[6], next_generation, group_index, ARGV[2] .. ':' .. ARGV[3])
redis.call('DEL', KEYS[4])
for _, credential_id in ipairs(redis.call('SMEMBERS', KEYS[2])) do
  local credential_key = ARGV[1] .. 'credential:' .. ARGV[2] .. ':' .. ARGV[3] .. ':' .. credential_id
  redis.call('HSET', credential_key, 'active', '0', 'revoked_at_us', ARGV[4])
end
for _, grant_key in ipairs(grants) do
  redis.call('HSET', grant_key, 'revision', next_revisions[grant_key], 'active', '0', 'revoked_at_us', ARGV[4])
end
end_address()
return {'ok', device_version}
"#;

pub(super) const SCRIPT_REVOKE_CREDENTIAL_BODY: &str = r#"
local active = redis.call('HGET', KEYS[2], 'active')
if active ~= '1' then return {'none'} end
local revision = redis.call('HGET', KEYS[1], 'device_version') or '0'
local next_revision = decimal_increment(revision)
if not next_revision then return {'overflow'} end
local next_generation, group_index = advance_generation(KEYS[3])
if not next_generation then return {'overflow'} end
redis.call('HSET', KEYS[2], 'active', '0', 'revoked_at_us', ARGV[1])
redis.call('HSET', KEYS[1], 'device_version', next_revision)
commit_generation(KEYS[3], next_generation, group_index, ARGV[2])
return {'ok', next_revision}
"#;

pub(super) const SCRIPT_CLAIM_OWNER_BODY: &str = r#"
local function h(key, field)
  return redis.call('HGET', key, field) or ''
end
if redis.call('GET', KEYS[4]) ~= ARGV[1] then return {'incarnation'} end
if redis.call('GET', KEYS[5]) ~= ARGV[2] then return {'authority'} end
-- Task row M6-C40: a boot whose node fence names another boot writes no
-- owner record.  An absent fence refuses nothing.
local fence = redis.call('GET', KEYS[7])
if fence and fence ~= ARGV[4] then return {'fenced'} end
if h(KEYS[3], 'device_id') == '' or h(KEYS[3], 'active') ~= '1' then return {'none'} end
local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000000 + tonumber(clock[2])
local lease = tonumber(ARGV[6])
if not lease or lease <= now then return {'stale'} end
local expiry = tonumber(h(KEYS[1], 'lease_expires_at_us'))
if expiry and expiry > now then
  if h(KEYS[1], 'deployment_incarnation') == ARGV[1]
     and h(KEYS[1], 'node_id') == ARGV[3]
     and h(KEYS[1], 'boot_id') == ARGV[4]
     and h(KEYS[1], 'session_id') == ARGV[5] then
    local selected = math.max(expiry, lease)
    redis.call('HSET', KEYS[1], 'lease_expires_at_us', string.format('%.0f', selected))
    redis.call('PEXPIREAT', KEYS[1], math.floor(selected / 1000))
    redis.call('HSET', KEYS[3], 'last_seen_at_us', string.format('%.0f', now))
    return {'ok', h(KEYS[1], 'owner_epoch'), string.format('%.0f', selected)}
  end
  -- Task row M6-C40: a live record is taken over only when it was written
  -- by an earlier boot of the claimant's own node in this incarnation and
  -- the node fence names the claimant.  That earlier boot is refused every
  -- owner write from the fence swap on, in this same authority.  Every
  -- other live record -- another node's, another incarnation's, this boot's
  -- own, or any record while the fence is absent or names a third boot --
  -- keeps the answer it always had.
  if not (fence == ARGV[4]
          and h(KEYS[1], 'deployment_incarnation') == ARGV[1]
          and h(KEYS[1], 'node_id') == ARGV[3]
          and h(KEYS[1], 'boot_id') ~= ARGV[4]) then
    return {'busy'}
  end
end
local epoch = redis.call('GET', KEYS[2])
if not epoch then epoch = h(KEYS[3], 'owner_epoch') end
if not epoch or epoch == '' then return {'missing_epoch'} end
epoch = decimal_increment(epoch)
local next_generation, group_index = advance_generation(KEYS[6])
if not epoch or not next_generation then return {'overflow'} end
redis.call('SET', KEYS[2], epoch)
redis.call('HSET', KEYS[1],
  'tenant_id', h(KEYS[3], 'tenant_id'), 'device_id', h(KEYS[3], 'device_id'),
  'deployment_incarnation', ARGV[1], 'node_id', ARGV[3], 'boot_id', ARGV[4],
  'session_id', ARGV[5], 'owner_epoch', epoch, 'lease_expires_at_us', ARGV[6])
redis.call('PEXPIREAT', KEYS[1], math.floor(lease / 1000))
commit_generation(KEYS[6], next_generation, group_index, 'kept')
-- Task row M6-C63: an admitted owner is a device seen now.  Written in the
-- same script as the claim, on the Redis clock, and only on success.
redis.call('HSET', KEYS[3], 'last_seen_at_us', string.format('%.0f', now))
return {'ok', epoch, ARGV[6]}
"#;

pub(super) const SCRIPT_RELEASE_OWNER: &str = r#"
-- A stored date is whole microseconds. Anything else is no date: 'nan' is
-- never over in a comparison, and 'inf' never ends.
local function date(v)
  return v and #v <= 19 and string.find(v, '^%-?%d+$') and tonumber(v) or nil
end
local function h(key, field)
  return redis.call('HGET', key, field) or ''
end
if redis.call('GET', KEYS[2]) ~= ARGV[1] then return {'incarnation'} end
if redis.call('GET', KEYS[3]) ~= ARGV[2] then return {'authority'} end
-- Task row M6-C40: a fenced boot writes no owner record, a release included;
-- its successor takes the record over instead.
local fence = redis.call('GET', KEYS[4])
if fence and fence ~= ARGV[5] then return {'fenced'} end
-- An owner past its lease is absent to every other script, but the key's
-- millisecond PEXPIREAT outlives the microsecond lease by up to a millisecond.
-- Refuse a release there too, so an expired owner can never act (M7-C114).
local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000000 + tonumber(clock[2])
local expiry = date(h(KEYS[1], 'lease_expires_at_us'))
if not expiry or expiry <= now then return {'stale'} end
if h(KEYS[1], 'owner_epoch') ~= ARGV[3]
   or h(KEYS[1], 'deployment_incarnation') ~= ARGV[1]
   or h(KEYS[1], 'node_id') ~= ARGV[4]
   or h(KEYS[1], 'boot_id') ~= ARGV[5]
   or h(KEYS[1], 'session_id') ~= ARGV[6] then return {'stale'} end
redis.call('DEL', KEYS[1])
return {'ok'}
"#;

/// The startup node-fence swap (task row M6-C40): unconditional, so the last
/// process of a node to start holds the fence.  Always written with a TTL.
pub(super) const SCRIPT_ESTABLISH_NODE_FENCE: &str = r#"
if redis.call('GET', KEYS[2]) ~= ARGV[1] then return {'incarnation'} end
if redis.call('GET', KEYS[3]) ~= ARGV[2] then return {'authority'} end
redis.call('SET', KEYS[1], ARGV[3], 'PX', ARGV[4])
return {'ok'}
"#;

/// Node-fence refresh (task row M6-C40): extends the caller's own fence,
/// takes an absent one, and never replaces another boot's.  The read and
/// the write are one script, so of several boots that find the fence absent
/// exactly one holds it afterwards and the others read `fenced`.
pub(super) const SCRIPT_REFRESH_NODE_FENCE: &str = r#"
if redis.call('GET', KEYS[2]) ~= ARGV[1] then return {'incarnation'} end
if redis.call('GET', KEYS[3]) ~= ARGV[2] then return {'authority'} end
local fence = redis.call('GET', KEYS[1])
if fence and fence ~= ARGV[3] then return {'fenced'} end
redis.call('SET', KEYS[1], ARGV[3], 'PX', ARGV[4])
return {'held'}
"#;

/// Relay liveness beacon write (task row E1-14).  The value is the writer's
/// boot identifier; the key always carries a TTL.
pub(super) const SCRIPT_REFRESH_RELAY_BEACON: &str = r#"
if redis.call('GET', KEYS[2]) ~= ARGV[1] then return {'incarnation'} end
if redis.call('GET', KEYS[3]) ~= ARGV[2] then return {'authority'} end
-- M6-C40: a fenced boot is not the node's process any more.  Its beacon
-- would keep the node looking alive after its successor stopped, and would
-- delete its successor's departure marker.
local fence = redis.call('GET', KEYS[5])
if fence and fence ~= ARGV[3] then return {'fenced'} end
-- E1-33: a boot that announced its departure never resurrects its beacon;
-- any other boot of the node is a restart and clears the stale marker.
local departed = redis.call('GET', KEYS[4])
if departed == ARGV[3] then return {'departed'} end
if departed then redis.call('DEL', KEYS[4]) end
redis.call('SET', KEYS[1], ARGV[3], 'PX', ARGV[4])
return {'ok'}
"#;

/// Graceful departure (task row E1-33): the marker is written with a TTL and
/// this exact boot's beacon is deleted in the same step.
pub(super) const SCRIPT_PUBLISH_RELAY_DEPARTURE: &str = r#"
if redis.call('GET', KEYS[2]) ~= ARGV[1] then return {'incarnation'} end
if redis.call('GET', KEYS[3]) ~= ARGV[2] then return {'authority'} end
-- M6-C40: a fenced boot announces nothing for a node a newer process runs.
local fence = redis.call('GET', KEYS[5])
if fence and fence ~= ARGV[3] then return {'fenced'} end
redis.call('SET', KEYS[4], ARGV[3], 'PX', ARGV[4])
if redis.call('GET', KEYS[1]) == ARGV[3] then redis.call('DEL', KEYS[1]) end
return {'ok'}
"#;

pub(super) const SCRIPT_CLEAR_RELAY_DEPARTURE: &str = r#"
if redis.call('GET', KEYS[2]) ~= ARGV[1] then return {'incarnation'} end
if redis.call('GET', KEYS[3]) ~= ARGV[2] then return {'authority'} end
if redis.call('DEL', KEYS[1]) == 1 then return {'ok'} end
return {'none'}
"#;

pub(super) const SCRIPT_READ_RELAY_PRESENCE: &str = r#"
if redis.call('GET', KEYS[2]) ~= ARGV[1] then return {'incarnation'} end
if redis.call('GET', KEYS[3]) ~= ARGV[2] then return {'authority'} end
return {'ok', redis.call('GET', KEYS[1]) or '', redis.call('GET', KEYS[4]) or ''}
"#;

pub(super) const SCRIPT_READ_RELAY_BEACON: &str = r#"
if redis.call('GET', KEYS[2]) ~= ARGV[1] then return {'incarnation'} end
if redis.call('GET', KEYS[3]) ~= ARGV[2] then return {'authority'} end
local boot = redis.call('GET', KEYS[1])
if not boot then return {'absent'} end
return {'present', boot}
"#;

/// Node-fence read (task row M6-C40): writes nothing.
pub(super) const SCRIPT_READ_NODE_FENCE: &str = r#"
if redis.call('GET', KEYS[2]) ~= ARGV[1] then return {'incarnation'} end
if redis.call('GET', KEYS[3]) ~= ARGV[2] then return {'authority'} end
local fence = redis.call('GET', KEYS[1])
if fence and fence ~= ARGV[3] then return {'fenced'} end
return {'held'}
"#;

/// Node-fence release (task row M6-C40): deletes only the caller's own
/// fence, so a successor's is never removed.
pub(super) const SCRIPT_CLEAR_NODE_FENCE: &str = r#"
if redis.call('GET', KEYS[2]) ~= ARGV[1] then return {'incarnation'} end
if redis.call('GET', KEYS[3]) ~= ARGV[2] then return {'authority'} end
if redis.call('GET', KEYS[1]) ~= ARGV[3] then return {'stale'} end
redis.call('DEL', KEYS[1])
return {'ok'}
"#;

pub(super) const SCRIPT_CLEAR_RELAY_BEACON: &str = r#"
if redis.call('GET', KEYS[2]) ~= ARGV[1] then return {'incarnation'} end
if redis.call('GET', KEYS[3]) ~= ARGV[2] then return {'authority'} end
if redis.call('GET', KEYS[1]) ~= ARGV[3] then return {'stale'} end
redis.call('DEL', KEYS[1])
return {'ok'}
"#;

pub(super) const SCRIPT_CURRENT_OWNER: &str = r#"
-- A stored date is whole microseconds. Anything else is no date: 'nan' is
-- never over in a comparison, and 'inf' never ends.
local function date(v)
  return v and #v <= 19 and string.find(v, '^%-?%d+$') and tonumber(v) or nil
end
if redis.call('GET', KEYS[3]) ~= ARGV[1] then return {'incarnation'} end
if redis.call('GET', KEYS[4]) ~= ARGV[2] then return {'authority'} end
if redis.call('HGET', KEYS[2], 'active') ~= '1' then return {'none'} end
local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000000 + tonumber(clock[2])
local owner = redis.call('HMGET', KEYS[1],
  'node_id', 'boot_id', 'session_id', 'owner_epoch', 'lease_expires_at_us')
local expiry = date(owner[5])
if not expiry or expiry <= now then return {'none'} end
return {'ok', owner[1] or '', owner[2] or '', owner[3] or '', owner[4] or '', owner[5]}
"#;

pub(super) const SCRIPT_ISSUE_ATTACHMENT_TICKET: &str = r#"
-- A stored date is whole microseconds. Anything else is no date: 'nan' is
-- never over in a comparison, and 'inf' never ends.
local function date(v)
  return v and #v <= 19 and string.find(v, '^%-?%d+$') and tonumber(v) or nil
end
local function h(key, field)
  return redis.call('HGET', key, field) or ''
end
if redis.call('GET', KEYS[6]) ~= ARGV[1] then return {'incarnation'} end
if redis.call('GET', KEYS[7]) ~= ARGV[2] then return {'authority'} end
if h(KEYS[4], 'active') ~= '1' then return {'stale'} end
local clock = redis.call('TIME')
local now_us = tonumber(clock[1]) * 1000000 + tonumber(clock[2])
local expiry = tonumber(ARGV[14])
local lease = date(h(KEYS[1], 'lease_expires_at_us'))
if not expiry or expiry <= now_us or not lease or lease <= now_us then return {'stale'} end
local credential_key = redis.call('GET', KEYS[5])
if not credential_key or h(credential_key, 'active') ~= '1'
   or h(credential_key, 'tenant_id') ~= ARGV[12]
   or h(credential_key, 'device_id') ~= ARGV[13]
   or h(credential_key, 'revoked_at_us') ~= '' then return {'stale'} end
local not_before = date(h(credential_key, 'not_before_us'))
local credential_expiry = date(h(credential_key, 'expires_at_us'))
if not not_before or not credential_expiry or not_before > now_us or credential_expiry <= now_us then return {'stale'} end
if h(KEYS[1], 'owner_epoch') ~= ARGV[3]
   or h(KEYS[1], 'deployment_incarnation') ~= ARGV[1]
   or h(KEYS[1], 'node_id') ~= ARGV[4]
   or h(KEYS[1], 'boot_id') ~= ARGV[5]
   or h(KEYS[1], 'session_id') ~= ARGV[6] then return {'stale'} end
if redis.call('EXISTS', KEYS[2]) == 1 then return {'collision'} end
local now_ms = math.floor(now_us / 1000)
redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', now_ms)
if redis.call('ZCARD', KEYS[3]) >= tonumber(ARGV[16]) then return {'bound'} end
redis.call('HSET', KEYS[2],
  'tenant_id', ARGV[12], 'device_id', ARGV[13], 'spki_fingerprint', ARGV[7],
  'deployment_incarnation', ARGV[1], 'node_id', ARGV[4], 'boot_id', ARGV[5],
  'session_id', ARGV[6], 'owner_epoch', ARGV[3], 'generation', ARGV[8],
  'connection_id', ARGV[9], 'purpose', ARGV[10], 'binding_digest', ARGV[11],
  'expires_at_us', ARGV[14], 'spent', '0')
redis.call('PEXPIREAT', KEYS[2], math.floor(expiry / 1000))
redis.call('ZADD', KEYS[3], math.floor(expiry / 1000), ARGV[15])
redis.call('PEXPIREAT', KEYS[3], math.floor(expiry / 1000))
return {'ok'}
"#;

pub(super) const SCRIPT_CONSUME_ATTACHMENT_TICKET: &str = r#"
-- A stored date is whole microseconds. Anything else is no date: 'nan' is
-- never over in a comparison, and 'inf' never ends.
local function date(v)
  return v and #v <= 19 and string.find(v, '^%-?%d+$') and tonumber(v) or nil
end
local function h(key, field)
  return redis.call('HGET', key, field) or ''
end
if redis.call('GET', KEYS[6]) ~= ARGV[1] then return {'incarnation'} end
if redis.call('GET', KEYS[7]) ~= ARGV[2] then return {'authority'} end
if redis.call('EXISTS', KEYS[1]) == 0 then return {'missing'} end
if h(KEYS[1], 'spent') == '1' then return {'spent'} end
local clock = redis.call('TIME')
local now_us = tonumber(clock[1]) * 1000000 + tonumber(clock[2])
local expiry = date(h(KEYS[1], 'expires_at_us'))
if not expiry or expiry <= now_us then return {'expired'} end
if h(KEYS[4], 'active') ~= '1' then return {'stale'} end
local lease = date(h(KEYS[3], 'lease_expires_at_us'))
if not lease or lease <= now_us then return {'stale'} end
local credential_key = redis.call('GET', KEYS[5])
if not credential_key or h(credential_key, 'active') ~= '1'
   or h(credential_key, 'tenant_id') ~= ARGV[12]
   or h(credential_key, 'device_id') ~= ARGV[13]
   or h(credential_key, 'revoked_at_us') ~= '' then return {'stale'} end
local not_before = date(h(credential_key, 'not_before_us'))
local credential_expiry = date(h(credential_key, 'expires_at_us'))
if not not_before or not credential_expiry or not_before > now_us or credential_expiry <= now_us then return {'stale'} end
if h(KEYS[3], 'owner_epoch') ~= ARGV[3]
   or h(KEYS[3], 'deployment_incarnation') ~= ARGV[1]
   or h(KEYS[3], 'node_id') ~= ARGV[4]
   or h(KEYS[3], 'boot_id') ~= ARGV[5]
   or h(KEYS[3], 'session_id') ~= ARGV[6] then return {'stale'} end
if h(KEYS[1], 'tenant_id') ~= ARGV[12]
   or h(KEYS[1], 'device_id') ~= ARGV[13]
   or h(KEYS[1], 'spki_fingerprint') ~= ARGV[7]
   or h(KEYS[1], 'deployment_incarnation') ~= ARGV[1]
   or h(KEYS[1], 'node_id') ~= ARGV[4]
   or h(KEYS[1], 'boot_id') ~= ARGV[5]
   or h(KEYS[1], 'session_id') ~= ARGV[6]
   or h(KEYS[1], 'owner_epoch') ~= ARGV[3]
   or h(KEYS[1], 'generation') ~= ARGV[8]
   or h(KEYS[1], 'connection_id') ~= ARGV[9]
   or h(KEYS[1], 'purpose') ~= ARGV[10]
   or h(KEYS[1], 'binding_digest') ~= ARGV[11] then return {'mismatch'} end
redis.call('HSET', KEYS[1], 'spent', '1')
redis.call('PEXPIREAT', KEYS[1], math.floor(expiry / 1000))
redis.call('ZREM', KEYS[2], ARGV[14])
return {
  'ok', h(KEYS[1], 'tenant_id'), h(KEYS[1], 'device_id'), h(KEYS[1], 'spki_fingerprint'),
  h(KEYS[1], 'deployment_incarnation'), h(KEYS[1], 'node_id'), h(KEYS[1], 'boot_id'),
  h(KEYS[1], 'session_id'), h(KEYS[1], 'owner_epoch'), h(KEYS[1], 'generation'),
  h(KEYS[1], 'connection_id'), h(KEYS[1], 'purpose'), h(KEYS[1], 'binding_digest'),
  h(KEYS[1], 'expires_at_us')
}
"#;

pub(super) const SCRIPT_PUBLISH_MEMBERSHIP_DIRECTORY: &str = r#"
local current = redis.call('HGET', KEYS[1], ARGV[1])
if current then
  local ok, decoded = pcall(cjson.decode, current)
  if not ok or type(decoded) ~= 'table' or not decoded.version then return {'invalid'} end
  local ordering = decimal_compare(tostring(decoded.version), ARGV[2])
  if not ordering then return {'invalid'} end
  if ordering > 0 then return {'stale'} end
  if ordering == 0 then
    if current == ARGV[3] then
      redis.call('EXPIRE', KEYS[1], tonumber(ARGV[5]))
      return {'ok'}
    end
    return {'conflict'}
  end
else
  local max_records = tonumber(ARGV[4])
  if not max_records or redis.call('HLEN', KEYS[1]) >= max_records then return {'bound'} end
end
redis.call('HSET', KEYS[1], ARGV[1], ARGV[3])
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[5]))
return {'ok'}
"#;

pub(super) const SCRIPT_READ_MEMBERSHIP_DIRECTORY: &str = r#"
local max_records = tonumber(ARGV[1])
local count = redis.call('HLEN', KEYS[1])
if not max_records or count > max_records then return {'too_many'} end
local entries = redis.call('HGETALL', KEYS[1])
local result = {'ok'}
for _, value in ipairs(entries) do result[#result + 1] = value end
return result
"#;

/// Shared head of every day-2 addition script (M6-C31).  KEYS[1] is the
/// provisioning reservation, KEYS[2] and KEYS[3] the incarnation and Redis run
/// bindings, KEYS[4] the catalog generation; ARGV[1] and ARGV[2] the
/// configured incarnation and the connection's Redis run id.  Nothing here
/// writes; `next_generation` is the value the body sets last.
pub(super) const LUA_DAY2_PRECONDITIONS: &str = r#"
local function h(key, field)
  return redis.call('HGET', key, field) or ''
end
if redis.call('EXISTS', KEYS[1]) ~= 1 then return {'unprovisioned'} end
if redis.call('GET', KEYS[2]) ~= ARGV[1] or redis.call('GET', KEYS[3]) ~= ARGV[2] then
  return {'incarnation'}
end
local next_generation, group_index = advance_generation(KEYS[4])
if not next_generation then return {'overflow'} end
"#;

/// `KEYS[13]` tenants index, `ARGV[10]` the tenant's display name, and the rest
/// as [`SCRIPT_ADD_USER_BODY`].  Runs before it, whose refusals it repeats: nothing
/// may be refused once the tenant is written.
pub(super) const SCRIPT_ADD_TENANT_BODY: &str = r#"
if redis.call('EXISTS', KEYS[5]) == 1 then return {'tenant_exists'} end
if redis.call('EXISTS', KEYS[6]) == 1 then return {'user_exists'} end
if redis.call('EXISTS', KEYS[7]) == 1 then return {'identity_exists'} end
if redis.call('EXISTS', KEYS[8]) == 1 then return {'membership_exists'} end
redis.call('HSET', KEYS[5], 'tenant_id', ARGV[3], 'display_name', ARGV[10], 'active', '1')
redis.call('SADD', KEYS[13], ARGV[3])
"#;

/// KEYS[5] tenant, [6] user, [7] identity, [8] membership, [9] users index,
/// [10] identities index, [11] tenant memberships index, [12] user tenants
/// index.  ARGV[3] tenant, [4] user, [5] display name, [6] issuer,
/// [7] subject, [8] role, [9] identity key.
pub(super) const SCRIPT_ADD_USER_BODY: &str = r#"
if h(KEYS[5], 'active') ~= '1' then return {'tenant'} end
if redis.call('EXISTS', KEYS[6]) == 1 then return {'user_exists'} end
if redis.call('EXISTS', KEYS[7]) == 1 then return {'identity_exists'} end
if redis.call('EXISTS', KEYS[8]) == 1 then return {'membership_exists'} end
redis.call('HSET', KEYS[6], 'user_id', ARGV[4], 'display_name', ARGV[5])
redis.call('SADD', KEYS[9], ARGV[4])
redis.call('HSET', KEYS[7], 'issuer', ARGV[6], 'subject', ARGV[7], 'user_id', ARGV[4])
redis.call('SADD', KEYS[10], ARGV[9])
redis.call('HSET', KEYS[8], 'tenant_id', ARGV[3], 'user_id', ARGV[4], 'role', ARGV[8], 'active', '1')
redis.call('SADD', KEYS[11], ARGV[4])
redis.call('SADD', KEYS[12], ARGV[3])
commit_generation(KEYS[4], next_generation, group_index, 'kept')
return {'ok'}
"#;

/// KEYS[5] tenant, [6] owner membership, [7] device, [8] tenant devices
/// index, [9] owner epoch, [10] credential, [11] fingerprint index,
/// [12] device credentials index.  ARGV[3] tenant, [4] device, [5] owner,
/// [6] display name, [7] credential id, [8] SPKI pin, [9] serial,
/// [10] not_before_us, [11] expires_at_us, [12] credential key.
pub(super) const SCRIPT_ADD_DEVICE_BODY: &str = r#"
if h(KEYS[5], 'active') ~= '1' then return {'tenant'} end
if h(KEYS[6], 'active') ~= '1' then return {'owner'} end
if redis.call('EXISTS', KEYS[7]) == 1 then return {'device_exists'} end
if redis.call('EXISTS', KEYS[11]) == 1 then return {'fingerprint_exists'} end
if redis.call('EXISTS', KEYS[10]) == 1 then return {'credential_exists'} end
redis.call('HSET', KEYS[7], 'tenant_id', ARGV[3], 'device_id', ARGV[4], 'owner_user_id', ARGV[5], 'display_name', ARGV[6], 'active', '1', 'last_seen_at_us', '', 'device_version', '1')
redis.call('SETNX', KEYS[9], '0')
redis.call('SADD', KEYS[8], ARGV[4])
redis.call('HSET', KEYS[10], 'tenant_id', ARGV[3], 'device_id', ARGV[4], 'credential_id', ARGV[7], 'spki_fingerprint', ARGV[8], 'serial', ARGV[9], 'not_before_us', ARGV[10], 'expires_at_us', ARGV[11], 'revoked_at_us', '', 'active', '1')
redis.call('SET', KEYS[11], ARGV[12])
redis.call('SADD', KEYS[12], ARGV[7])
commit_generation(KEYS[4], next_generation, group_index, 'kept')
return {'ok'}
"#;

/// Same-device credential renewal.  KEYS[1..4] are the shared day-2
/// provisioning/incarnation/run/generation guards; [5] tenant, [6]
/// owner membership, [7] device, [8] predecessor credential, [9] candidate
/// credential, [10] candidate fingerprint index and [11] device credential
/// index.  ARGV[1] incarnation, [2] Redis run, [3] owner, [4] tenant, [5]
/// device, [6] predecessor id, [7] candidate id, [8] candidate SPKI, [9]
/// serial, [10] candidate not-before, [11] candidate expiry, [12] overlap
/// deadline, [13] namespace prefix and [14] per-device index bound.
pub(super) const SCRIPT_ADD_CREDENTIAL_BODY: &str = r#"
-- A stored date is whole microseconds. Anything else is no date: 'nan' is
-- never over in a comparison, and 'inf' never ends.
local function date(v)
  return v and #v <= 19 and string.find(v, '^%-?%d+$') and tonumber(v) or nil
end
local function h(key, field)
  return redis.call('HGET', key, field) or ''
end
local function valid_fingerprint(value)
  return #value == 64 and string.match(value, '^[0-9a-f]+$') ~= nil
end
local function valid_uuid(value)
  if #value ~= 36
     or string.sub(value, 9, 9) ~= '-'
     or string.sub(value, 14, 14) ~= '-'
     or string.sub(value, 19, 19) ~= '-'
     or string.sub(value, 24, 24) ~= '-' then
    return false
  end
  for index = 1, #value do
    if index ~= 9 and index ~= 14 and index ~= 19 and index ~= 24
       and string.match(string.sub(value, index, index), '^[0-9a-f]$') == nil then
      return false
    end
  end
  return true
end
local function valid_decimal(value)
  return value ~= nil
     and (value == '0' or string.match(value, '^[1-9][0-9]*$') ~= nil)
end
local function inspect_credential(key, tenant, device, credential_id)
  if not valid_uuid(credential_id) then return 'corrupt' end
  if redis.call('EXISTS', key) ~= 1 then return 'absent' end
  if redis.call('HLEN', key) ~= 9 then return 'corrupt' end
  if h(key, 'tenant_id') ~= tenant
     or h(key, 'device_id') ~= device
     or h(key, 'credential_id') ~= credential_id then
    return 'scope'
  end
  local fingerprint = h(key, 'spki_fingerprint')
  local not_before = date(h(key, 'not_before_us'))
  local expires = date(h(key, 'expires_at_us'))
  local revoked = h(key, 'revoked_at_us')
  if not valid_fingerprint(fingerprint)
     or not not_before or not expires or expires <= not_before
     or (revoked ~= '' and not date(revoked))
     or (h(key, 'active') ~= '0' and h(key, 'active') ~= '1') then
    return 'corrupt'
  end
  local fingerprint_key = ARGV[13] .. 'idx:fingerprint:' .. fingerprint
  if redis.call('GET', fingerprint_key) ~= key then return 'corrupt' end
  return 'ok', {fingerprint, not_before, expires, revoked, h(key, 'active')}
end

if redis.call('EXISTS', KEYS[1]) ~= 1 then return {'unprovisioned'} end
if redis.call('GET', KEYS[2]) ~= ARGV[1]
   or redis.call('GET', KEYS[3]) ~= ARGV[2] then
  return {'incarnation'}
end
local generation = redis.call('GET', KEYS[4])
if not valid_decimal(generation) then return {'corrupt'} end
local next_generation, group_index = advance_generation(KEYS[4], generation)
if not next_generation then return {'overflow'} end

if redis.call('HLEN', KEYS[5]) ~= 3
   or h(KEYS[5], 'tenant_id') ~= ARGV[4]
   or h(KEYS[5], 'active') ~= '1' then return {'tenant'} end
if redis.call('HLEN', KEYS[6]) ~= 4
   or h(KEYS[6], 'tenant_id') ~= ARGV[4]
   or h(KEYS[6], 'user_id') ~= ARGV[3]
   or h(KEYS[6], 'active') ~= '1' then return {'membership'} end
if redis.call('HLEN', KEYS[7]) ~= 7
   or h(KEYS[7], 'tenant_id') ~= ARGV[4]
   or h(KEYS[7], 'device_id') ~= ARGV[5]
   or h(KEYS[7], 'owner_user_id') ~= ARGV[3]
   or h(KEYS[7], 'active') ~= '1' then return {'device'} end

local clock = redis.call('TIME')
local seconds = tonumber(clock[1])
local micros = tonumber(clock[2])
if not seconds or not micros or micros < 0 or micros >= 1000000 then
  return {'clock'}
end
local now = seconds * 1000000 + micros
local overlap = tonumber(ARGV[12])
local candidate_not_before = tonumber(ARGV[10])
local candidate_expires = tonumber(ARGV[11])
if not overlap or not candidate_not_before or not candidate_expires
   or overlap <= now
   or overlap > now + 86400000000 then return {'overlap'} end
if candidate_not_before > now or candidate_expires <= now
   or candidate_expires <= candidate_not_before then return {'candidate'} end
if not valid_uuid(ARGV[6]) or not valid_uuid(ARGV[7])
   or ARGV[6] == ARGV[7] or not valid_fingerprint(ARGV[8]) then
  return {'candidate'}
end
if redis.call('EXISTS', KEYS[9]) == 1 then return {'credential_exists'} end
if redis.call('EXISTS', KEYS[10]) == 1 then return {'fingerprint_exists'} end

local predecessor_status, predecessor = inspect_credential(KEYS[8], ARGV[4], ARGV[5], ARGV[6])
if predecessor_status == 'scope' then
  return {'predecessor'}
end
if predecessor_status ~= 'ok' and predecessor_status ~= 'absent' then
  return {'corrupt'}
end
local predecessor_missing = predecessor_status == 'absent'
if not predecessor_missing then
  if predecessor[5] ~= '1' or predecessor[4] ~= ''
     or predecessor[2] > now or predecessor[3] <= now then
    return {'predecessor'}
  end
  if predecessor[1] == ARGV[8] then return {'candidate'} end
  if overlap > predecessor[3] or candidate_expires <= predecessor[3] then
    return {'expiry'}
  end
end

local count = redis.call('SCARD', KEYS[11])
local max_credentials = tonumber(ARGV[14])
if not max_credentials or count >= max_credentials then return {'bound'} end
local previous_seen = false
local sibling_found = false
for _, credential_id in ipairs(redis.call('SMEMBERS', KEYS[11])) do
  local credential_key = ARGV[13] .. 'credential:' .. ARGV[4] .. ':' .. ARGV[5] .. ':' .. credential_id
  local record_status, record = inspect_credential(credential_key, ARGV[4], ARGV[5], credential_id)
  if record_status ~= 'ok' then return {'corrupt'} end
  if credential_id == ARGV[6] then
    previous_seen = true
  elseif record[5] == '1' and record[4] == '' and record[3] > now then
    -- A second usable credential means an overlap is already active (or a
    -- corrupt future credential would become usable during this operation).
    sibling_found = true
  end
end
if predecessor_missing then
  if previous_seen then return {'corrupt'} end
  return {'predecessor'}
end
if not previous_seen then return {'predecessor'} end
if sibling_found then return {'sibling'} end

redis.call('HSET', KEYS[9],
  'tenant_id', ARGV[4], 'device_id', ARGV[5], 'credential_id', ARGV[7],
  'spki_fingerprint', ARGV[8], 'serial', ARGV[9],
  'not_before_us', ARGV[10], 'expires_at_us', ARGV[11],
  'revoked_at_us', '', 'active', '1')
redis.call('SET', KEYS[10], KEYS[9])
redis.call('SADD', KEYS[11], ARGV[7])
redis.call('HSET', KEYS[8], 'expires_at_us', ARGV[12])
commit_generation(KEYS[4], next_generation, group_index, ARGV[4] .. ':' .. ARGV[5])
return {'ok'}
"#;

/// KEYS[5] tenant, [6] device, [7] credential, [8] fingerprint index,
/// [9] device credentials index.  ARGV[3] tenant, [4] device,
/// [5] credential, [6] fingerprint, [7] serial, [8] not before, [9] expiry,
/// [10] prefix of the device's credential keys, [11] most credentials.
pub(super) const SCRIPT_REPLACE_DEVICE_KEY_BODY: &str = r#"
if h(KEYS[5], 'active') ~= '1' then return {'tenant'} end
if h(KEYS[6], 'active') ~= '1' then return {'device'} end
local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000000 + tonumber(clock[2])
local known = redis.call('GET', KEYS[8])
if known then
  if string.sub(known, 1, #ARGV[10]) ~= ARGV[10] then return {'fingerprint_exists'} end
  local expires = tonumber(h(known, 'expires_at_us'))
  if h(known, 'active') == '1' and h(known, 'revoked_at_us') == ''
     and expires and expires > now then
    return {'unchanged'}
  end
  return {'superseded'}
end
if redis.call('EXISTS', KEYS[7]) == 1 then return {'credential_exists'} end
local others = redis.call('SMEMBERS', KEYS[9])
if #others >= tonumber(ARGV[11]) then return {'bound'} end
local device_version = decimal_increment(h(KEYS[6], 'device_version'))
if not device_version then return {'overflow'} end
for _, credential_id in ipairs(others) do
  local key = ARGV[10] .. credential_id
  if h(key, 'active') == '1' then
    redis.call('HSET', key, 'active', '0', 'revoked_at_us', string.format('%.0f', now))
  end
end
redis.call('HSET', KEYS[7],
  'tenant_id', ARGV[3], 'device_id', ARGV[4], 'credential_id', ARGV[5],
  'spki_fingerprint', ARGV[6], 'serial', ARGV[7],
  'not_before_us', ARGV[8], 'expires_at_us', ARGV[9],
  'revoked_at_us', '', 'active', '1')
redis.call('SET', KEYS[8], KEYS[7])
redis.call('SADD', KEYS[9], ARGV[5])
redis.call('HSET', KEYS[6], 'device_version', device_version)
commit_generation(KEYS[4], next_generation, group_index, ARGV[3] .. ':' .. ARGV[4])
return {'ok'}
"#;

/// KEYS[5] tenant, [6] device, [7] service, [8] device services index,
/// [9] optional exit group index.
/// ARGV[3] tenant, [4] device, [5] service, [6] type, [7] display name,
/// [8] capabilities JSON.
pub(super) const SCRIPT_ADD_SERVICE_BODY: &str = r#"
if h(KEYS[5], 'active') ~= '1' then return {'tenant'} end
if h(KEYS[6], 'active') ~= '1' then return {'device'} end
if redis.call('EXISTS', KEYS[7]) == 1 then return {'service_exists'} end
-- Redis does not roll back earlier writes when a command fails. Insert
-- the hint first: a stray hint can never expose an unindexed service.
if group_index and KEYS[9] then redis.call('SADD', KEYS[9], ARGV[4]) end
redis.call('HSET', KEYS[7], 'tenant_id', ARGV[3], 'device_id', ARGV[4], 'service_id', ARGV[5], 'service_type', ARGV[6], 'display_name', ARGV[7], 'capabilities', ARGV[8], 'version', '1', 'active', '1')
redis.call('SADD', KEYS[8], ARGV[5])
commit_generation(KEYS[4], next_generation, group_index, 'kept')
return {'ok'}
"#;

/// KEYS[5] tenant, [6] device, [7] service. ARGV[3] the version that was
/// read, [4] capabilities JSON.
pub(super) const SCRIPT_REPLACE_SERVICE_CAPABILITIES_BODY: &str = r#"
if h(KEYS[5], 'active') ~= '1' then return {'tenant'} end
if h(KEYS[6], 'active') ~= '1' then return {'device'} end
if h(KEYS[7], 'active') ~= '1' then return {'none'} end
if decimal_compare(h(KEYS[7], 'version'), ARGV[3]) ~= 0 then return {'changed'} end
local version = decimal_increment(ARGV[3])
if not version then return {'overflow'} end
redis.call('HSET', KEYS[7], 'capabilities', ARGV[4], 'version', version)
commit_generation(KEYS[4], next_generation, group_index, 'kept')
return {'ok', version}
"#;

pub(super) const SCRIPT_SEED_CREDENTIAL: &str = r#"
local existing = redis.call('GET', KEYS[2])
if existing and existing ~= KEYS[1] then return {'conflict'} end
local next_generation, group_index = advance_generation(KEYS[4])
if not next_generation then return {'overflow'} end
redis.call('HSET', KEYS[1], 'tenant_id', ARGV[1], 'device_id', ARGV[2], 'credential_id', ARGV[3], 'spki_fingerprint', ARGV[4], 'serial', ARGV[5], 'not_before_us', ARGV[6], 'expires_at_us', ARGV[7], 'revoked_at_us', ARGV[8], 'active', ARGV[9])
redis.call('SET', KEYS[2], KEYS[1])
redis.call('SADD', KEYS[3], ARGV[3])
commit_generation(KEYS[4], next_generation, group_index)
return {'ok'}
"#;
