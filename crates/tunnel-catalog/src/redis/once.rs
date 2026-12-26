//! The read that lets a call in, with every key read once.
//!
//! The script that answers it is put together from the scripts of the single
//! reads, so each part reads the membership, tenant, device and service
//! again, and the listing reads every service of the device.  The body here
//! gives the same answer for a call that is allowed.  It returns nothing as
//! soon as one value is not what an allowed call needs, and the script it
//! stands in front of then reads and answers everything itself, in the same
//! atomic run.  So every refusal, and every damaged record, is still judged
//! by the ordinary script.
//!
//! Each comparison asks for what must hold.  The keys are read in
//! the order the ordinary script reads them: a key of the wrong type fails
//! here only where it fails there.  No command is new, since a Redis user may
//! be allowed only the commands it needs.

/// `quick` in front of `whole`.  Both take the same KEYS and ARGV.
pub(super) fn in_front_of(quick: &str, whole: &str) -> String {
    [
        "local function quick(KEYS, ARGV)\n",
        quick,
        "end\nlocal function whole(KEYS, ARGV)\n",
        whole,
        "end\nreturn quick(KEYS, ARGV) or whole(KEYS, ARGV)\n",
    ]
    .concat()
}

/// In front of `service_owners::DEVICE_SOURCE`, whose KEYS and ARGV it takes.
/// The device is listed with the requested service alone.
pub(super) const CONSUMER_DEVICE: &str = r#"
local function canonical(id)
  return #id == 36 and string.byte(id, 9) == 45 and string.byte(id, 14) == 45
    and string.byte(id, 19) == 45 and string.byte(id, 24) == 45
    and string.find(id, '^[0-9a-f]+%-[0-9a-f]+%-[0-9a-f]+%-[0-9a-f]+%-[0-9a-f]+$')
end
-- As in the ordinary script: a stored date is whole microseconds.
local function date(v)
  return v and #v <= 19 and string.find(v, '^%-?%d+$') and tonumber(v) or nil
end
local base, device, service = ARGV[1], ARGV[12], ARGV[17]
local user = redis.call('HGET', KEYS[1], 'user_id')
if not user or not canonical(user) then return end
local function active(tenant)
  return redis.call('HGET', base .. 'membership:' .. tenant .. ':' .. user, 'active') == '1'
    and redis.call('HGET', base .. 'tenant:' .. tenant, 'active') == '1'
end
local tenant = ARGV[2]
if tenant ~= '' then
  if not active(tenant) then return end
else
  tenant = nil
  for _, one in ipairs(redis.call('SMEMBERS', base .. 'idx:user_tenants:' .. user)) do
    if active(one) then
      if tenant then return end
      tenant = one
    end
  end
  if not tenant then return end
end
if not canonical(tenant) then return end
local at = tonumber(ARGV[7])
local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000000 + tonumber(clock[2])
if not (at and at - now <= tonumber(ARGV[10]) and now - at <= tonumber(ARGV[11])) then return end
local route = tenant .. ':' .. device
if redis.call('SISMEMBER', base .. 'idx:devices:' .. tenant, device) ~= 1 then return end
local d = redis.call('HMGET', base .. 'device:' .. route,
  'active', 'owner_user_id', 'display_name', 'last_seen_at_us')
if d[1] ~= '1' then return end
if redis.call('SISMEMBER', base .. 'idx:services:' .. route, service) ~= 1 then return end
local g = redis.call('HMGET', base .. 'grant:' .. tenant .. ':' .. user .. ':' .. device .. ':' .. service,
  'active', 'expires_at_us', 'revision', 'permissions', 'constraints')
if g[1] ~= '1' or not g[3] or not string.find(g[3], '^%d+$') or not g[4] then return end
local valid = tonumber(ARGV[14]) + 5000000
if g[2] and g[2] ~= '' then
  local expiry = date(g[2])
  if not (expiry and expiry > math.max(at, now)) then return end
  valid = math.min(valid, expiry - math.max(0, now - at))
end
if not (valid > at) then return end
local s = redis.call('HMGET', base .. 'service:' .. route .. ':' .. service,
  'active', 'service_type', 'display_name', 'capabilities', 'version')
if s[1] ~= '1' then return end
local found = {
  {'ok', '1', tenant, device, d[2] or '', d[3] or '', '1', d[4] or '', g[3], '1',
    service, s[2] or '', s[3] or '', s[4] or '', s[5] or '', '1'},
  {'ok', g[3], g[4], g[5] or '', string.format('%.0f', valid)},
}
if KEYS[3] then
  local ok, permissions = pcall(cjson.decode, g[4])
  if not ok or type(permissions) ~= 'table' or type(permissions.operations) ~= 'table' then return end
  for _, operation in ipairs(permissions.operations) do
    if operation == ARGV[21] then
      if redis.call('GET', KEYS[2]) ~= ARGV[19] or redis.call('GET', KEYS[3]) ~= ARGV[20] then return end
      local o = redis.call('HMGET', ARGV[18] .. route,
        'node_id', 'boot_id', 'session_id', 'owner_epoch', 'lease_expires_at_us')
      local lease = date(o[5])
      if not lease or lease <= now then
        found[3] = {'none'}
      else
        found[3] = {'ok', o[1] or '', o[2] or '', o[3] or '', o[4] or '', o[5]}
      end
      break
    end
  end
end
return {{{'ok', tenant, user}}, found}
"#;

#[cfg(test)]
#[path = "once_tests.rs"]
mod tests;
