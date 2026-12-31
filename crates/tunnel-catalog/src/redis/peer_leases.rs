//! Fenced, expiring public peer registrations stored in the catalog namespace.

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};

use super::command;
use super::{
    LUA_DECIMAL_HELPERS, MAX_IDENTIFIER_BYTES, RedisCatalog, bound_run_id, parse_u64_decimal,
    validate_identifier,
};
use crate::{CatalogError, cluster};

/// Maximum number of simultaneous live peer registrations in one catalog
/// namespace, deployment incarnation and peer discovery scope.
pub const MAX_PEER_LEASES: usize = 32;
/// Peer leases are short lived and must be renewed by a live relay.
pub const MAX_PEER_LEASE_TTL: Duration = Duration::from_secs(60);
const MIN_PEER_LEASE_TTL: Duration = Duration::from_millis(1);
const MAX_PEER_CERTIFICATE_DER_BYTES: usize = 16 * 1024;
const MAX_PEER_CERTIFICATE_BASE64_BYTES: usize = MAX_PEER_CERTIFICATE_DER_BYTES.div_ceil(3) * 4;
const PEER_LEASE_FIELDS: usize = 7;
const MAX_SERVER_NAME_BYTES: usize = 255;

/// A relay registration bound to its current boot and public certificate.
/// The catalog stores the leaf certificate so peers can authenticate it; it
/// never stores a private key. Only Redis-authoritative mode trusts these registrations.
#[derive(Clone, PartialEq, Eq)]
pub struct PeerLease {
    pub node_id: String,
    pub boot_id: String,
    pub endpoint: SocketAddr,
    pub server_name: String,
    pub certificate_der: Vec<u8>,
}

impl fmt::Debug for PeerLease {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PeerLease")
            .field("node_id", &self.node_id)
            .field("boot_id", &self.boot_id)
            .field("endpoint", &self.endpoint)
            .field("server_name", &self.server_name)
            .field("certificate_der_bytes", &self.certificate_der.len())
            .finish()
    }
}

/// One currently live lease and its partition-wide monotonic revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LivePeerLease {
    pub lease: PeerLease,
    pub version: u64,
    pub expires_at_millis: i64,
}

const CLAIM_PEER_LEASE_SCRIPT: &str = r#"
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return {'incarnation'} end
if redis.call('GET', KEYS[2]) ~= ARGV[2] then return {'authority'} end
local index_type = redis.call('TYPE', KEYS[3]).ok
local revision_type = redis.call('TYPE', KEYS[4]).ok
local lease_type = redis.call('TYPE', KEYS[5]).ok
if (index_type ~= 'none' and index_type ~= 'zset')
   or (revision_type ~= 'none' and revision_type ~= 'string')
   or (lease_type ~= 'none' and lease_type ~= 'hash') then return {'corrupt'} end
local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000 + math.floor(tonumber(clock[2]) / 1000)
redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', now)
local expiry = redis.call('HGET', KEYS[5], 'expires_at_millis')
if lease_type == 'hash' then
  if redis.call('HLEN', KEYS[5]) ~= 7 then return {'corrupt'} end
  if not expiry or string.find(expiry, '[^0-9]') or #expiry > 16 then return {'corrupt'} end
  local old_expiry = tonumber(expiry)
  local score = redis.call('ZSCORE', KEYS[3], ARGV[3])
  if not old_expiry then return {'corrupt'} end
  if old_expiry > now then
    if not score or tonumber(score) ~= old_expiry then return {'corrupt'} end
    local same_boot = redis.call('HGET', KEYS[5], 'boot_id') == ARGV[4]
    local same_lease = same_boot
      and redis.call('HGET', KEYS[5], 'node_id') == ARGV[3]
      and redis.call('HGET', KEYS[5], 'endpoint') == ARGV[5]
      and redis.call('HGET', KEYS[5], 'server_name') == ARGV[6]
      and redis.call('HGET', KEYS[5], 'certificate_der') == ARGV[7]
    if not same_lease then
      if same_boot then return {'identity_changed'} end
      return {'busy'}
    end
    local version = redis.call('HGET', KEYS[5], 'version')
    version = normalize_decimal(version)
    local revision = normalize_decimal(redis.call('GET', KEYS[4]))
    if not version or decimal_compare(version, '0') <= 0
       or not revision or decimal_compare(revision, version) < 0 then return {'corrupt'} end
    return {'ok', version, expiry}
  end
  local old_version = normalize_decimal(redis.call('HGET', KEYS[5], 'version'))
  local revision = normalize_decimal(redis.call('GET', KEYS[4]))
  if not old_version or decimal_compare(old_version, '0') <= 0
     or not revision or decimal_compare(revision, old_version) < 0 then return {'corrupt'} end
  redis.call('DEL', KEYS[5])
  redis.call('ZREM', KEYS[3], ARGV[3])
else
  redis.call('ZREM', KEYS[3], ARGV[3])
end
if redis.call('ZCARD', KEYS[3]) >= tonumber(ARGV[8]) then return {'full'} end
local revision = normalize_decimal(redis.call('GET', KEYS[4]))
if not revision then return {'corrupt'} end
local next_revision = decimal_increment(revision)
if not next_revision then return {'overflow'} end
local expiry_at = now + tonumber(ARGV[9])
local expiry_text = string.format('%.0f', expiry_at)
redis.call('SET', KEYS[4], next_revision)
redis.call('HSET', KEYS[5],
  'node_id', ARGV[3], 'boot_id', ARGV[4], 'endpoint', ARGV[5],
  'server_name', ARGV[6], 'certificate_der', ARGV[7],
  'version', next_revision, 'expires_at_millis', expiry_text)
redis.call('PEXPIRE', KEYS[5], ARGV[9])
redis.call('ZADD', KEYS[3], expiry_at, ARGV[3])
redis.call('PEXPIRE', KEYS[3], ARGV[10])
return {'ok', next_revision, expiry_text}
"#;

const RENEW_PEER_LEASE_SCRIPT: &str = r#"
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return {'incarnation'} end
if redis.call('GET', KEYS[2]) ~= ARGV[2] then return {'authority'} end
local index_type = redis.call('TYPE', KEYS[3]).ok
local revision_type = redis.call('TYPE', KEYS[4]).ok
local lease_type = redis.call('TYPE', KEYS[5]).ok
if (index_type ~= 'none' and index_type ~= 'zset')
   or (revision_type ~= 'none' and revision_type ~= 'string')
   or (lease_type ~= 'none' and lease_type ~= 'hash') then return {'corrupt'} end
local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000 + math.floor(tonumber(clock[2]) / 1000)
redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', now)
if lease_type ~= 'hash' then
  redis.call('ZREM', KEYS[3], ARGV[3])
  return {'stale'}
end
if redis.call('HLEN', KEYS[5]) ~= 7 then return {'corrupt'} end
local expiry = redis.call('HGET', KEYS[5], 'expires_at_millis')
if not expiry or string.find(expiry, '[^0-9]') or #expiry > 16 then return {'corrupt'} end
local old_expiry = tonumber(expiry)
local score = redis.call('ZSCORE', KEYS[3], ARGV[3])
if not old_expiry then return {'corrupt'} end
if old_expiry <= now then
  local old_version = normalize_decimal(redis.call('HGET', KEYS[5], 'version'))
  local revision = normalize_decimal(redis.call('GET', KEYS[4]))
  if not old_version or decimal_compare(old_version, '0') <= 0
     or not revision or decimal_compare(revision, old_version) < 0 then return {'corrupt'} end
  redis.call('DEL', KEYS[5])
  redis.call('ZREM', KEYS[3], ARGV[3])
  return {'stale'}
end
if not score or tonumber(score) ~= old_expiry then return {'corrupt'} end
local same_boot = redis.call('HGET', KEYS[5], 'boot_id') == ARGV[4]
local same_lease = same_boot
  and redis.call('HGET', KEYS[5], 'node_id') == ARGV[3]
  and redis.call('HGET', KEYS[5], 'endpoint') == ARGV[5]
  and redis.call('HGET', KEYS[5], 'server_name') == ARGV[6]
  and redis.call('HGET', KEYS[5], 'certificate_der') == ARGV[7]
if not same_lease then
  if same_boot then return {'identity_changed'} end
  return {'stale'}
end
local revision = normalize_decimal(redis.call('GET', KEYS[4]))
if not revision then return {'corrupt'} end
local current_version = normalize_decimal(redis.call('HGET', KEYS[5], 'version'))
if not current_version or decimal_compare(current_version, '0') <= 0
   or decimal_compare(revision, current_version) < 0 then return {'corrupt'} end
local next_revision = decimal_increment(revision)
if not next_revision then return {'overflow'} end
local expiry_at = now + tonumber(ARGV[8])
local expiry_text = string.format('%.0f', expiry_at)
redis.call('SET', KEYS[4], next_revision)
redis.call('HSET', KEYS[5], 'version', next_revision, 'expires_at_millis', expiry_text)
redis.call('PEXPIRE', KEYS[5], ARGV[8])
redis.call('ZADD', KEYS[3], expiry_at, ARGV[3])
redis.call('PEXPIRE', KEYS[3], ARGV[9])
return {'ok', next_revision, expiry_text}
"#;

const RELEASE_PEER_LEASE_SCRIPT: &str = r#"
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return {'incarnation'} end
if redis.call('GET', KEYS[2]) ~= ARGV[2] then return {'authority'} end
local index_type = redis.call('TYPE', KEYS[3]).ok
local lease_type = redis.call('TYPE', KEYS[4]).ok
if (index_type ~= 'none' and index_type ~= 'zset')
   or (lease_type ~= 'none' and lease_type ~= 'hash') then return {'corrupt'} end
if lease_type ~= 'hash' then
  redis.call('ZREM', KEYS[3], ARGV[3])
  return {'stale'}
end
if redis.call('HLEN', KEYS[4]) ~= 7 then return {'corrupt'} end
if redis.call('HGET', KEYS[4], 'node_id') ~= ARGV[3]
   or redis.call('HGET', KEYS[4], 'boot_id') ~= ARGV[4]
   or redis.call('HGET', KEYS[4], 'endpoint') ~= ARGV[5]
   or redis.call('HGET', KEYS[4], 'server_name') ~= ARGV[6]
   or redis.call('HGET', KEYS[4], 'certificate_der') ~= ARGV[7] then return {'stale'} end
local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000 + math.floor(tonumber(clock[2]) / 1000)
local expiry = redis.call('HGET', KEYS[4], 'expires_at_millis')
if not expiry or string.find(expiry, '[^0-9]') or #expiry > 16 then return {'corrupt'} end
if tonumber(expiry) <= now then
  redis.call('DEL', KEYS[4])
  redis.call('ZREM', KEYS[3], ARGV[3])
  return {'stale'}
end
redis.call('DEL', KEYS[4])
redis.call('ZREM', KEYS[3], ARGV[3])
if redis.call('ZCARD', KEYS[3]) == 0 then redis.call('DEL', KEYS[3]) end
return {'ok'}
"#;

const READ_PEER_LEASES_SCRIPT: &str = r#"
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return {'incarnation'} end
if redis.call('GET', KEYS[2]) ~= ARGV[2] then return {'authority'} end
local index_type = redis.call('TYPE', KEYS[3]).ok
local revision_type = redis.call('TYPE', KEYS[4]).ok
if (index_type ~= 'none' and index_type ~= 'zset')
   or (revision_type ~= 'none' and revision_type ~= 'string') then return {'corrupt'} end
local revision = normalize_decimal(redis.call('GET', KEYS[4]))
if not revision then return {'corrupt'} end
local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000 + math.floor(tonumber(clock[2]) / 1000)
redis.call('ZREMRANGEBYSCORE', KEYS[3], '-inf', now)
local actual = redis.call('ZCARD', KEYS[3])
if actual > tonumber(ARGV[3]) then return {'too_many'} end
local expected = #ARGV - 4
if expected > tonumber(ARGV[3]) then return {'too_many'} end
if actual ~= expected then return {'changed'} end
local reply = {'ok', tostring(actual)}
for index = 1, expected do
  local node_id = ARGV[index + 4]
  local lease_key = KEYS[index + 4]
  if not redis.call('ZSCORE', KEYS[3], node_id) then return {'changed'} end
  local lease_type = redis.call('TYPE', lease_key).ok
  if lease_type == 'none' then
    redis.call('ZREM', KEYS[3], node_id)
    return {'changed'}
  end
  if lease_type ~= 'hash' or redis.call('HLEN', lease_key) ~= 7 then return {'corrupt'} end
  local expiry = redis.call('HGET', lease_key, 'expires_at_millis')
  if not expiry or string.find(expiry, '[^0-9]') or #expiry > 16 then return {'corrupt'} end
  local expiry_number = tonumber(expiry)
  local score = redis.call('ZSCORE', KEYS[3], node_id)
  if not expiry_number then return {'corrupt'} end
  if expiry_number <= now then
    redis.call('DEL', lease_key)
    redis.call('ZREM', KEYS[3], node_id)
    return {'changed'}
  end
  if tonumber(score) ~= expiry_number then return {'corrupt'} end
  local stored_node = redis.call('HGET', lease_key, 'node_id') or ''
  local boot_id = redis.call('HGET', lease_key, 'boot_id') or ''
  local endpoint = redis.call('HGET', lease_key, 'endpoint') or ''
  local server_name = redis.call('HGET', lease_key, 'server_name') or ''
  local certificate = redis.call('HGET', lease_key, 'certificate_der') or ''
  local version = normalize_decimal(redis.call('HGET', lease_key, 'version'))
  if stored_node ~= node_id or #stored_node > 128 or #boot_id == 0 or #boot_id > 128
     or #endpoint == 0 or #endpoint > 128 or #server_name == 0 or #server_name > 255
     or #certificate == 0 or #certificate > tonumber(ARGV[4])
     or not version or decimal_compare(version, '0') <= 0
     or decimal_compare(revision, version) < 0 then return {'corrupt'} end
  table.insert(reply, stored_node)
  table.insert(reply, boot_id)
  table.insert(reply, endpoint)
  table.insert(reply, server_name)
  table.insert(reply, certificate)
  table.insert(reply, version)
  table.insert(reply, expiry)
end
return reply
"#;

impl PeerLease {
    fn validate(&self) -> Result<(), CatalogError> {
        cluster::validate_identifier(&self.node_id, MAX_IDENTIFIER_BYTES)?;
        cluster::validate_identifier(&self.boot_id, MAX_IDENTIFIER_BYTES)?;
        if self.endpoint.port() == 0 || !is_private_address(self.endpoint.ip()) {
            return Err(CatalogError::InvalidInput("peer lease endpoint"));
        }
        if self.server_name.is_empty()
            || self.server_name.len() > MAX_SERVER_NAME_BYTES
            || self.server_name.bytes().any(|byte| {
                !byte.is_ascii()
                    || byte.is_ascii_control()
                    || byte.is_ascii_whitespace()
                    || matches!(byte, b'/' | b'@' | b'?' | b'#' | b':')
            })
        {
            return Err(CatalogError::InvalidInput("peer lease server name"));
        }
        if self.certificate_der.is_empty()
            || self.certificate_der.len() > MAX_PEER_CERTIFICATE_DER_BYTES
        {
            return Err(CatalogError::InvalidInput("peer lease certificate size"));
        }
        Ok(())
    }
}

impl RedisCatalog {
    /// Limit Redis peer discovery to one mutually reachable set of relays.
    ///
    /// Use the same scope for every member of a private network during an
    /// isolated blue/green cutover. Only the expiring peer leases and their
    /// index are scoped. Owner fences, grants, the revision counter and the
    /// deployment incarnation remain shared. Keep node IDs unique across
    /// networks. An owner outside the local roster cannot be forwarded to.
    /// This is routing configuration, not an authorization boundary.
    ///
    /// Omit this call for the original, unscoped key layout.
    ///
    /// # Errors
    /// The scope must satisfy [`super::validate_redis_namespace`].
    pub fn with_peer_lease_scope(mut self, scope: &str) -> Result<Self, CatalogError> {
        super::validate_redis_namespace(scope)?;
        self.peer_lease_scope = Some(scope.into());
        Ok(self)
    }

    /// Claim an absent or expired node lease. Repeating the exact same claim
    /// for a still-live boot is idempotent; a different live boot or changed
    /// endpoint, name or certificate is refused. The returned version comes
    /// from one Redis-wide monotonic counter in this namespace and therefore
    /// remains above the node's previous version after its lease expires.
    pub async fn claim_peer_lease(
        &self,
        lease: &PeerLease,
        ttl: Duration,
    ) -> Result<LivePeerLease, CatalogError> {
        lease.validate()?;
        let ttl_millis = validate_ttl(ttl)?;
        let incarnation = self.configured_incarnation()?.to_owned();
        let keys = self.peer_lease_write_keys(&incarnation, &lease.node_id);
        let mut args = peer_lease_args(lease, &incarnation, ttl_millis);
        args.pop();
        args.push(MAX_PEER_LEASES.to_string());
        args.push(ttl_millis.to_string());
        args.push(MAX_PEER_LEASE_TTL.as_millis().to_string());
        let reply = self
            .eval_peer_lease_write(
                &format!("{LUA_DECIMAL_HELPERS}{CLAIM_PEER_LEASE_SCRIPT}"),
                &keys,
                &args,
            )
            .await?;
        parse_lease_write_reply(reply, lease)
    }

    /// Renew only the exact current boot and public identity. Each successful
    /// renewal advances the namespace-wide version using Redis atomic state.
    pub async fn renew_peer_lease(
        &self,
        lease: &PeerLease,
        ttl: Duration,
    ) -> Result<LivePeerLease, CatalogError> {
        lease.validate()?;
        let ttl_millis = validate_ttl(ttl)?;
        let incarnation = self.configured_incarnation()?.to_owned();
        let keys = self.peer_lease_write_keys(&incarnation, &lease.node_id);
        let mut args = peer_lease_args(lease, &incarnation, ttl_millis);
        args.push(MAX_PEER_LEASE_TTL.as_millis().to_string());
        let reply = self
            .eval_peer_lease_write(
                &format!("{LUA_DECIMAL_HELPERS}{RENEW_PEER_LEASE_SCRIPT}"),
                &keys,
                &args,
            )
            .await?;
        parse_lease_write_reply(reply, lease)
    }

    /// Release only this exact node boot and identity. A delayed cleanup from
    /// an old boot cannot remove its successor's lease.
    pub async fn release_peer_lease(&self, lease: &PeerLease) -> Result<bool, CatalogError> {
        lease.validate()?;
        let incarnation = self.configured_incarnation()?.to_owned();
        let keys = vec![
            self.active_incarnation_key(),
            self.redis_run_id_key(),
            self.peer_lease_index_key(&incarnation),
            self.peer_lease_key(&incarnation, &lease.node_id),
        ];
        self.validate_cluster_keys(&keys)?;
        let args = [
            incarnation,
            bound_run_id().to_owned(),
            lease.node_id.clone(),
            lease.boot_id.clone(),
            lease.endpoint.to_string(),
            lease.server_name.clone(),
            STANDARD.encode(&lease.certificate_der),
        ];
        let reply: Vec<String> = self
            .shared
            .connection
            .query_eval(RELEASE_PEER_LEASE_SCRIPT, &keys, &args, true)
            .await?;
        match reply.first().map(String::as_str) {
            Some("ok") => Ok(true),
            Some("stale") => Ok(false),
            Some("incarnation") | Some("authority") => Ok(false),
            Some("corrupt") => Err(CatalogError::Serialization(
                "invalid Redis peer lease state".into(),
            )),
            _ => Err(CatalogError::Serialization(
                "invalid Redis peer lease release reply".into(),
            )),
        }
    }

    /// Read a bounded, internally consistent snapshot of the active
    /// incarnation's live peer registrations. The key list is first read with
    /// a hard 33-node cap, then rechecked inside a fenced EVAL whose complete
    /// key list is validated against the selected cluster slot.
    pub async fn live_peer_leases(&self) -> Result<Vec<LivePeerLease>, CatalogError> {
        let incarnation = self.configured_incarnation()?.to_owned();
        for _ in 0..3 {
            let index = self.peer_lease_index_key(&incarnation);
            self.validate_cluster_keys(std::slice::from_ref(&index))?;
            let mut range = command::command("ZRANGE");
            range.arg(&index).arg(0).arg(MAX_PEER_LEASES);
            let nodes: Vec<String> = self.shared.connection.query(&range).await?;
            if nodes.len() > MAX_PEER_LEASES + 1 {
                return Err(CatalogError::InvalidInput("peer lease count"));
            }
            for node_id in &nodes {
                validate_identifier(node_id, MAX_IDENTIFIER_BYTES)?;
            }
            let mut keys = vec![
                self.active_incarnation_key(),
                self.redis_run_id_key(),
                index,
                self.peer_lease_revision_key(),
            ];
            keys.extend(
                nodes
                    .iter()
                    .map(|node_id| self.peer_lease_key(&incarnation, node_id)),
            );
            self.validate_cluster_keys(&keys)?;
            let mut args = vec![
                incarnation.clone(),
                bound_run_id().to_owned(),
                MAX_PEER_LEASES.to_string(),
                MAX_PEER_CERTIFICATE_BASE64_BYTES.to_string(),
            ];
            args.extend(nodes);
            let reply: Vec<String> = self
                .shared
                .connection
                .query_eval(
                    &format!("{LUA_DECIMAL_HELPERS}{READ_PEER_LEASES_SCRIPT}"),
                    &keys,
                    &args,
                    false,
                )
                .await?;
            match reply.first().map(String::as_str) {
                Some("changed") => continue,
                Some("too_many") => {
                    return Err(CatalogError::InvalidInput("peer lease count"));
                }
                Some("incarnation") => {
                    return Err(CatalogError::Conflict("active deployment incarnation"));
                }
                Some("authority") => return Err(CatalogError::Conflict("Redis authority run")),
                Some("corrupt") => {
                    return Err(CatalogError::Serialization(
                        "invalid Redis peer lease state".into(),
                    ));
                }
                Some("ok") => return parse_peer_lease_snapshot(&reply),
                _ => {
                    return Err(CatalogError::Serialization(
                        "invalid Redis peer lease snapshot reply".into(),
                    ));
                }
            }
        }
        Err(CatalogError::Conflict("peer lease snapshot changed"))
    }

    fn peer_lease_write_keys(&self, incarnation: &str, node_id: &str) -> Vec<String> {
        vec![
            self.active_incarnation_key(),
            self.redis_run_id_key(),
            self.peer_lease_index_key(incarnation),
            self.peer_lease_revision_key(),
            self.peer_lease_key(incarnation, node_id),
        ]
    }

    async fn eval_peer_lease_write(
        &self,
        script: &str,
        keys: &[String],
        args: &[String],
    ) -> Result<Vec<String>, CatalogError> {
        self.validate_cluster_keys(keys)?;
        self.shared
            .connection
            .query_eval(script, keys, args, true)
            .await
    }
}

fn peer_lease_args(lease: &PeerLease, incarnation: &str, ttl_millis: u64) -> Vec<String> {
    vec![
        incarnation.to_owned(),
        bound_run_id().to_owned(),
        lease.node_id.clone(),
        lease.boot_id.clone(),
        lease.endpoint.to_string(),
        lease.server_name.clone(),
        STANDARD.encode(&lease.certificate_der),
        ttl_millis.to_string(),
    ]
}

fn validate_ttl(ttl: Duration) -> Result<u64, CatalogError> {
    if ttl < MIN_PEER_LEASE_TTL || ttl > MAX_PEER_LEASE_TTL {
        return Err(CatalogError::InvalidInput("peer lease TTL"));
    }
    u64::try_from(ttl.as_millis()).map_err(|_| CatalogError::InvalidInput("peer lease TTL"))
}

fn is_private_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => address.is_private() || address.is_loopback(),
        IpAddr::V6(address) => address.is_unique_local() || address.is_loopback(),
    }
}

fn parse_lease_write_reply(
    reply: Vec<String>,
    lease: &PeerLease,
) -> Result<LivePeerLease, CatalogError> {
    match reply.first().map(String::as_str) {
        Some("ok") if reply.len() == 3 => {
            let version = parse_u64_decimal(&reply[1])?;
            let expires_at_millis = parse_expiry_millis(&reply[2])?;
            if version == 0 {
                return Err(CatalogError::Serialization(
                    "invalid Redis peer lease revision".into(),
                ));
            }
            Ok(LivePeerLease {
                lease: lease.clone(),
                version,
                expires_at_millis,
            })
        }
        Some("busy") => Err(CatalogError::Conflict("peer lease held by another boot")),
        Some("identity_changed") => Err(CatalogError::Conflict("peer lease identity changed")),
        Some("full") => Err(CatalogError::Conflict("peer lease roster full")),
        Some("stale") => Err(CatalogError::Conflict("peer lease is stale")),
        Some("incarnation") => Err(CatalogError::Conflict("active deployment incarnation")),
        Some("authority") => Err(CatalogError::Conflict("Redis authority run")),
        Some("overflow") => Err(CatalogError::RevisionOverflow),
        Some("corrupt") => Err(CatalogError::Serialization(
            "invalid Redis peer lease state".into(),
        )),
        _ => Err(CatalogError::Serialization(
            "invalid Redis peer lease write reply".into(),
        )),
    }
}

fn parse_peer_lease_snapshot(reply: &[String]) -> Result<Vec<LivePeerLease>, CatalogError> {
    if reply.len() < 2 || reply[0] != "ok" {
        return Err(CatalogError::Serialization(
            "invalid Redis peer lease snapshot reply".into(),
        ));
    }
    let count = reply[1]
        .parse::<usize>()
        .map_err(|_| CatalogError::Serialization("invalid Redis peer lease count".into()))?;
    if count > MAX_PEER_LEASES || reply.len() != 2 + count * PEER_LEASE_FIELDS {
        return Err(CatalogError::Serialization(
            "invalid Redis peer lease snapshot shape".into(),
        ));
    }
    let mut leases = Vec::with_capacity(count);
    for fields in reply[2..].as_chunks::<PEER_LEASE_FIELDS>().0 {
        let certificate_der = STANDARD.decode(&fields[4]).map_err(|_| {
            CatalogError::Serialization("invalid Redis peer certificate encoding".into())
        })?;
        let lease = PeerLease {
            node_id: fields[0].clone(),
            boot_id: fields[1].clone(),
            endpoint: fields[2]
                .parse()
                .map_err(|_| CatalogError::Serialization("invalid Redis peer endpoint".into()))?,
            server_name: fields[3].clone(),
            certificate_der,
        };
        lease
            .validate()
            .map_err(|_| CatalogError::Serialization("invalid Redis peer lease record".into()))?;
        let version = parse_u64_decimal(&fields[5])?;
        let expires_at_millis = parse_expiry_millis(&fields[6])?;
        if version == 0 {
            return Err(CatalogError::Serialization(
                "invalid Redis peer lease revision".into(),
            ));
        }
        leases.push(LivePeerLease {
            lease,
            version,
            expires_at_millis,
        });
    }
    Ok(leases)
}

fn parse_expiry_millis(value: &str) -> Result<i64, CatalogError> {
    let expiry = value
        .parse::<i64>()
        .map_err(|_| CatalogError::Serialization("invalid Redis peer lease expiry".into()))?;
    if expiry <= 0 {
        return Err(CatalogError::Serialization(
            "invalid Redis peer lease expiry".into(),
        ));
    }
    Ok(expiry)
}

#[cfg(test)]
mod tests {
    use std::{env, net::SocketAddr, time::Duration};

    use base64::Engine as _;
    use uuid::Uuid;

    use super::{
        LivePeerLease, MAX_PEER_LEASE_TTL, MAX_PEER_LEASES, PeerLease, RedisCatalog,
        parse_peer_lease_snapshot, validate_ttl,
    };

    fn lease() -> PeerLease {
        PeerLease {
            node_id: "relay-a".into(),
            boot_id: "boot-1".into(),
            endpoint: "10.20.30.40:8788".parse::<SocketAddr>().expect("endpoint"),
            server_name: "agentuplink-peer.internal".into(),
            certificate_der: vec![0x30, 0x03, 0x02, 0x01, 0x01],
        }
    }

    fn lease_for(node_id: &str, boot_id: &str, last_octet: u8) -> PeerLease {
        PeerLease {
            node_id: node_id.into(),
            boot_id: boot_id.into(),
            endpoint: format!("10.20.30.{last_octet}:8788")
                .parse()
                .expect("endpoint"),
            server_name: "agentuplink-peer.internal".into(),
            certificate_der: vec![0x30, 0x03, 0x02, 0x01, last_octet],
        }
    }

    #[test]
    fn peer_lease_bounds_are_explicit_and_small() {
        assert_eq!(MAX_PEER_LEASES, 32);
        assert_eq!(MAX_PEER_LEASE_TTL, Duration::from_secs(60));
        assert!(validate_ttl(Duration::from_micros(999)).is_err());
        assert!(validate_ttl(Duration::from_millis(1)).is_ok());
        assert!(validate_ttl(MAX_PEER_LEASE_TTL).is_ok());
        assert!(validate_ttl(MAX_PEER_LEASE_TTL + Duration::from_millis(1)).is_err());
    }

    #[test]
    fn peer_lease_input_rejects_public_addresses_bad_names_and_large_certificates() {
        let mut candidate = lease();
        candidate.endpoint = "203.0.113.20:8788".parse().expect("endpoint");
        assert!(candidate.validate().is_err());

        let mut candidate = lease();
        candidate.server_name = "peer/invalid".into();
        assert!(candidate.validate().is_err());

        let mut candidate = lease();
        candidate.certificate_der = vec![0; 16 * 1024 + 1];
        assert!(candidate.validate().is_err());
    }

    #[test]
    fn snapshot_parser_checks_shape_and_preserves_certificate_bytes() {
        let candidate = lease();
        let certificate =
            base64::engine::general_purpose::STANDARD.encode(&candidate.certificate_der);
        let reply = vec![
            "ok".into(),
            "1".into(),
            candidate.node_id.clone(),
            candidate.boot_id.clone(),
            candidate.endpoint.to_string(),
            candidate.server_name.clone(),
            certificate,
            "44".into(),
            "1900000000123".into(),
        ];
        let leases = parse_peer_lease_snapshot(&reply).expect("bounded snapshot");
        assert_eq!(
            leases,
            vec![LivePeerLease {
                lease: candidate,
                version: 44,
                expires_at_millis: 1_900_000_000_123,
            }]
        );

        let mut malformed = reply;
        malformed.pop();
        assert!(parse_peer_lease_snapshot(&malformed).is_err());
    }

    /// Requires a disposable standalone Redis primary. This exercises the
    /// fenced EVAL state transitions against Redis TIME and real TTL expiry.
    #[tokio::test]
    #[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
    async fn redis_peer_leases_protect_boots_and_keep_revisions_monotonic() {
        let url = env::var("TUNNEL_CATALOG_REDIS_URL").expect("TUNNEL_CATALOG_REDIS_URL");
        let namespace = format!("peer-lease-fixture-{}", Uuid::new_v4().simple());
        let incarnation = format!("inc-{}", Uuid::new_v4().simple());
        let mut catalog = RedisCatalog::connect(&url, &namespace)
            .await
            .expect("connect to disposable Redis");
        catalog
            .configure_deployment_incarnation(&incarnation)
            .expect("configure incarnation");
        catalog
            .activate_first_deployment_incarnation()
            .await
            .expect("activate empty namespace");

        let blue = catalog.clone().with_peer_lease_scope("blue").unwrap();
        let green = catalog.clone().with_peer_lease_scope("green").unwrap();
        for invalid in ["", " ", "blue:green", "{slot}", &"x".repeat(97)] {
            assert!(catalog.clone().with_peer_lease_scope(invalid).is_err());
        }
        let tenant = Uuid::new_v4();
        let device = Uuid::new_v4();
        for scoped in [&blue, &green] {
            assert_eq!(
                scoped.owner_key(&incarnation, tenant, device),
                catalog.owner_key(&incarnation, tenant, device)
            );
            assert_eq!(
                scoped.owner_epoch_key(tenant, device),
                catalog.owner_epoch_key(tenant, device)
            );
            assert_eq!(
                scoped.peer_lease_revision_key(),
                catalog.peer_lease_revision_key()
            );
        }
        let left = lease_for("relay-blue", "boot-blue", 51);
        let right = lease_for("relay-green", "boot-green", 52);
        let ttl = Duration::from_secs(10);
        let a = blue.claim_peer_lease(&left, ttl).await.unwrap();
        let b = green.claim_peer_lease(&right, ttl).await.unwrap();
        assert!(b.version > a.version);
        assert!(green.renew_peer_lease(&left, ttl).await.is_err());
        assert!(!blue.release_peer_lease(&right).await.unwrap());
        assert!(catalog.live_peer_leases().await.unwrap().is_empty());
        assert_eq!(blue.live_peer_leases().await.unwrap(), [a]);
        assert_eq!(green.live_peer_leases().await.unwrap(), [b]);
        assert!(blue.release_peer_lease(&left).await.unwrap());
        green.renew_peer_lease(&right, ttl).await.unwrap();
        assert!(green.release_peer_lease(&right).await.unwrap());

        let old = lease_for("relay-a", "boot-old", 41);
        let first = catalog
            .claim_peer_lease(&old, Duration::from_secs(1))
            .await
            .expect("claim first boot");
        assert_eq!(
            catalog
                .claim_peer_lease(&old, Duration::from_secs(1))
                .await
                .expect("idempotent claim"),
            first
        );
        assert!(
            catalog
                .renew_peer_lease(&old, Duration::from_secs(1))
                .await
                .expect("renew first boot")
                .version
                > first.version
        );

        let changed_same_boot = lease_for("relay-a", "boot-old", 42);
        assert!(
            catalog
                .renew_peer_lease(&changed_same_boot, Duration::from_secs(1))
                .await
                .is_err()
        );
        let successor = lease_for("relay-a", "boot-new", 43);
        assert!(
            catalog
                .claim_peer_lease(&successor, Duration::from_secs(1))
                .await
                .is_err()
        );
        assert!(catalog.release_peer_lease(&old).await.expect("release old"));

        let successor_claim = catalog
            .claim_peer_lease(&successor, Duration::from_millis(500))
            .await
            .expect("claim successor");
        assert!(successor_claim.version > first.version);
        assert!(
            !catalog
                .release_peer_lease(&old)
                .await
                .expect("stale old release")
        );
        assert!(
            catalog
                .renew_peer_lease(&old, Duration::from_secs(1))
                .await
                .is_err()
        );
        let live = catalog.live_peer_leases().await.expect("read live lease");
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].lease, successor);

        tokio::time::sleep(Duration::from_millis(520)).await;
        assert!(
            catalog
                .live_peer_leases()
                .await
                .expect("expired snapshot")
                .is_empty()
        );
        let next_boot = lease_for("relay-a", "boot-next", 44);
        let after_expiry = catalog
            .claim_peer_lease(&next_boot, Duration::from_secs(1))
            .await
            .expect("claim after expiry");
        assert!(after_expiry.version > successor_claim.version);
        assert!(
            catalog
                .release_peer_lease(&successor)
                .await
                .is_ok_and(|released| !released)
        );
        let mut rewind = super::super::command::command("SET");
        rewind.arg(catalog.peer_lease_revision_key()).arg(0);
        catalog
            .shared
            .connection
            .query_write::<()>(&rewind)
            .await
            .expect("rewind fixture");
        assert!(matches!(
            catalog.live_peer_leases().await,
            Err(crate::CatalogError::Serialization(_))
        ));
        assert!(matches!(
            catalog
                .renew_peer_lease(&next_boot, Duration::from_secs(1))
                .await,
            Err(crate::CatalogError::Serialization(_))
        ));
        catalog
            .cleanup_fixture_namespace()
            .await
            .expect("remove disposable namespace");
    }
}
