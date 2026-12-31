//! Redis key layout and primitive encoding/decoding helpers.

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{MAX_REDIS_NAMESPACE_BYTES, MAX_SAFE_REDIS_TIME, RedisCatalog};
use crate::CatalogError;

impl RedisCatalog {
    pub(super) fn tenant_key(&self, tenant: Uuid) -> String {
        format!("{}tenant:{tenant}", self.prefix)
    }

    pub(super) fn user_key(&self, user: Uuid) -> String {
        format!("{}user:{user}", self.prefix)
    }

    pub(super) fn identity_key(&self, issuer: &str, subject: &str) -> String {
        format!(
            "{}identity:{}:{}",
            self.prefix,
            key_component(issuer),
            key_component(subject)
        )
    }

    pub(super) fn membership_key(&self, tenant: Uuid, user: Uuid) -> String {
        format!("{}membership:{tenant}:{user}", self.prefix)
    }

    pub(super) fn device_key(&self, tenant: Uuid, device: Uuid) -> String {
        format!("{}device:{tenant}:{device}", self.prefix)
    }

    /// Ephemeral owner leases are incarnation-scoped and carry a Redis TTL.
    /// The key is deliberately separate from the durable device hash.
    pub(super) fn owner_key(&self, incarnation: &str, tenant: Uuid, device: Uuid) -> String {
        format!("{}{tenant}:{device}", self.owner_key_prefix(incarnation))
    }

    pub(super) fn owner_key_prefix(&self, incarnation: &str) -> String {
        format!("{}coord:owner:{}:", self.prefix, key_component(incarnation))
    }

    /// A relay process's liveness beacon (task row E1-14): ephemeral,
    /// incarnation-scoped, always written with a Redis TTL, and never an
    /// input to authorization, ownership, routing or trust.
    pub(super) fn relay_beacon_key(&self, incarnation: &str, node_id: &str) -> String {
        format!(
            "{}coord:beacon:{}:{}",
            self.prefix,
            key_component(incarnation),
            key_component(node_id)
        )
    }

    /// A relay node's boot fence (task row M6-C40): ephemeral,
    /// incarnation-scoped, always written with a Redis TTL.  It names the
    /// one boot of the node that may write an owner record; it is read only
    /// by the owner scripts and never for authorization, routing or trust.
    pub(super) fn node_fence_key(&self, incarnation: &str, node_id: &str) -> String {
        format!(
            "{}coord:fence:{}:{}",
            self.prefix,
            key_component(incarnation),
            key_component(node_id)
        )
    }

    /// A relay's graceful-departure marker (task row E1-33): the beacon's
    /// key with a `departed` suffix, so it shares the beacon's family and
    /// incarnation/node scope.  Always written with a Redis TTL.
    pub(super) fn relay_departure_key(&self, incarnation: &str, node_id: &str) -> String {
        format!("{}:departed", self.relay_beacon_key(incarnation, node_id))
    }

    /// Epoch counters are durable coordination fences.  They have no TTL and
    /// are intentionally independent of deployment incarnation.
    pub(super) fn owner_epoch_key(&self, tenant: Uuid, device: Uuid) -> String {
        format!("{}coord:epoch:{tenant}:{device}", self.prefix)
    }

    pub(super) fn attachment_ticket_key(
        &self,
        incarnation: &str,
        tenant: Uuid,
        device: Uuid,
        digest: &str,
    ) -> String {
        format!(
            "{}coord:ticket:{}:{}:{}:{}",
            self.prefix,
            key_component(incarnation),
            tenant,
            device,
            digest
        )
    }

    pub(super) fn attachment_ticket_index_key(
        &self,
        incarnation: &str,
        tenant: Uuid,
        device: Uuid,
    ) -> String {
        format!(
            "{}coord:tickets:{}:{}:{}",
            self.prefix,
            key_component(incarnation),
            tenant,
            device
        )
    }

    pub(super) fn credential_key(&self, tenant: Uuid, device: Uuid, credential: Uuid) -> String {
        format!("{}credential:{tenant}:{device}:{credential}", self.prefix)
    }

    pub(super) fn service_key(&self, tenant: Uuid, device: Uuid, service: Uuid) -> String {
        format!("{}service:{tenant}:{device}:{service}", self.prefix)
    }

    pub(super) fn grant_key(
        &self,
        tenant: Uuid,
        principal: Uuid,
        device: Uuid,
        service: Uuid,
    ) -> String {
        format!(
            "{}grant:{tenant}:{principal}:{device}:{service}",
            self.prefix
        )
    }

    pub(super) fn tenants_index(&self) -> String {
        format!("{}idx:tenants", self.prefix)
    }

    pub(super) fn users_index(&self) -> String {
        format!("{}idx:users", self.prefix)
    }

    pub(super) fn identities_index(&self) -> String {
        format!("{}idx:identities", self.prefix)
    }

    pub(super) fn memberships_index(&self, tenant: Uuid) -> String {
        format!("{}idx:memberships:{tenant}", self.prefix)
    }

    pub(super) fn user_tenants_index(&self, user: Uuid) -> String {
        format!("{}idx:user_tenants:{user}", self.prefix)
    }

    pub(super) fn devices_index(&self, tenant: Uuid) -> String {
        format!("{}idx:devices:{tenant}", self.prefix)
    }

    pub(super) fn credentials_index(&self, tenant: Uuid, device: Uuid) -> String {
        format!("{}idx:credentials:{tenant}:{device}", self.prefix)
    }

    pub(super) fn exit_node_group_key(&self, tenant: Uuid, service: Uuid, group: Uuid) -> String {
        format!(
            "{}idx:exit_node_group:{tenant}:{service}:{group}",
            self.prefix
        )
    }

    pub(super) fn services_index(&self, tenant: Uuid, device: Uuid) -> String {
        format!("{}idx:services:{tenant}:{device}", self.prefix)
    }

    pub(super) fn grants_device_index(&self, tenant: Uuid, device: Uuid) -> String {
        format!("{}idx:grants_device:{tenant}:{device}", self.prefix)
    }

    pub(super) fn active_incarnation_key(&self) -> String {
        format!("{}meta:active_incarnation", self.prefix)
    }

    pub(super) fn redis_run_id_key(&self) -> String {
        format!("{}meta:redis_run_id", self.prefix)
    }

    /// The single relay's continuity token (M6-C65): a random value the
    /// serving relay rewrites periodically and remembers, so that after a
    /// Redis restart it can tell whether Redis still holds its last
    /// acknowledged write.
    pub(super) fn continuity_key(&self) -> String {
        format!("{}meta:continuity", self.prefix)
    }

    /// Live concurrency fence for recovery and group index completeness.
    /// This is never an external checkpoint or rollback authority.
    pub(super) fn catalog_generation_key(&self) -> String {
        format!("{}meta:catalog_generation", self.prefix)
    }

    pub(super) fn fixture_seed_guard_key(&self) -> String {
        format!("{}meta:fixture_seeded", self.prefix)
    }

    pub(super) fn signed_membership_directory_key(&self) -> String {
        format!("{}membership:operator:directory", self.prefix)
    }

    pub(super) fn fingerprint_index(&self, fingerprint: &str) -> String {
        format!("{}idx:fingerprint:{fingerprint}", self.prefix)
    }
}

/// Only canonical group identifiers can match a group selector at the
/// relay. The index is a superset: capabilities, active status and grants
/// are still checked from their authoritative records on each request.
pub(super) fn indexed_group_id(capabilities: &serde_json::Value) -> Option<Uuid> {
    let raw = capabilities.get("exit_node_group_id")?.as_str()?;
    let id = Uuid::parse_str(raw).ok()?;
    (!id.is_nil() && id.to_string() == raw).then_some(id)
}

/// The authoritative Redis namespace rule, applied without opening a
/// connection.
///
/// `connect_inner` enforces exactly this before any socket is created, so a
/// configuration validator can refuse an unusable namespace at parse time
/// instead of discovering it after listeners are bound. Every key the catalog
/// writes is prefixed with this value, so the charset stays restricted to
/// characters that cannot introduce a second key separator or a glob
/// metacharacter into a scan pattern.
pub fn validate_redis_namespace(namespace: &str) -> Result<(), CatalogError> {
    if namespace.is_empty() || namespace.len() > MAX_REDIS_NAMESPACE_BYTES {
        return Err(CatalogError::InvalidInput("Redis namespace"));
    }
    if !namespace
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(CatalogError::InvalidInput("Redis namespace"));
    }
    Ok(())
}

/// Return the exact key prefix used by a Redis Cluster catalog partition.
/// The namespace is placed inside one hash tag so all catalog keys land in
/// the same slot.
pub fn redis_partition_prefix(namespace: &str) -> Result<String, CatalogError> {
    validate_redis_namespace(namespace)?;
    Ok(format!("tunnel-catalog:{{{namespace}}}:"))
}

pub(super) fn is_fixture_namespace(namespace: &str) -> bool {
    namespace.starts_with("test-")
        || namespace.starts_with("fixture-")
        || namespace.contains("-fixture-")
}

pub(super) fn validate_identifier(value: &str, max_bytes: usize) -> Result<(), CatalogError> {
    if value.trim().is_empty() || value.len() > max_bytes {
        return Err(CatalogError::InvalidOwner);
    }
    Ok(())
}

pub(super) fn key_component(value: &str) -> String {
    let mut result = String::with_capacity(value.len());
    for byte in value.bytes() {
        // `_` introduces an encoded byte. Encoding it too prevents a literal
        // sequence such as `a_3a` from colliding with the encoded `a:`.
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-') {
            result.push(byte as char);
        } else {
            result.push('_');
            result.push_str(&format!("{byte:02x}"));
        }
    }
    result
}

pub(super) fn bool_string(value: bool) -> &'static str {
    if value { "1" } else { "0" }
}

pub(super) fn datetime_micros(value: DateTime<Utc>) -> Result<i64, CatalogError> {
    let micros = value.timestamp_micros();
    if !(-MAX_SAFE_REDIS_TIME..=MAX_SAFE_REDIS_TIME).contains(&micros) {
        return Err(CatalogError::InvalidInput("Redis timestamp range"));
    }
    Ok(micros)
}

pub(super) fn parse_datetime_micros(value: &str) -> Result<DateTime<Utc>, CatalogError> {
    let micros = value
        .parse::<i64>()
        .map_err(|_| CatalogError::Serialization("invalid Redis timestamp".into()))?;
    DateTime::from_timestamp_micros(micros)
        .ok_or_else(|| CatalogError::Serialization("invalid Redis timestamp".into()))
}

pub(super) fn parse_uuid(value: &str) -> Result<Uuid, CatalogError> {
    Uuid::parse_str(value).map_err(|_| CatalogError::Serialization("invalid Redis UUID".into()))
}

pub(super) fn parse_u64_decimal(value: &str) -> Result<u64, CatalogError> {
    value
        .parse::<u64>()
        .map_err(|_| CatalogError::Serialization("invalid Redis revision".into()))
}

pub(super) fn optional_datetime(value: &str) -> Result<Option<DateTime<Utc>>, CatalogError> {
    if value.is_empty() {
        Ok(None)
    } else {
        parse_datetime_micros(value).map(Some)
    }
}
