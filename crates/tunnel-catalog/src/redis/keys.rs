//! Redis key layout and primitive encoding/decoding helpers.

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{MAX_REDIS_NAMESPACE_BYTES, MAX_SAFE_REDIS_TIME, RedisCatalog};
use crate::CatalogError;

use KeyPart::{Escaped, Id, Literal};

/// Each component adds one delimiter. Only values already in their wire
/// representation (e.g. a digest) may be appended literally.
#[derive(Clone, Copy)]
enum KeyPart<'a> {
    Id(Uuid),
    Escaped(&'a str),
    Literal(&'a str),
}

impl KeyPart<'_> {
    fn len(self) -> usize {
        match self {
            Id(_) => uuid::fmt::Hyphenated::LENGTH,
            Literal(value) => value.len(),
            Escaped(value) => {
                value.len() + 2 * value.bytes().filter(|&byte| needs_escape(byte)).count()
            }
        }
    }

    fn append_to(self, result: &mut String) {
        match self {
            Id(id) => result.push_str(id.as_hyphenated().encode_lower(&mut Uuid::encode_buffer())),
            Literal(value) => result.push_str(value),
            Escaped(value) => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                for byte in value.bytes() {
                    if needs_escape(byte) {
                        result.push('_');
                        result.push(HEX[usize::from(byte >> 4)] as char);
                        result.push(HEX[usize::from(byte & 0xf)] as char);
                    } else {
                        result.push(byte as char);
                    }
                }
            }
        }
    }
}

fn needs_escape(byte: u8) -> bool {
    // Escape the introducer too, so 'a_3a' cannot collide with 'a:'.
    !(byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
}

fn build_key(prefix: &str, family: &str, parts: &[KeyPart<'_>]) -> String {
    let len = prefix.len() + family.len() + parts.iter().map(|part| 1 + part.len()).sum::<usize>();
    let mut result = String::with_capacity(len);
    result.push_str(prefix);
    result.push_str(family);
    for part in parts {
        result.push(':');
        part.append_to(&mut result);
    }
    debug_assert_eq!(result.len(), len);
    result
}

impl RedisCatalog {
    fn key(&self, family: &str, parts: &[KeyPart<'_>]) -> String {
        build_key(&self.prefix, family, parts)
    }

    pub(super) fn tenant_key(&self, tenant: Uuid) -> String {
        self.key("tenant", &[Id(tenant)])
    }

    pub(super) fn user_key(&self, user: Uuid) -> String {
        self.key("user", &[Id(user)])
    }

    pub(super) fn identity_key(&self, issuer: &str, subject: &str) -> String {
        self.key("identity", &[Escaped(issuer), Escaped(subject)])
    }

    pub(super) fn membership_key(&self, tenant: Uuid, user: Uuid) -> String {
        self.key("membership", &[Id(tenant), Id(user)])
    }

    pub(super) fn device_key(&self, tenant: Uuid, device: Uuid) -> String {
        self.key("device", &[Id(tenant), Id(device)])
    }

    /// Ephemeral owner leases are incarnation-scoped and carry a Redis TTL.
    /// The key is deliberately separate from the durable device hash.
    pub(super) fn owner_key(&self, incarnation: &str, tenant: Uuid, device: Uuid) -> String {
        self.key(
            "coord:owner",
            &[Escaped(incarnation), Id(tenant), Id(device)],
        )
    }

    pub(super) fn owner_key_prefix(&self, incarnation: &str) -> String {
        self.key("coord:owner", &[Escaped(incarnation), Literal("")])
    }

    /// A relay process's liveness beacon (task row E1-14): ephemeral,
    /// incarnation-scoped, always written with a Redis TTL, and never an
    /// input to authorization, ownership, routing or trust.
    pub(super) fn relay_beacon_key(&self, incarnation: &str, node_id: &str) -> String {
        self.key("coord:beacon", &[Escaped(incarnation), Escaped(node_id)])
    }

    /// A relay node's boot fence (task row M6-C40): ephemeral,
    /// incarnation-scoped, always written with a Redis TTL.  It names the
    /// one boot of the node that may write an owner record; it is read only
    /// by the owner scripts and never for authorization, routing or trust.
    pub(super) fn node_fence_key(&self, incarnation: &str, node_id: &str) -> String {
        self.key("coord:fence", &[Escaped(incarnation), Escaped(node_id)])
    }

    /// A relay's graceful-departure marker (task row E1-33): the beacon's
    /// key with a `departed` suffix, so it shares the beacon's family and
    /// incarnation/node scope.  Always written with a Redis TTL.
    pub(super) fn relay_departure_key(&self, incarnation: &str, node_id: &str) -> String {
        self.key(
            "coord:beacon",
            &[Escaped(incarnation), Escaped(node_id), Literal("departed")],
        )
    }

    pub(super) fn peer_lease_index_key(&self, incarnation: &str) -> String {
        if let Some(scope) = self.peer_lease_scope.as_deref() {
            return self.key(
                "coord:peer-leases",
                &[Escaped(incarnation), Escaped(scope), Literal("index")],
            );
        }
        self.key(
            "coord:peer-leases",
            &[Escaped(incarnation), Literal("index")],
        )
    }

    pub(super) fn peer_lease_key(&self, incarnation: &str, node_id: &str) -> String {
        if let Some(scope) = self.peer_lease_scope.as_deref() {
            return self.key(
                "coord:peer-lease",
                &[Escaped(incarnation), Escaped(scope), Escaped(node_id)],
            );
        }
        self.key(
            "coord:peer-lease",
            &[Escaped(incarnation), Escaped(node_id)],
        )
    }

    pub(super) fn peer_lease_revision_key(&self) -> String {
        self.key("coord:peer-lease-revision", &[])
    }

    /// Epoch counters are durable coordination fences.  They have no TTL and
    /// are intentionally independent of deployment incarnation.
    pub(super) fn owner_epoch_key(&self, tenant: Uuid, device: Uuid) -> String {
        self.key("coord:epoch", &[Id(tenant), Id(device)])
    }

    pub(super) fn attachment_ticket_key(
        &self,
        incarnation: &str,
        tenant: Uuid,
        device: Uuid,
        digest: &str,
    ) -> String {
        self.key(
            "coord:ticket",
            &[
                Escaped(incarnation),
                Id(tenant),
                Id(device),
                Literal(digest),
            ],
        )
    }

    pub(super) fn attachment_ticket_index_key(
        &self,
        incarnation: &str,
        tenant: Uuid,
        device: Uuid,
    ) -> String {
        self.key(
            "coord:tickets",
            &[Escaped(incarnation), Id(tenant), Id(device)],
        )
    }

    pub(super) fn credential_key(&self, tenant: Uuid, device: Uuid, credential: Uuid) -> String {
        self.key("credential", &[Id(tenant), Id(device), Id(credential)])
    }

    pub(super) fn service_key(&self, tenant: Uuid, device: Uuid, service: Uuid) -> String {
        self.key("service", &[Id(tenant), Id(device), Id(service)])
    }

    pub(super) fn grant_key(
        &self,
        tenant: Uuid,
        principal: Uuid,
        device: Uuid,
        service: Uuid,
    ) -> String {
        self.key(
            "grant",
            &[Id(tenant), Id(principal), Id(device), Id(service)],
        )
    }

    pub(super) fn tenants_index(&self) -> String {
        self.key("idx:tenants", &[])
    }

    pub(super) fn users_index(&self) -> String {
        self.key("idx:users", &[])
    }

    pub(super) fn identities_index(&self) -> String {
        self.key("idx:identities", &[])
    }

    pub(super) fn memberships_index(&self, tenant: Uuid) -> String {
        self.key("idx:memberships", &[Id(tenant)])
    }

    pub(super) fn user_tenants_index(&self, user: Uuid) -> String {
        self.key("idx:user_tenants", &[Id(user)])
    }

    pub(super) fn devices_index(&self, tenant: Uuid) -> String {
        self.key("idx:devices", &[Id(tenant)])
    }

    pub(super) fn credentials_index(&self, tenant: Uuid, device: Uuid) -> String {
        self.key("idx:credentials", &[Id(tenant), Id(device)])
    }

    pub(super) fn exit_node_group_key(&self, tenant: Uuid, service: Uuid, group: Uuid) -> String {
        self.key("idx:exit_node_group", &[Id(tenant), Id(service), Id(group)])
    }

    pub(super) fn services_index(&self, tenant: Uuid, device: Uuid) -> String {
        self.key("idx:services", &[Id(tenant), Id(device)])
    }

    pub(super) fn grants_device_index(&self, tenant: Uuid, device: Uuid) -> String {
        self.key("idx:grants_device", &[Id(tenant), Id(device)])
    }

    pub(super) fn active_incarnation_key(&self) -> String {
        self.key("meta:active_incarnation", &[])
    }

    pub(super) fn redis_run_id_key(&self) -> String {
        self.key("meta:redis_run_id", &[])
    }

    /// The single relay's continuity token (M6-C65): a random value the
    /// serving relay rewrites periodically and remembers, so that after a
    /// Redis restart it can tell whether Redis still holds its last
    /// acknowledged write.
    pub(super) fn continuity_key(&self) -> String {
        self.key("meta:continuity", &[])
    }

    /// Live concurrency fence for recovery and group index completeness.
    /// This is never an external checkpoint or rollback authority.
    pub(super) fn catalog_generation_key(&self) -> String {
        self.key("meta:catalog_generation", &[])
    }

    pub(super) fn fixture_seed_guard_key(&self) -> String {
        self.key("meta:fixture_seeded", &[])
    }

    pub(super) fn signed_membership_directory_key(&self) -> String {
        self.key("membership:operator:directory", &[])
    }

    pub(super) fn fingerprint_index(&self, fingerprint: &str) -> String {
        self.key("idx:fingerprint", &[Literal(fingerprint)])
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

#[cfg(test)]
pub(super) fn key_component(value: &str) -> String {
    let part = Escaped(value);
    let mut result = String::with_capacity(part.len());
    part.append_to(&mut result);
    result
}

#[test]
fn key_layout_preserves_utf8_escapes_and_literal_fields() {
    let prefix = "catalog:test_ns:";
    let id = Uuid::from_u128(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210);
    let incarnation = Escaped("rc:1_é");
    let owner_prefix = build_key(prefix, "coord:owner", &[incarnation, Literal("")]);
    assert_eq!(owner_prefix, "catalog:test_ns:coord:owner:rc_3a1_5f_c3_a9:");
    assert_eq!(
        build_key(prefix, "coord:owner", &[incarnation, Id(id), Id(id)]),
        format!("{owner_prefix}{id}:{id}")
    );
    assert_eq!(
        build_key(
            prefix,
            "coord:ticket",
            &[incarnation, Id(id), Id(id), Literal("123_456")]
        ),
        format!("{prefix}coord:ticket:rc_3a1_5f_c3_a9:{id}:{id}:123_456")
    );
    assert_eq!(
        build_key(
            prefix,
            "identity",
            &[Escaped("https://issuer.example"), Escaped("A_2f/z-.")]
        ),
        "catalog:test_ns:identity:https_3a_2f_2fissuer.example:A_5f2f_2fz-."
    );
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
