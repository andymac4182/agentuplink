//! Pure, bounded M7 coordination helpers.
//!
//! This module deliberately has no dependency on the future `tunnel-cluster`
//! crate.  It owns the catalog-side wire/schema limits and the opaque ticket
//! digest helper; signature verification of membership bytes belongs to that
//! higher-level cluster crate.

use crate::{
    CatalogError,
    memory::valid_fingerprint,
    types::{AttachmentTicketBinding, AttachmentTicketIssueRequest, MAX_SIGNED_MEMBERSHIP_BYTES},
};
use chrono::{DateTime, Duration, Utc};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub(crate) const MAX_TICKET_LIFETIME: Duration = Duration::seconds(30);
pub(crate) const MAX_TICKET_FIELD_BYTES: usize = 128;
pub(crate) const MAX_TICKET_PURPOSE_BYTES: usize = 64;
pub(crate) const MAX_TICKET_TOKEN_BYTES: usize = 256;
pub(crate) const MEMBERSHIP_TTL_SECONDS: usize = 60;

pub(crate) fn validate_ticket_issue(
    request: &AttachmentTicketIssueRequest,
    configured_incarnation: &str,
    now: DateTime<Utc>,
) -> Result<(), CatalogError> {
    validate_binding(
        &request.binding(),
        configured_incarnation,
        request.tenant_id,
        request.device_id,
    )?;
    if request.expires_at <= now || request.expires_at - now > MAX_TICKET_LIFETIME {
        return Err(CatalogError::InvalidInput("attachment ticket expiry"));
    }
    Ok(())
}

pub(crate) fn validate_ticket_consume(
    binding: &AttachmentTicketBinding,
    configured_incarnation: &str,
    ticket: &str,
) -> Result<(), CatalogError> {
    validate_binding(
        binding,
        configured_incarnation,
        binding.tenant_id,
        binding.device_id,
    )?;
    if ticket.len() > MAX_TICKET_TOKEN_BYTES
        || ticket.len() < 64
        || !ticket.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(CatalogError::InvalidInput("attachment ticket"));
    }
    Ok(())
}

pub(crate) fn validate_binding(
    binding: &AttachmentTicketBinding,
    configured_incarnation: &str,
    tenant_id: Uuid,
    device_id: Uuid,
) -> Result<(), CatalogError> {
    if binding.tenant_id != tenant_id
        || binding.device_id != device_id
        || binding.owner.tenant_id != tenant_id
        || binding.owner.device_id != device_id
        || binding.owner.deployment_incarnation != configured_incarnation
    {
        return Err(CatalogError::InvalidOwner);
    }
    if !valid_fingerprint(&binding.spki_fingerprint) {
        return Err(CatalogError::InvalidInput("attachment SPKI fingerprint"));
    }
    validate_identifier(&binding.owner.node_id, MAX_TICKET_FIELD_BYTES)?;
    validate_identifier(&binding.owner.boot_id, MAX_TICKET_FIELD_BYTES)?;
    validate_identifier(&binding.owner.session_id, MAX_TICKET_FIELD_BYTES)?;
    validate_identifier(
        &binding.owner.deployment_incarnation,
        MAX_TICKET_FIELD_BYTES,
    )?;
    validate_identifier(&binding.connection_id, MAX_TICKET_FIELD_BYTES)?;
    validate_identifier(&binding.purpose, MAX_TICKET_PURPOSE_BYTES)?;
    validate_identifier(&binding.binding_digest, MAX_TICKET_FIELD_BYTES)?;
    if binding.owner.epoch == 0 {
        return Err(CatalogError::InvalidOwner);
    }
    Ok(())
}

/// Validate one relay liveness beacon write against the configured
/// incarnation and the accepted lifetime bounds.
pub(crate) fn validate_relay_beacon(
    beacon: &crate::RelayBeacon,
    ttl: std::time::Duration,
) -> Result<(), CatalogError> {
    validate_relay_beacon_identity(beacon)?;
    if !(crate::MIN_RELAY_BEACON_TTL..=crate::MAX_RELAY_BEACON_TTL).contains(&ttl) {
        return Err(CatalogError::InvalidInput("relay beacon lifetime"));
    }
    Ok(())
}

/// Validate one node-fence write (task row M6-C40).
pub(crate) fn validate_node_fence(
    boot: &crate::RelayBeacon,
    ttl: std::time::Duration,
) -> Result<(), CatalogError> {
    validate_relay_beacon_identity(boot)?;
    if !(crate::MIN_NODE_FENCE_TTL..=crate::MAX_NODE_FENCE_TTL).contains(&ttl) {
        return Err(CatalogError::InvalidInput("node fence lifetime"));
    }
    Ok(())
}

pub(crate) fn validate_relay_beacon_identity(
    beacon: &crate::RelayBeacon,
) -> Result<(), CatalogError> {
    validate_identifier(&beacon.deployment_incarnation, MAX_BEACON_IDENTIFIER_BYTES)?;
    validate_identifier(&beacon.node_id, MAX_BEACON_IDENTIFIER_BYTES)?;
    validate_identifier(&beacon.boot_id, MAX_BEACON_IDENTIFIER_BYTES)
}

/// The identifier bound the owner token's node and boot fields already use.
pub(crate) const MAX_BEACON_IDENTIFIER_BYTES: usize = 128;

pub(crate) fn validate_membership_bytes(bytes: &[u8]) -> Result<(), CatalogError> {
    if bytes.is_empty() || bytes.len() > MAX_SIGNED_MEMBERSHIP_BYTES {
        return Err(CatalogError::InvalidInput("signed membership size"));
    }
    Ok(())
}

pub(crate) fn validate_identifier(value: &str, max_bytes: usize) -> Result<(), CatalogError> {
    if value.trim().is_empty() || value.len() > max_bytes {
        return Err(CatalogError::InvalidInput("cluster identifier"));
    }
    Ok(())
}

/// Generate a 32-byte opaque ticket from two UUID v4 values (244 random bits).
/// UUID v4 uses the operating system random
/// source through the already pinned `uuid` dependency; no ticket bytes are
/// sent to Redis.
pub(crate) fn generate_ticket() -> String {
    let mut bytes = [0_u8; 32];
    let first = Uuid::new_v4();
    let second = Uuid::new_v4();
    bytes[..16].copy_from_slice(first.as_bytes());
    bytes[16..].copy_from_slice(second.as_bytes());
    hex_encode(&bytes)
}

/// Compute the catalog locator digest (64 lowercase hex SHA-256 digits) for an
/// opaque attachment ticket. Only the digest is stored or routed; callers must
/// still present the opaque value to the catalog's atomic consume operation.
#[must_use]
pub fn ticket_digest(ticket: &str) -> String {
    let digest = Sha256::digest(ticket.as_bytes());
    hex_encode(&digest)
}

/// Check whether `locator_digest` is a canonical 64-character lowercase hex
/// SHA-256 digest matching `ticket`.
#[must_use]
pub fn attachment_locator_matches(ticket: &str, locator_digest: &str) -> bool {
    locator_digest.len() == 64
        && locator_digest
            .as_bytes()
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        && locator_digest == ticket_digest(ticket)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::{attachment_locator_matches, ticket_digest};

    #[test]
    fn sha256_matches_standard_empty_vector() {
        assert_eq!(
            ticket_digest(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn sha256_matches_standard_abc_vector() {
        assert_eq!(
            ticket_digest("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn attachment_locator_matches_requires_canonical_lowercase_hex_digest() {
        let ticket = "opaque-attachment-ticket-01";
        let digest = ticket_digest(ticket);
        assert!(attachment_locator_matches(ticket, &digest));
        assert!(!attachment_locator_matches("other-ticket", &digest));
        assert!(!attachment_locator_matches(ticket, &digest.to_uppercase()));
        assert!(!attachment_locator_matches(ticket, &digest[..63]));
        assert!(!attachment_locator_matches(ticket, &format!("{digest}0")));
        let mut non_hex = digest.into_bytes();
        non_hex[0] = b'g';
        assert!(!attachment_locator_matches(
            ticket,
            std::str::from_utf8(&non_hex).unwrap()
        ));
    }
}
