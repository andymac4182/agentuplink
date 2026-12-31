//! Device owner leases, attachment tickets, node fences, relay beacons and
//! presence, and authority health/time reads.

use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use uuid::Uuid;

use super::{
    CURRENT_OWNER_SCRIPT, LUA_DECIMAL_HELPERS, MAX_IDENTIFIER_BYTES, MAX_TICKET_INDEX_ITEMS,
    NAMESPACE_UNBOUND, RUN_BINDING_CHANGED, RedisCatalog, SCRIPT_CLAIM_OWNER_BODY,
    SCRIPT_CLEAR_NODE_FENCE, SCRIPT_CLEAR_RELAY_BEACON, SCRIPT_CLEAR_RELAY_DEPARTURE,
    SCRIPT_CONSUME_ATTACHMENT_TICKET, SCRIPT_ESTABLISH_NODE_FENCE, SCRIPT_ISSUE_ATTACHMENT_TICKET,
    SCRIPT_PUBLISH_RELAY_DEPARTURE, SCRIPT_READ_NODE_FENCE, SCRIPT_READ_RELAY_BEACON,
    SCRIPT_READ_RELAY_PRESENCE, SCRIPT_REFRESH_NODE_FENCE, SCRIPT_REFRESH_RELAY_BEACON,
    SCRIPT_RELEASE_OWNER, bound_run_id, datetime_micros, parse_datetime_micros, parse_owner_reply,
    parse_u64_decimal, parse_uuid, renewals, validate_identifier,
};
use crate::{
    AttachmentTicket, AttachmentTicketConsumeRequest, AttachmentTicketIssueRequest, CatalogError,
    ConsumedAttachmentTicket, OwnerClaim, OwnerClaimRequest, OwnerToken, cluster,
    error::CatalogConnectionFailure,
};

impl RedisCatalog {
    pub(super) async fn claim_owner_op(
        &self,
        request: &OwnerClaimRequest,
    ) -> Result<OwnerClaim, CatalogError> {
        let incarnation = self.configured_incarnation()?;
        if incarnation != request.deployment_incarnation {
            return Err(CatalogError::InvalidOwner);
        }
        validate_identifier(&request.deployment_incarnation, MAX_IDENTIFIER_BYTES)?;
        validate_identifier(&request.node_id, MAX_IDENTIFIER_BYTES)?;
        validate_identifier(&request.boot_id, MAX_IDENTIFIER_BYTES)?;
        validate_identifier(&request.session_id, MAX_IDENTIFIER_BYTES)?;
        let now = Utc::now();
        let max_lease = ChronoDuration::seconds(30);
        if request.lease_expires_at <= now || request.lease_expires_at - now > max_lease {
            return Err(CatalogError::InvalidOwner);
        }
        let lease_us = datetime_micros(request.lease_expires_at)?;
        let reply: Vec<String> = self
            .eval_owner_write(
                request.device_id,
                &format!("{LUA_DECIMAL_HELPERS}{SCRIPT_CLAIM_OWNER_BODY}"),
                &[
                    self.owner_key(incarnation, request.tenant_id, request.device_id),
                    self.owner_epoch_key(request.tenant_id, request.device_id),
                    self.device_key(request.tenant_id, request.device_id),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                    self.catalog_generation_key(),
                    self.node_fence_key(incarnation, &request.node_id),
                ],
                &[
                    incarnation.to_owned(),
                    bound_run_id().to_owned(),
                    request.node_id.clone(),
                    request.boot_id.clone(),
                    request.session_id.clone(),
                    lease_us.to_string(),
                ],
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("none") => Err(CatalogError::NotFound),
            Some("busy") => Err(CatalogError::OwnerBusy),
            Some("fenced") => Err(CatalogError::Conflict(crate::NODE_FENCED)),
            Some("incarnation") => Err(CatalogError::Conflict("active deployment incarnation")),
            Some("authority") => Err(CatalogError::Conflict("Redis authority run")),
            Some("missing_epoch") => Err(CatalogError::Conflict("missing owner epoch")),
            Some("overflow") => Err(CatalogError::RevisionOverflow),
            Some("ok") if reply.len() == 3 => Ok(OwnerClaim {
                token: OwnerToken {
                    deployment_incarnation: request.deployment_incarnation.clone(),
                    tenant_id: request.tenant_id,
                    device_id: request.device_id,
                    node_id: request.node_id.clone(),
                    boot_id: request.boot_id.clone(),
                    session_id: request.session_id.clone(),
                    epoch: parse_u64_decimal(&reply[1])?,
                },
                lease_expires_at: parse_datetime_micros(&reply[2])?,
            }),
            _ => Err(CatalogError::Serialization(
                "invalid Redis owner claim reply".into(),
            )),
        }
    }

    pub(super) async fn renew_owner_op(
        &self,
        token: &OwnerToken,
        lease_expires_at: DateTime<Utc>,
    ) -> Result<bool, CatalogError> {
        let incarnation = self.configured_incarnation()?;
        if incarnation != token.deployment_incarnation {
            return Ok(false);
        }
        validate_identifier(&token.deployment_incarnation, MAX_IDENTIFIER_BYTES)?;
        validate_identifier(&token.node_id, MAX_IDENTIFIER_BYTES)?;
        validate_identifier(&token.boot_id, MAX_IDENTIFIER_BYTES)?;
        validate_identifier(&token.session_id, MAX_IDENTIFIER_BYTES)?;
        let now = Utc::now();
        if lease_expires_at <= now || lease_expires_at - now > ChronoDuration::seconds(30) {
            return Err(CatalogError::InvalidOwner);
        }
        self.shared
            .renewals
            .renew(
                renewals::Holder {
                    keys: [
                        self.active_incarnation_key(),
                        self.redis_run_id_key(),
                        self.node_fence_key(incarnation, &token.node_id),
                    ],
                    args: [
                        incarnation.to_owned(),
                        bound_run_id().to_owned(),
                        token.node_id.clone(),
                        token.boot_id.clone(),
                    ],
                },
                [
                    self.owner_key(incarnation, token.tenant_id, token.device_id),
                    self.device_key(token.tenant_id, token.device_id),
                ],
                [
                    token.epoch.to_string(),
                    token.session_id.clone(),
                    datetime_micros(lease_expires_at)?.to_string(),
                ],
            )
            .await
    }

    pub(super) async fn release_owner_op(&self, token: &OwnerToken) -> Result<bool, CatalogError> {
        let incarnation = self.configured_incarnation()?;
        if incarnation != token.deployment_incarnation {
            return Ok(false);
        }
        validate_identifier(&token.deployment_incarnation, MAX_IDENTIFIER_BYTES)?;
        validate_identifier(&token.node_id, MAX_IDENTIFIER_BYTES)?;
        validate_identifier(&token.boot_id, MAX_IDENTIFIER_BYTES)?;
        validate_identifier(&token.session_id, MAX_IDENTIFIER_BYTES)?;
        let reply: Vec<String> = self
            .eval_owner_write(
                token.device_id,
                SCRIPT_RELEASE_OWNER,
                &[
                    self.owner_key(incarnation, token.tenant_id, token.device_id),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                    self.node_fence_key(incarnation, &token.node_id),
                ],
                &[
                    incarnation.to_owned(),
                    bound_run_id().to_owned(),
                    token.epoch.to_string(),
                    token.node_id.clone(),
                    token.boot_id.clone(),
                    token.session_id.clone(),
                ],
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("ok") => Ok(true),
            Some("fenced") => Err(CatalogError::Conflict(crate::NODE_FENCED)),
            Some("stale") | Some("incarnation") => Ok(false),
            Some("authority") => Ok(false),
            _ => Err(CatalogError::Serialization(
                "invalid Redis owner release reply".into(),
            )),
        }
    }

    pub(super) async fn current_owner_op(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        _at: DateTime<Utc>,
    ) -> Result<Option<OwnerClaim>, CatalogError> {
        let incarnation = self.configured_incarnation()?;
        let reply: Vec<String> = self
            .shared
            .connection
            .query_evalsha(
                &CURRENT_OWNER_SCRIPT,
                &[
                    self.owner_key(incarnation, tenant_id, device_id),
                    self.device_key(tenant_id, device_id),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                ],
                &[incarnation.to_owned(), bound_run_id().to_owned()],
            )
            .await?;
        parse_owner_reply(&reply, incarnation, tenant_id, device_id)
    }

    pub(super) async fn issue_attachment_ticket_op(
        &self,
        request: &AttachmentTicketIssueRequest,
    ) -> Result<AttachmentTicket, CatalogError> {
        let incarnation = self.configured_incarnation()?;
        if incarnation != request.owner.deployment_incarnation {
            return Err(CatalogError::InvalidOwner);
        }
        let now = Utc::now();
        cluster::validate_ticket_issue(request, incarnation, now)?;
        let ticket = cluster::generate_ticket();
        let digest = cluster::ticket_digest(&ticket);
        let expiry_us = datetime_micros(request.expires_at)?;
        let reply: Vec<String> = self
            .eval(
                SCRIPT_ISSUE_ATTACHMENT_TICKET,
                &[
                    self.owner_key(incarnation, request.tenant_id, request.device_id),
                    self.attachment_ticket_key(
                        incarnation,
                        request.tenant_id,
                        request.device_id,
                        &digest,
                    ),
                    self.attachment_ticket_index_key(
                        incarnation,
                        request.tenant_id,
                        request.device_id,
                    ),
                    self.device_key(request.tenant_id, request.device_id),
                    self.fingerprint_index(&request.spki_fingerprint),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                ],
                &[
                    incarnation.to_owned(),
                    bound_run_id().to_owned(),
                    request.owner.epoch.to_string(),
                    request.owner.node_id.clone(),
                    request.owner.boot_id.clone(),
                    request.owner.session_id.clone(),
                    request.spki_fingerprint.clone(),
                    request.generation.to_string(),
                    request.connection_id.clone(),
                    request.purpose.clone(),
                    request.binding_digest.clone(),
                    request.tenant_id.to_string(),
                    request.device_id.to_string(),
                    expiry_us.to_string(),
                    digest.clone(),
                    MAX_TICKET_INDEX_ITEMS.to_string(),
                ],
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("ok") => Ok(AttachmentTicket {
                ticket,
                locator: crate::AttachmentTicketLocator {
                    tenant_id: request.tenant_id,
                    device_id: request.device_id,
                    digest,
                },
                expires_at: request.expires_at,
            }),
            Some("busy") => Err(CatalogError::InvalidOwner),
            Some("bound") => Err(CatalogError::Conflict("attachment ticket bound")),
            Some("collision") => Err(CatalogError::Conflict("attachment ticket collision")),
            Some("incarnation") => Err(CatalogError::Conflict("active deployment incarnation")),
            Some("authority") => Err(CatalogError::Conflict("Redis authority run")),
            Some("stale") => Err(CatalogError::StaleOwner),
            _ => Err(CatalogError::Serialization(
                "invalid Redis attachment ticket issue reply".into(),
            )),
        }
    }

    pub(super) async fn consume_attachment_ticket_op(
        &self,
        request: &AttachmentTicketConsumeRequest,
    ) -> Result<ConsumedAttachmentTicket, CatalogError> {
        let incarnation = self.configured_incarnation()?;
        if incarnation != request.owner.deployment_incarnation {
            return Err(CatalogError::InvalidOwner);
        }
        let binding = request.binding();
        cluster::validate_ticket_consume(&binding, incarnation, &request.ticket)?;
        let digest = cluster::ticket_digest(&request.ticket);
        let reply: Vec<String> = self
            .eval(
                SCRIPT_CONSUME_ATTACHMENT_TICKET,
                &[
                    self.attachment_ticket_key(
                        incarnation,
                        request.tenant_id,
                        request.device_id,
                        &digest,
                    ),
                    self.attachment_ticket_index_key(
                        incarnation,
                        request.tenant_id,
                        request.device_id,
                    ),
                    self.owner_key(incarnation, request.tenant_id, request.device_id),
                    self.device_key(request.tenant_id, request.device_id),
                    self.fingerprint_index(&request.spki_fingerprint),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                ],
                &[
                    incarnation.to_owned(),
                    bound_run_id().to_owned(),
                    request.owner.epoch.to_string(),
                    request.owner.node_id.clone(),
                    request.owner.boot_id.clone(),
                    request.owner.session_id.clone(),
                    request.spki_fingerprint.clone(),
                    request.generation.to_string(),
                    request.connection_id.clone(),
                    request.purpose.clone(),
                    request.binding_digest.clone(),
                    request.tenant_id.to_string(),
                    request.device_id.to_string(),
                    digest,
                ],
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("ok") if reply.len() == 14 => Ok(ConsumedAttachmentTicket {
                binding: crate::AttachmentTicketBinding {
                    tenant_id: parse_uuid(&reply[1])?,
                    device_id: parse_uuid(&reply[2])?,
                    spki_fingerprint: reply[3].clone(),
                    owner: OwnerToken {
                        deployment_incarnation: reply[4].clone(),
                        tenant_id: parse_uuid(&reply[1])?,
                        device_id: parse_uuid(&reply[2])?,
                        node_id: reply[5].clone(),
                        boot_id: reply[6].clone(),
                        session_id: reply[7].clone(),
                        epoch: parse_u64_decimal(&reply[8])?,
                    },
                    generation: parse_u64_decimal(&reply[9])?,
                    connection_id: reply[10].clone(),
                    purpose: reply[11].clone(),
                    binding_digest: reply[12].clone(),
                },
                expires_at: parse_datetime_micros(&reply[13])?,
            }),
            Some("missing") | Some("spent") | Some("expired") | Some("mismatch")
            | Some("stale") | Some("incarnation") | Some("authority") => {
                Err(CatalogError::Unauthorized)
            }
            _ => Err(CatalogError::Serialization(
                "invalid Redis attachment ticket consume reply".into(),
            )),
        }
    }

    pub(super) async fn check_authority_op(&self) -> Result<(), CatalogError> {
        if self.deployment_incarnation.is_some() {
            // Keep the refusal's class (`unbound`, `run_changed`) visible to
            // `CatalogConnectionFailure::classify`.
            return self
                .ensure_active_incarnation_classified()
                .await
                .map_err(|(error, class)| match class {
                    Some(CatalogConnectionFailure::Unbound) => {
                        CatalogError::Conflict(NAMESPACE_UNBOUND)
                    }
                    Some(CatalogConnectionFailure::RunChanged) => {
                        CatalogError::Conflict(RUN_BINDING_CHANGED)
                    }
                    _ => error,
                });
        }
        self.shared
            .connection
            .query::<String>(&super::command::command("PING"))
            .await
            .map(drop)
    }

    /// The startup fence swap (task row M6-C40): one unconditional
    /// `SET ... PX` in a script that also runs the incarnation and Redis-run
    /// checks, on the catalog lane.  Repeating it for the same boot changes
    /// nothing, so the caller may retry a lost reply.
    pub(super) async fn establish_node_fence_op(
        &self,
        boot: &crate::RelayBeacon,
        ttl: Duration,
    ) -> Result<(), CatalogError> {
        cluster::validate_node_fence(boot, ttl)?;
        let incarnation = self.configured_incarnation()?;
        if incarnation != boot.deployment_incarnation {
            return Err(CatalogError::Conflict("active deployment incarnation"));
        }
        let reply: Vec<String> = self
            .eval(
                SCRIPT_ESTABLISH_NODE_FENCE,
                &[
                    self.node_fence_key(incarnation, &boot.node_id),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                ],
                &[
                    incarnation.to_owned(),
                    bound_run_id().to_owned(),
                    boot.boot_id.clone(),
                    ttl.as_millis().to_string(),
                ],
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("ok") => Ok(()),
            Some("incarnation") => Err(CatalogError::Conflict("active deployment incarnation")),
            Some("authority") => Err(CatalogError::Conflict("Redis authority run")),
            _ => Err(CatalogError::Serialization(
                "invalid Redis node fence establish reply".into(),
            )),
        }
    }

    /// Compare-and-extend on a maintenance lane.  It writes the value only
    /// when no fence exists; another boot's fence is never replaced.
    pub(super) async fn refresh_node_fence_op(
        &self,
        boot: &crate::RelayBeacon,
        ttl: Duration,
    ) -> Result<crate::NodeFenceState, CatalogError> {
        cluster::validate_node_fence(boot, ttl)?;
        let incarnation = self.configured_incarnation()?;
        if incarnation != boot.deployment_incarnation {
            return Err(CatalogError::Conflict("active deployment incarnation"));
        }
        let reply: Vec<String> = self
            .eval_maintenance(
                SCRIPT_REFRESH_NODE_FENCE,
                &[
                    self.node_fence_key(incarnation, &boot.node_id),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                ],
                &[
                    incarnation.to_owned(),
                    bound_run_id().to_owned(),
                    boot.boot_id.clone(),
                    ttl.as_millis().to_string(),
                ],
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("held") => Ok(crate::NodeFenceState::Held),
            Some("fenced") => Ok(crate::NodeFenceState::Fenced),
            Some("incarnation") => Err(CatalogError::Conflict("active deployment incarnation")),
            Some("authority") => Err(CatalogError::Conflict("Redis authority run")),
            _ => Err(CatalogError::Serialization(
                "invalid Redis node fence refresh reply".into(),
            )),
        }
    }

    /// One `SET ... PX` on a maintenance lane, refused unless the configured
    /// incarnation is active on the bound Redis run (task row E1-14).  The
    /// write is never replayed: the caller refreshes again on its own period.
    pub(super) async fn refresh_relay_beacon_op(
        &self,
        beacon: &crate::RelayBeacon,
        ttl: Duration,
    ) -> Result<(), CatalogError> {
        cluster::validate_relay_beacon(beacon, ttl)?;
        let incarnation = self.configured_incarnation()?;
        if incarnation != beacon.deployment_incarnation {
            return Err(CatalogError::Conflict("active deployment incarnation"));
        }
        let reply: Vec<String> = self
            .eval_maintenance(
                SCRIPT_REFRESH_RELAY_BEACON,
                &[
                    self.relay_beacon_key(incarnation, &beacon.node_id),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                    self.relay_departure_key(incarnation, &beacon.node_id),
                    self.node_fence_key(incarnation, &beacon.node_id),
                ],
                &[
                    incarnation.to_owned(),
                    bound_run_id().to_owned(),
                    beacon.boot_id.clone(),
                    ttl.as_millis().to_string(),
                ],
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("ok") => Ok(()),
            Some("fenced") => Err(CatalogError::Conflict(crate::NODE_FENCED)),
            Some("departed") => Err(CatalogError::Conflict(crate::RELAY_DEPARTED)),
            Some("incarnation") => Err(CatalogError::Conflict("active deployment incarnation")),
            Some("authority") => Err(CatalogError::Conflict("Redis authority run")),
            _ => Err(CatalogError::Serialization(
                "invalid Redis relay beacon refresh reply".into(),
            )),
        }
    }

    /// One bounded read on the catalog lane.  Only an authority that answers
    /// for the active incarnation on the bound run can report a beacon
    /// absent; every refusal is an error, never absence.
    pub(super) async fn read_relay_beacon_op(
        &self,
        deployment_incarnation: &str,
        node_id: &str,
    ) -> Result<Option<String>, CatalogError> {
        cluster::validate_identifier(deployment_incarnation, MAX_IDENTIFIER_BYTES)?;
        cluster::validate_identifier(node_id, MAX_IDENTIFIER_BYTES)?;
        let incarnation = self.configured_incarnation()?;
        if incarnation != deployment_incarnation {
            return Err(CatalogError::Conflict("active deployment incarnation"));
        }
        let reply: Vec<String> = self
            .eval(
                SCRIPT_READ_RELAY_BEACON,
                &[
                    self.relay_beacon_key(incarnation, node_id),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                ],
                &[incarnation.to_owned(), bound_run_id().to_owned()],
            )
            .await?;
        match reply.as_slice() {
            [status] if status == "absent" => Ok(None),
            [status, boot_id] if status == "present" && !boot_id.is_empty() => {
                Ok(Some(boot_id.clone()))
            }
            [status] if status == "incarnation" => {
                Err(CatalogError::Conflict("active deployment incarnation"))
            }
            [status] if status == "authority" => Err(CatalogError::Conflict("Redis authority run")),
            _ => Err(CatalogError::Serialization(
                "invalid Redis relay beacon read reply".into(),
            )),
        }
    }

    /// Compare-and-delete on a maintenance lane: only this exact boot's
    /// beacon is removed.
    /// Read-only, on a maintenance lane.
    pub(super) async fn read_node_fence_op(
        &self,
        boot: &crate::RelayBeacon,
    ) -> Result<crate::NodeFenceState, CatalogError> {
        cluster::validate_relay_beacon_identity(boot)?;
        let incarnation = self.configured_incarnation()?;
        if incarnation != boot.deployment_incarnation {
            return Err(CatalogError::Conflict("active deployment incarnation"));
        }
        let reply: Vec<String> = self
            .eval_maintenance(
                SCRIPT_READ_NODE_FENCE,
                &[
                    self.node_fence_key(incarnation, &boot.node_id),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                ],
                &[
                    incarnation.to_owned(),
                    bound_run_id().to_owned(),
                    boot.boot_id.clone(),
                ],
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("held") => Ok(crate::NodeFenceState::Held),
            Some("fenced") => Ok(crate::NodeFenceState::Fenced),
            Some("incarnation") => Err(CatalogError::Conflict("active deployment incarnation")),
            Some("authority") => Err(CatalogError::Conflict("Redis authority run")),
            _ => Err(CatalogError::Serialization(
                "invalid Redis node fence read reply".into(),
            )),
        }
    }

    /// Compare-and-delete in one script on a maintenance lane.  Never
    /// replayed: a lost reply leaves the fence to its lifetime.
    pub(super) async fn clear_node_fence_op(
        &self,
        boot: &crate::RelayBeacon,
    ) -> Result<bool, CatalogError> {
        cluster::validate_relay_beacon_identity(boot)?;
        let incarnation = self.configured_incarnation()?;
        if incarnation != boot.deployment_incarnation {
            return Ok(false);
        }
        let reply: Vec<String> = self
            .eval_maintenance(
                SCRIPT_CLEAR_NODE_FENCE,
                &[
                    self.node_fence_key(incarnation, &boot.node_id),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                ],
                &[
                    incarnation.to_owned(),
                    bound_run_id().to_owned(),
                    boot.boot_id.clone(),
                ],
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("ok") => Ok(true),
            Some("stale") | Some("incarnation") | Some("authority") => Ok(false),
            _ => Err(CatalogError::Serialization(
                "invalid Redis node fence clear reply".into(),
            )),
        }
    }

    pub(super) async fn clear_relay_beacon_op(
        &self,
        beacon: &crate::RelayBeacon,
    ) -> Result<bool, CatalogError> {
        cluster::validate_relay_beacon_identity(beacon)?;
        let incarnation = self.configured_incarnation()?;
        if incarnation != beacon.deployment_incarnation {
            return Ok(false);
        }
        let reply: Vec<String> = self
            .eval_maintenance(
                SCRIPT_CLEAR_RELAY_BEACON,
                &[
                    self.relay_beacon_key(incarnation, &beacon.node_id),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                ],
                &[
                    incarnation.to_owned(),
                    bound_run_id().to_owned(),
                    beacon.boot_id.clone(),
                ],
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("ok") => Ok(true),
            Some("stale") | Some("incarnation") | Some("authority") => Ok(false),
            _ => Err(CatalogError::Serialization(
                "invalid Redis relay beacon clear reply".into(),
            )),
        }
    }

    /// Marker write and compare-and-delete of this boot's beacon in one
    /// script on a maintenance lane (task row E1-33).  Never replayed.
    pub(super) async fn publish_relay_departure_op(
        &self,
        beacon: &crate::RelayBeacon,
        ttl: Duration,
    ) -> Result<(), CatalogError> {
        cluster::validate_relay_beacon(beacon, ttl)?;
        let incarnation = self.configured_incarnation()?;
        if incarnation != beacon.deployment_incarnation {
            return Err(CatalogError::Conflict("active deployment incarnation"));
        }
        let reply: Vec<String> = self
            .eval_maintenance(
                SCRIPT_PUBLISH_RELAY_DEPARTURE,
                &[
                    self.relay_beacon_key(incarnation, &beacon.node_id),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                    self.relay_departure_key(incarnation, &beacon.node_id),
                    self.node_fence_key(incarnation, &beacon.node_id),
                ],
                &[
                    incarnation.to_owned(),
                    bound_run_id().to_owned(),
                    beacon.boot_id.clone(),
                    ttl.as_millis().to_string(),
                ],
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("ok") => Ok(()),
            Some("fenced") => Err(CatalogError::Conflict(crate::NODE_FENCED)),
            Some("incarnation") => Err(CatalogError::Conflict("active deployment incarnation")),
            Some("authority") => Err(CatalogError::Conflict("Redis authority run")),
            _ => Err(CatalogError::Serialization(
                "invalid Redis relay departure reply".into(),
            )),
        }
    }

    /// Unconditional delete of the node's marker on a maintenance lane,
    /// under the same incarnation and authority-run refusals.
    pub(super) async fn clear_relay_departure_op(
        &self,
        deployment_incarnation: &str,
        node_id: &str,
    ) -> Result<bool, CatalogError> {
        cluster::validate_identifier(deployment_incarnation, MAX_IDENTIFIER_BYTES)?;
        cluster::validate_identifier(node_id, MAX_IDENTIFIER_BYTES)?;
        let incarnation = self.configured_incarnation()?;
        if incarnation != deployment_incarnation {
            return Err(CatalogError::Conflict("active deployment incarnation"));
        }
        let reply: Vec<String> = self
            .eval_maintenance(
                SCRIPT_CLEAR_RELAY_DEPARTURE,
                &[
                    self.relay_departure_key(incarnation, node_id),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                ],
                &[incarnation.to_owned(), bound_run_id().to_owned()],
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("ok") => Ok(true),
            Some("none") => Ok(false),
            Some("incarnation") => Err(CatalogError::Conflict("active deployment incarnation")),
            Some("authority") => Err(CatalogError::Conflict("Redis authority run")),
            _ => Err(CatalogError::Serialization(
                "invalid Redis relay departure clear reply".into(),
            )),
        }
    }

    /// Beacon and departure marker in one bounded read on the catalog lane,
    /// under the same refusals as [`Self::read_relay_beacon`].
    pub(super) async fn read_relay_presence_op(
        &self,
        deployment_incarnation: &str,
        node_id: &str,
    ) -> Result<crate::RelayPresence, CatalogError> {
        cluster::validate_identifier(deployment_incarnation, MAX_IDENTIFIER_BYTES)?;
        cluster::validate_identifier(node_id, MAX_IDENTIFIER_BYTES)?;
        let incarnation = self.configured_incarnation()?;
        if incarnation != deployment_incarnation {
            return Err(CatalogError::Conflict("active deployment incarnation"));
        }
        let reply: Vec<String> = self
            .eval(
                SCRIPT_READ_RELAY_PRESENCE,
                &[
                    self.relay_beacon_key(incarnation, node_id),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                    self.relay_departure_key(incarnation, node_id),
                ],
                &[incarnation.to_owned(), bound_run_id().to_owned()],
            )
            .await?;
        let some = |value: &String| (!value.is_empty()).then(|| value.clone());
        match reply.as_slice() {
            [status, beacon, departed] if status == "ok" => Ok(crate::RelayPresence {
                beacon: some(beacon),
                departed: some(departed),
            }),
            [status] if status == "incarnation" => {
                Err(CatalogError::Conflict("active deployment incarnation"))
            }
            [status] if status == "authority" => Err(CatalogError::Conflict("Redis authority run")),
            _ => Err(CatalogError::Serialization(
                "invalid Redis relay presence reply".into(),
            )),
        }
    }

    /// Redis `TIME` on the catalog lane (M7-C175): the server clock every
    /// authority script compares a caller's timestamp with.
    pub(super) async fn authority_time_op(&self) -> Result<Option<DateTime<Utc>>, CatalogError> {
        let reply: Vec<String> = self
            .shared
            .connection
            .query(&super::command::command("TIME"))
            .await?;
        parse_authority_time(&reply).map(Some)
    }
}

pub(super) fn parse_authority_time(reply: &[String]) -> Result<DateTime<Utc>, CatalogError> {
    let invalid = || CatalogError::Serialization("invalid Redis TIME reply".into());
    let [seconds, micros] = reply else {
        return Err(invalid());
    };
    let seconds: i64 = seconds.parse().map_err(|_| invalid())?;
    let micros: u32 = micros.parse().map_err(|_| invalid())?;
    if micros >= 1_000_000 {
        return Err(invalid());
    }
    DateTime::<Utc>::from_timestamp(seconds, micros * 1_000).ok_or_else(invalid)
}
