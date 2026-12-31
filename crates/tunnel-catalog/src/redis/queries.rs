//! Authorization, identity resolution, device visibility, grant mutations,
//! and reply parsers.

use std::sync::atomic::Ordering;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use uuid::Uuid;

use super::{
    AUTHORIZE_SCRIPT, AUTHORIZED_OWNER_SCRIPT, AuthorityLane, DEVICE_CHALLENGE_SCRIPT,
    LIST_DEVICES_SCRIPT, LUA_DECIMAL_HELPERS, MAX_AUTHORITY_CALLER_LAG_US,
    MAX_AUTHORITY_CLOCK_SKEW_US, MAX_CLEANUP_KEYS, NamespaceReservation, RESOLVE_CONSUMER_SCRIPT,
    RESOLVE_DEVICE_SCRIPT, RedisCatalog, SCRIPT_REVOKE_CREDENTIAL_BODY, SCRIPT_REVOKE_DEVICE_BODY,
    SCRIPT_REVOKE_GRANT_BODY, SCRIPT_UPSERT_GRANT_BODY, VISIBLE_GRANT_SCRIPT, bool_string,
    bound_run_id, datetime_micros, is_fixture_namespace, optional_datetime, parse_datetime_micros,
    parse_u64_decimal, parse_uuid, validate_fixture,
};
use crate::{
    AuthenticatedConsumer, CatalogError, CatalogFixture, DeviceChallengeSnapshot, DeviceIdentity,
    DeviceListFilter, DeviceSummary, GrantSnapshot, GrantSpec, OwnerClaim, OwnerToken,
    ServiceRecord, memory::valid_fingerprint, types::valid_principal_identity,
};

impl RedisCatalog {
    pub(super) fn visibility_args(
        &self,
        principal: &AuthenticatedConsumer,
        filter: &DeviceListFilter,
        at: DateTime<Utc>,
        requested_device: Option<Uuid>,
    ) -> Result<[String; 12], CatalogError> {
        let mut args = self.visibility_filter_args(filter, at, requested_device)?;
        args[1] = principal.tenant_id.to_string();
        args[2] = principal.principal_id.to_string();
        Ok(args)
    }

    // Selection can fill the tenant and principal from a Redis lookup
    // performed in the same script as visibility.
    pub(super) fn visibility_filter_args(
        &self,
        filter: &DeviceListFilter,
        at: DateTime<Utc>,
        requested_device: Option<Uuid>,
    ) -> Result<[String; 12], CatalogError> {
        let at_us = datetime_micros(at)?;
        Ok([
            self.prefix.to_string(),
            String::new(),
            String::new(),
            filter
                .service_id
                .map_or_else(String::new, |id| id.to_string()),
            filter
                .owner_user_id
                .map_or_else(String::new, |id| id.to_string()),
            bool_string(filter.include_inactive).into(),
            at_us.to_string(),
            self.max_list_items.to_string(),
            (self.max_list_items.saturating_mul(32)).to_string(),
            MAX_AUTHORITY_CLOCK_SKEW_US.to_string(),
            MAX_AUTHORITY_CALLER_LAG_US.to_string(),
            requested_device.map_or_else(String::new, |id| id.to_string()),
        ])
    }

    pub(super) async fn read_visible_devices(
        &self,
        principal: &AuthenticatedConsumer,
        filter: &DeviceListFilter,
        at: DateTime<Utc>,
        requested_device: Option<Uuid>,
        group: Option<Uuid>,
    ) -> Result<Vec<DeviceSummary>, CatalogError> {
        let args = self.visibility_args(principal, filter, at, requested_device)?;
        let mut keys = vec![
            self.tenant_key(principal.tenant_id),
            self.membership_key(principal.tenant_id, principal.principal_id),
        ];
        if let (Some(service), Some(group)) = (filter.service_id, group) {
            keys.push(self.exit_node_group_key(principal.tenant_id, service, group));
        }
        let reply: Vec<String> = self
            .shared
            .connection
            .query_evalsha(&LIST_DEVICES_SCRIPT, &keys, &args)
            .await?;
        parse_visibility_reply(&reply)
    }

    pub(super) async fn resolve_device_op(
        &self,
        spki_fingerprint: &str,
        at: DateTime<Utc>,
    ) -> Result<Option<DeviceIdentity>, CatalogError> {
        if !valid_fingerprint(spki_fingerprint) {
            return Ok(None);
        }
        let at = datetime_micros(at)?;
        let reply: Vec<String> = self
            .maintenance_lane()
            .query_evalsha(
                &RESOLVE_DEVICE_SCRIPT,
                &[self.fingerprint_index(spki_fingerprint)],
                &[
                    spki_fingerprint.to_owned(),
                    at.to_string(),
                    self.prefix.to_string(),
                    MAX_AUTHORITY_CLOCK_SKEW_US.to_string(),
                    MAX_AUTHORITY_CALLER_LAG_US.to_string(),
                ],
            )
            .await?;
        parse_identity_reply(&reply)
    }

    pub(super) async fn resolve_consumer_op(
        &self,
        issuer: &str,
        subject: &str,
        tenant_id: Option<Uuid>,
    ) -> Result<Option<AuthenticatedConsumer>, CatalogError> {
        if !valid_principal_identity(issuer, subject) {
            return Ok(None);
        }
        let reply: Vec<String> = self
            .shared
            .connection
            .query_evalsha(
                &RESOLVE_CONSUMER_SCRIPT,
                &[self.identity_key(issuer, subject)],
                &[
                    self.prefix.to_string(),
                    tenant_id.map_or_else(String::new, |tenant| tenant.to_string()),
                ],
            )
            .await?;
        parse_consumer_reply(&reply)
    }

    pub(super) async fn authorize_op(
        &self,
        principal: &AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        read_started_at: DateTime<Utc>,
        at: DateTime<Utc>,
    ) -> Result<Option<GrantSnapshot>, CatalogError> {
        let query = self.grant_query(principal, device_id, service_id, read_started_at, at)?;
        let reply: Vec<String> = self
            .authorization_lane()
            .query_evalsha(&AUTHORIZE_SCRIPT, &query.keys, &query.args)
            .await?;
        parse_grant_reply(&reply, principal, device_id, service_id, read_started_at)
    }

    pub(super) async fn resolve_consumer_for_service_op(
        &self,
        issuer: &str,
        subject: &str,
        tenant_id: Option<Uuid>,
        query: crate::ServiceQuery<'_>,
        read_started_at: DateTime<Utc>,
    ) -> Result<Option<(AuthenticatedConsumer, Option<crate::ServiceRead>)>, CatalogError> {
        if !valid_principal_identity(issuer, subject) {
            return Ok(None);
        }
        match query {
            crate::ServiceQuery::Device {
                device_id,
                service_id,
                operation,
                owner,
            } => {
                self.read_consumer_device(
                    issuer,
                    subject,
                    tenant_id,
                    device_id,
                    service_id,
                    owner.then_some(operation),
                    read_started_at,
                )
                .await
            }
            crate::ServiceQuery::Group(group) => {
                self.read_consumer_candidates(issuer, subject, tenant_id, group, read_started_at)
                    .await
            }
        }
    }

    pub(super) async fn authorized_owner_op(
        &self,
        principal: &AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        operation: &str,
        read_started_at: DateTime<Utc>,
    ) -> Result<Option<(GrantSnapshot, Option<OwnerClaim>)>, CatalogError> {
        let query = self.grant_query(
            principal,
            device_id,
            service_id,
            read_started_at,
            Utc::now(),
        )?;
        let incarnation = self.configured_incarnation()?;
        let tenant_id = principal.tenant_id;
        let [grant, member, tenant, device, service] = query.keys;
        let [checked, started, skew, lag] = query.args;
        let reply: Vec<Vec<String>> = self
            .authorization_lane()
            .query_evalsha(
                &AUTHORIZED_OWNER_SCRIPT,
                &[
                    grant,
                    member,
                    tenant,
                    device,
                    service,
                    self.owner_key(incarnation, tenant_id, device_id),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                ],
                &[
                    checked,
                    started,
                    skew,
                    lag,
                    incarnation.to_owned(),
                    bound_run_id().to_owned(),
                    operation.to_owned(),
                ],
            )
            .await?;
        parse_authorized_owner(
            &reply,
            principal,
            device_id,
            service_id,
            operation,
            read_started_at,
            incarnation,
        )
    }

    pub(super) async fn authorize_device_challenge_op(
        &self,
        principal: &AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        spki_fingerprint: &str,
        read_started_at: DateTime<Utc>,
        at: DateTime<Utc>,
    ) -> Result<Option<DeviceChallengeSnapshot>, CatalogError> {
        // Match resolve_device for an unusable fingerprint. Never build a
        // catalog key from malformed input, even on this refusal path.
        let spki_fingerprint = if valid_fingerprint(spki_fingerprint) {
            spki_fingerprint
        } else {
            ""
        };
        let query = self.grant_query(principal, device_id, service_id, read_started_at, at)?;
        let incarnation = self.configured_incarnation()?;
        let tenant_id = principal.tenant_id;
        // KEYS[1..5] and ARGV[1..4] belong to the ordinary grant read.
        // KEYS[4] is the same tenant/device record for the owner fence.
        let [grant, member, tenant, device, service] = query.keys;
        let [checked, started, skew, lag] = query.args;
        let reply: Vec<Vec<String>> = self
            .authorization_lane()
            .query_evalsha(
                &DEVICE_CHALLENGE_SCRIPT,
                &[
                    grant,
                    member,
                    tenant,
                    device,
                    service,
                    self.owner_key(incarnation, tenant_id, device_id),
                    self.active_incarnation_key(),
                    self.redis_run_id_key(),
                    self.fingerprint_index(spki_fingerprint),
                ],
                &[
                    checked,
                    started,
                    skew,
                    lag,
                    incarnation.to_owned(),
                    bound_run_id().to_owned(),
                    spki_fingerprint.to_owned(),
                    self.prefix.to_string(),
                    tenant_id.to_string(),
                    device_id.to_string(),
                ],
            )
            .await?;
        let invalid = || CatalogError::Serialization("invalid Redis challenge reply".into());
        let Some(grant) = parse_grant_reply(
            reply.first().ok_or_else(invalid)?,
            principal,
            device_id,
            service_id,
            read_started_at,
        )?
        else {
            return if reply.len() == 1 {
                Ok(None)
            } else {
                Err(invalid())
            };
        };
        let [_, owner, identity] = reply.as_slice() else {
            return Err(invalid());
        };
        let owner = parse_owner_reply(owner, incarnation, tenant_id, device_id)?;
        let identity = parse_identity_reply(identity)?.filter(|identity| {
            identity.tenant_id == tenant_id
                && identity.device_id == device_id
                && identity.spki_fingerprint == spki_fingerprint
        });
        Ok(Some(DeviceChallengeSnapshot {
            grant,
            owner,
            identity,
        }))
    }

    pub(super) async fn list_devices_filtered_op(
        &self,
        principal: &AuthenticatedConsumer,
        filter: &DeviceListFilter,
        at: DateTime<Utc>,
    ) -> Result<Vec<DeviceSummary>, CatalogError> {
        self.read_visible_devices(principal, filter, at, None, None)
            .await
    }

    pub(super) async fn exit_group_candidates_op(
        &self,
        principal: &AuthenticatedConsumer,
        service_id: Uuid,
        group_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<Vec<DeviceSummary>, CatalogError> {
        let filter = DeviceListFilter {
            service_id: Some(service_id),
            ..DeviceListFilter::default()
        };
        self.read_visible_devices(principal, &filter, at, None, Some(group_id))
            .await
    }

    pub(super) async fn visible_device_op(
        &self,
        principal: &AuthenticatedConsumer,
        device_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<Option<DeviceSummary>, CatalogError> {
        let devices = self
            .read_visible_devices(
                principal,
                &DeviceListFilter::default(),
                at,
                Some(device_id),
                None,
            )
            .await?;
        only_visible_device(devices, principal, device_id)
    }

    pub(super) async fn visible_device_and_grant_op(
        &self,
        principal: &AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        read_started_at: DateTime<Utc>,
    ) -> Result<(Option<DeviceSummary>, Option<GrantSnapshot>), CatalogError> {
        let at = Utc::now();
        let query = self.grant_query(principal, device_id, service_id, read_started_at, at)?;
        let mut args = Vec::with_capacity(17);
        args.extend(self.visibility_args(
            principal,
            &DeviceListFilter::default(),
            at,
            Some(device_id),
        )?);
        args.extend(query.args);
        args.push(service_id.to_string());
        let [grant, member, tenant, device, service] = query.keys;
        let keys = [
            grant,
            member,
            tenant,
            device,
            service,
            self.services_index(principal.tenant_id, device_id),
        ];
        let reply: Vec<Vec<String>> = self
            .authorization_lane()
            .query_evalsha(&VISIBLE_GRANT_SCRIPT, &keys, &args)
            .await?;
        parse_visible_grant(&reply, principal, device_id, service_id, read_started_at)
    }

    pub(super) async fn upsert_grant_op(
        &self,
        spec: &GrantSpec,
    ) -> Result<GrantSnapshot, CatalogError> {
        let now = Utc::now();
        let (keys, args) = self.upsert_grant_call(spec, datetime_micros(now)?)?;
        let reply: Vec<String> = self
            .eval(
                &format!("{LUA_DECIMAL_HELPERS}{SCRIPT_UPSERT_GRANT_BODY}"),
                &keys,
                &args,
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("none") => Err(CatalogError::InvalidInput("grant tenant relationship")),
            Some("expired") => Err(CatalogError::InvalidInput("grant expiry")),
            Some("overflow") => Err(CatalogError::RevisionOverflow),
            Some("ok") if reply.len() == 2 => {
                let valid_until = spec
                    .expires_at
                    .map_or(now + ChronoDuration::seconds(5), |expiry| {
                        (now + ChronoDuration::seconds(5)).min(expiry)
                    });
                Ok(GrantSnapshot {
                    tenant_id: spec.tenant_id,
                    principal_id: spec.principal_id,
                    device_id: spec.device_id,
                    service_id: spec.service_id,
                    revision: parse_u64_decimal(&reply[1])?,
                    permissions: spec.permissions.clone(),
                    constraints: spec.constraints.clone(),
                    valid_until,
                    read_started_at: now,
                })
            }
            _ => Err(CatalogError::Serialization(
                "invalid Redis grant reply".into(),
            )),
        }
    }

    pub(super) async fn revoke_grant_op(
        &self,
        tenant_id: Uuid,
        principal_id: Uuid,
        device_id: Uuid,
        service_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<u64, CatalogError> {
        let at_us = datetime_micros(at)?;
        let reply: Vec<String> = self
            .eval(
                &format!("{LUA_DECIMAL_HELPERS}{SCRIPT_REVOKE_GRANT_BODY}"),
                &[
                    self.grant_key(tenant_id, principal_id, device_id, service_id),
                    self.catalog_generation_key(),
                ],
                &[at_us.to_string()],
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("none") => Err(CatalogError::NotFound),
            Some("overflow") => Err(CatalogError::RevisionOverflow),
            Some("ok") if reply.len() == 2 => parse_u64_decimal(&reply[1]),
            _ => Err(CatalogError::Serialization(
                "invalid Redis grant revoke reply".into(),
            )),
        }
    }

    pub(super) async fn revoke_device_op(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<u64, CatalogError> {
        let at_us = datetime_micros(at)?;
        let reply: Vec<String> = self
            .eval(
                &format!("{LUA_DECIMAL_HELPERS}{SCRIPT_REVOKE_DEVICE_BODY}"),
                &[
                    self.device_key(tenant_id, device_id),
                    self.credentials_index(tenant_id, device_id),
                    self.grants_device_index(tenant_id, device_id),
                    self.owner_key(self.configured_incarnation()?, tenant_id, device_id),
                    self.owner_epoch_key(tenant_id, device_id),
                    self.catalog_generation_key(),
                    self.address_key(tenant_id, device_id),
                    self.addresses_index(tenant_id),
                ],
                &[
                    self.prefix.to_string(),
                    tenant_id.to_string(),
                    device_id.to_string(),
                    at_us.to_string(),
                    self.address_names(tenant_id),
                ],
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("none") => Err(CatalogError::NotFound),
            Some("overflow") => Err(CatalogError::RevisionOverflow),
            Some("ok") if reply.len() == 2 => parse_u64_decimal(&reply[1]),
            _ => Err(CatalogError::Serialization(
                "invalid Redis device revoke reply".into(),
            )),
        }
    }

    pub(super) async fn revoke_credential_op(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        credential_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<u64, CatalogError> {
        let at_us = datetime_micros(at)?;
        let reply: Vec<String> = self
            .eval(
                &format!("{LUA_DECIMAL_HELPERS}{SCRIPT_REVOKE_CREDENTIAL_BODY}"),
                &[
                    self.device_key(tenant_id, device_id),
                    self.credential_key(tenant_id, device_id, credential_id),
                    self.catalog_generation_key(),
                ],
                &[at_us.to_string(), format!("{tenant_id}:{device_id}")],
            )
            .await?;
        match reply.first().map(String::as_str) {
            Some("none") => Err(CatalogError::NotFound),
            Some("overflow") => Err(CatalogError::RevisionOverflow),
            Some("ok") if reply.len() == 2 => parse_u64_decimal(&reply[1]),
            _ => Err(CatalogError::Serialization(
                "invalid Redis credential revoke reply".into(),
            )),
        }
    }

    pub(super) async fn seed_fixture_op(
        &self,
        fixture: &CatalogFixture,
    ) -> Result<(), CatalogError> {
        if !is_fixture_namespace(&self.shared.namespace) {
            return Err(CatalogError::InvalidInput("fixture namespace"));
        }
        validate_fixture(fixture)?;
        match self.reserve_and_write_seed(fixture).await? {
            NamespaceReservation::Reserved => Ok(()),
            NamespaceReservation::AlreadyReserved => {
                Err(CatalogError::Conflict("fixture namespace already seeded"))
            }
            NamespaceReservation::Occupied => {
                Err(CatalogError::Conflict("fixture namespace is not empty"))
            }
            NamespaceReservation::ScanBound => {
                Err(CatalogError::Conflict("fixture namespace scan bound"))
            }
        }
    }
}

pub(super) fn parse_visibility_reply(reply: &[String]) -> Result<Vec<DeviceSummary>, CatalogError> {
    match reply.first().map(String::as_str) {
        Some("none") => Ok(Vec::new()),
        Some("clock_skew") => Err(CatalogError::Conflict("authority clock skew")),
        Some("bound") => Err(CatalogError::Conflict("Redis catalog list bound")),
        Some("index_required") => Err(CatalogError::Conflict(
            "exit node group index requires a rebuild",
        )),
        Some("ok") => parse_device_summaries(reply),
        _ => Err(CatalogError::Serialization(
            "invalid Redis device list reply".into(),
        )),
    }
}

pub(super) struct GrantQuery {
    pub(super) keys: [String; 5],
    pub(super) args: [String; 4],
}

impl RedisCatalog {
    pub(super) fn authorization_lane(&self) -> &AuthorityLane {
        let lane = self
            .shared
            .authorization_next
            .fetch_add(1, Ordering::Relaxed)
            % self.shared.authorization_connections.len();
        &self.shared.authorization_connections[lane]
    }

    pub(super) fn grant_query(
        &self,
        principal: &AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        read_started_at: DateTime<Utc>,
        at: DateTime<Utc>,
    ) -> Result<GrantQuery, CatalogError> {
        let tenant_id = principal.tenant_id;
        Ok(GrantQuery {
            keys: [
                self.grant_key(tenant_id, principal.principal_id, device_id, service_id),
                self.membership_key(tenant_id, principal.principal_id),
                self.tenant_key(tenant_id),
                self.device_key(tenant_id, device_id),
                self.service_key(tenant_id, device_id, service_id),
            ],
            args: grant_args(read_started_at, at)?,
        })
    }
}

pub(super) fn grant_args(
    read_started_at: DateTime<Utc>,
    at: DateTime<Utc>,
) -> Result<[String; 4], CatalogError> {
    if read_started_at > at {
        return Err(CatalogError::InvalidInput("authorization read start"));
    }
    Ok([
        datetime_micros(at)?.to_string(),
        datetime_micros(read_started_at)?.to_string(),
        MAX_AUTHORITY_CLOCK_SKEW_US.to_string(),
        MAX_AUTHORITY_CALLER_LAG_US.to_string(),
    ])
}

pub(super) fn parse_visible_grant(
    reply: &[Vec<String>],
    principal: &AuthenticatedConsumer,
    device_id: Uuid,
    service_id: Uuid,
    read_started_at: DateTime<Utc>,
) -> Result<(Option<DeviceSummary>, Option<GrantSnapshot>), CatalogError> {
    let [listed, authorized] = reply else {
        return Err(CatalogError::Serialization(
            "invalid Redis service reply".into(),
        ));
    };
    let device = only_visible_device(parse_visibility_reply(listed)?, principal, device_id)?;
    // An orphaned service hash can still have an active grant. The
    // authoritative indices must include the device and service too.
    let grant = if device
        .as_ref()
        .is_some_and(|d| d.lists_service(principal.tenant_id, device_id, service_id))
    {
        parse_grant_reply(
            authorized,
            principal,
            device_id,
            service_id,
            read_started_at,
        )?
    } else {
        None
    };
    Ok((device, grant))
}

pub(super) fn only_visible_device(
    mut devices: Vec<DeviceSummary>,
    principal: &AuthenticatedConsumer,
    device_id: Uuid,
) -> Result<Option<DeviceSummary>, CatalogError> {
    let device = devices.pop();
    if !devices.is_empty()
        || device.as_ref().is_some_and(|d| {
            d.device_id != device_id || d.tenant_id != principal.tenant_id || !d.active
        })
    {
        return Err(CatalogError::Serialization(
            "invalid Redis device visibility reply".into(),
        ));
    }
    Ok(device)
}

pub(super) fn parse_grant_reply(
    reply: &[String],
    principal: &AuthenticatedConsumer,
    device_id: Uuid,
    service_id: Uuid,
    read_started_at: DateTime<Utc>,
) -> Result<Option<GrantSnapshot>, CatalogError> {
    match reply.first().map(String::as_str) {
        Some("none") => Ok(None),
        Some("clock_skew") => Err(CatalogError::Conflict("authority clock skew")),
        Some("ok") if reply.len() == 5 => Ok(Some(GrantSnapshot {
            tenant_id: principal.tenant_id,
            principal_id: principal.principal_id,
            device_id,
            service_id,
            revision: parse_u64_decimal(&reply[1])?,
            permissions: serde_json::from_str(&reply[2])?,
            constraints: serde_json::from_str(&reply[3])?,
            valid_until: parse_datetime_micros(&reply[4])?,
            read_started_at,
        })),
        _ => Err(CatalogError::Serialization(
            "invalid Redis authorization reply".into(),
        )),
    }
}

pub(super) fn parse_authorized_owner(
    reply: &[Vec<String>],
    principal: &AuthenticatedConsumer,
    device_id: Uuid,
    service_id: Uuid,
    operation: &str,
    read_started_at: DateTime<Utc>,
    incarnation: &str,
) -> Result<Option<(GrantSnapshot, Option<OwnerClaim>)>, CatalogError> {
    let tenant_id = principal.tenant_id;
    let invalid = || CatalogError::Serialization("invalid Redis authorized owner reply".into());
    let Some(grant) = parse_grant_reply(
        reply.first().ok_or_else(invalid)?,
        principal,
        device_id,
        service_id,
        read_started_at,
    )?
    else {
        return if reply.len() == 1 {
            Ok(None)
        } else {
            Err(invalid())
        };
    };
    if !grant.permissions.allows(operation) {
        return if reply.len() == 1 {
            Ok(None)
        } else {
            Err(invalid())
        };
    }
    if !grant.permits(principal, device_id, service_id, operation, Utc::now()) {
        return Ok(None);
    }
    let [_, owner] = reply else {
        return Err(invalid());
    };
    let owner = parse_owner_reply(owner, incarnation, tenant_id, device_id)?;
    Ok(Some((grant, owner)))
}

pub(super) fn parse_owner_reply(
    reply: &[String],
    incarnation: &str,
    tenant_id: Uuid,
    device_id: Uuid,
) -> Result<Option<OwnerClaim>, CatalogError> {
    match reply.first().map(String::as_str) {
        Some("none") | Some("incarnation") => Ok(None),
        Some("authority") => Err(CatalogError::Conflict("Redis authority run")),
        Some("ok") if reply.len() == 6 => Ok(Some(OwnerClaim {
            token: OwnerToken {
                deployment_incarnation: incarnation.to_owned(),
                tenant_id,
                device_id,
                node_id: reply[1].clone(),
                boot_id: reply[2].clone(),
                session_id: reply[3].clone(),
                epoch: parse_u64_decimal(&reply[4])?,
            },
            lease_expires_at: parse_datetime_micros(&reply[5])?,
        })),
        _ => Err(CatalogError::Serialization(
            "invalid Redis current owner reply".into(),
        )),
    }
}

pub(super) fn parse_consumer_reply(
    reply: &[String],
) -> Result<Option<AuthenticatedConsumer>, CatalogError> {
    match reply.first().map(String::as_str) {
        Some("none") if reply.len() == 1 => Ok(None),
        Some("conflict") if reply.len() == 1 => Err(CatalogError::Conflict(
            "consumer requires an explicit tenant selection",
        )),
        Some("ok") if reply.len() == 3 => Ok(Some(AuthenticatedConsumer {
            tenant_id: parse_uuid(&reply[1])?,
            principal_id: parse_uuid(&reply[2])?,
        })),
        _ => Err(CatalogError::Serialization(
            "invalid Redis consumer reply".into(),
        )),
    }
}

pub(super) fn parse_identity_reply(
    reply: &[String],
) -> Result<Option<DeviceIdentity>, CatalogError> {
    match reply.first().map(String::as_str) {
        Some("none") => Ok(None),
        Some("clock_skew") => Err(CatalogError::Conflict("authority clock skew")),
        Some("not_yet_valid") => Err(CatalogError::Conflict(crate::RESOLVE_NOT_YET_VALID)),
        Some("ok") => parse_device_reply(reply),
        _ => Err(CatalogError::Serialization(
            "invalid Redis device reply".into(),
        )),
    }
}

pub(super) fn parse_device_reply(reply: &[String]) -> Result<Option<DeviceIdentity>, CatalogError> {
    if reply.len() != 14 {
        return Err(CatalogError::Serialization(
            "invalid Redis device reply".into(),
        ));
    }
    Ok(Some(DeviceIdentity {
        tenant_id: parse_uuid(&reply[1])?,
        device_id: parse_uuid(&reply[2])?,
        owner_user_id: parse_uuid(&reply[3])?,
        credential_id: parse_uuid(&reply[4])?,
        spki_fingerprint: reply[5].clone(),
        credential_not_before: parse_datetime_micros(&reply[6])?,
        expires_at: parse_datetime_micros(&reply[7])?,
        credential_revoked_at: optional_datetime(&reply[8])?,
        device_active: reply[9] == "1",
        credential_active: reply[10] == "1",
        device_version: parse_u64_decimal(&reply[11])?,
        owner_epoch: parse_u64_decimal(&reply[12])?,
        last_seen_at: optional_datetime(&reply[13])?,
    }))
}

pub(super) fn parse_device_summaries(reply: &[String]) -> Result<Vec<DeviceSummary>, CatalogError> {
    if reply.len() < 2 {
        return Err(CatalogError::Serialization(
            "invalid Redis device list reply".into(),
        ));
    }
    let count = reply[1]
        .parse::<usize>()
        .map_err(|_| CatalogError::Serialization("invalid Redis device list count".into()))?;
    if count > MAX_CLEANUP_KEYS || count > reply.len().saturating_sub(2) / 8 {
        return Err(CatalogError::Serialization(
            "invalid Redis device list count".into(),
        ));
    }
    let mut index = 2;
    let mut result = Vec::with_capacity(count);
    for _ in 0..count {
        if index + 8 > reply.len() {
            return Err(CatalogError::Serialization(
                "truncated Redis device list".into(),
            ));
        }
        let tenant_id = parse_uuid(&reply[index])?;
        let device_id = parse_uuid(&reply[index + 1])?;
        let owner_user_id = parse_uuid(&reply[index + 2])?;
        let display_name = reply[index + 3].clone();
        let active = reply[index + 4] == "1";
        let last_seen_at = optional_datetime(&reply[index + 5])?;
        let grant_revision = parse_u64_decimal(&reply[index + 6])?;
        let service_count = reply[index + 7]
            .parse::<usize>()
            .map_err(|_| CatalogError::Serialization("invalid Redis service count".into()))?;
        index += 8;
        if service_count > MAX_CLEANUP_KEYS || service_count > reply.len().saturating_sub(index) / 6
        {
            return Err(CatalogError::Serialization(
                "invalid Redis service count".into(),
            ));
        }
        let mut services = Vec::with_capacity(service_count);
        for _ in 0..service_count {
            if index + 6 > reply.len() {
                return Err(CatalogError::Serialization(
                    "truncated Redis service list".into(),
                ));
            }
            services.push(ServiceRecord {
                tenant_id,
                device_id,
                service_id: parse_uuid(&reply[index])?,
                service_type: reply[index + 1].clone(),
                display_name: reply[index + 2].clone(),
                capabilities: serde_json::from_str(&reply[index + 3])?,
                version: parse_u64_decimal(&reply[index + 4])?,
                active: reply[index + 5] == "1",
            });
            index += 6;
        }
        result.push(DeviceSummary {
            tenant_id,
            device_id,
            owner_user_id,
            display_name,
            active,
            last_seen_at,
            services,
            grant_revision,
        });
    }
    if index != reply.len() {
        return Err(CatalogError::Serialization(
            "extra Redis device list fields".into(),
        ));
    }
    Ok(result)
}
