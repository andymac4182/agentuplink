//! Compose independently validated provisioning plans for one active-active
//! service group without changing the grants each plan creates by default.

use std::collections::{BTreeSet, HashSet};

use chrono::{DateTime, Utc};
use tunnel_catalog::{
    CatalogFixture, MembershipRecord, MembershipRole, PermissionSet, PrincipalIdentity, UserRecord,
};
use uuid::Uuid;

use super::{ProvisioningError, ProvisioningPlan};

/// A group member plus its common tenant, caller and service policy.
///
/// Create plans with [`super::plan_provisioning_with_ca`] or
/// [`super::plan_provisioning_for_config`] when device certificates must be
/// checked against a configured CA. This type composes their already-checked
/// records; it does not replace certificate-chain validation.
#[derive(Debug)]
pub struct ProvisioningGroup {
    plans: Vec<ProvisioningPlan>,
}

/// Trusted expectations for composing plans supplied by an enrollment host.
/// Each expected value is checked against every independently parsed plan.
#[derive(Clone, Debug)]
pub struct ProvisioningGroupExpectation {
    /// Tenant all members must belong to.
    pub tenant_id: Uuid,
    /// Exact issuer, subject and user ID expected for the service caller.
    pub identity: PrincipalIdentity,
    /// Service ID all members must export.
    pub service_id: Uuid,
    /// Exact service type expected from each member.
    pub service_type: String,
    /// Exact capability document expected from each member.
    pub capabilities: serde_json::Value,
    /// Exact creator grant scope expected on each member.
    pub operations: BTreeSet<String>,
    /// Exact set of allowed member device IDs.
    pub device_ids: BTreeSet<Uuid>,
    /// When set, each creator grant must have an expiry no later than this
    /// time. An absent value leaves the plans' existing expiry policy intact.
    pub grant_expires_by: Option<DateTime<Utc>>,
}

/// An additional caller explicitly granted access to every service in a
/// [`ProvisioningGroup`]. Its permissions must be a subset of every member's
/// existing grant. `expires_at` is an optional upper bound: it can shorten a
/// member grant's lifetime but never extend it.
#[derive(Clone, Debug)]
pub struct ProvisioningGroupPrincipal {
    /// The caller's stable issuer and subject binding.
    pub identity: PrincipalIdentity,
    /// Display name for the corresponding catalog user.
    pub display_name: String,
    /// Catalog membership role. The role does not grant service access.
    pub role: MembershipRole,
    /// Explicit operations to grant on every group member.
    pub operations: std::collections::BTreeSet<String>,
    /// Optional expiry cap for the new grants.
    pub expires_at: Option<DateTime<Utc>>,
}

impl ProvisioningGroup {
    /// Validate a non-empty set of plans for one tenant, caller, service and
    /// operation scope. Member device IDs, credential IDs and SPKI pins must
    /// be distinct.
    pub fn new(
        plans: impl IntoIterator<Item = ProvisioningPlan>,
    ) -> Result<Self, ProvisioningError> {
        let plans: Vec<_> = plans.into_iter().collect();
        let Some(first) = plans.first() else {
            return Err(records_error("a provisioning group must have a member"));
        };
        validate_plan(first)?;

        let first_service = &first.records.services[0];
        let mut device_ids = HashSet::new();
        let mut credential_ids = HashSet::new();
        let mut fingerprints = HashSet::new();
        for plan in &plans {
            validate_plan(plan)?;
            let service = &plan.records.services[0];
            if plan.tenant_id != first.tenant_id
                || plan.user_id != first.user_id
                || plan.service_id != first.service_id
                || plan.operations != first.operations
                || plan.records.tenants[0] != first.records.tenants[0]
                || plan.records.users[0] != first.records.users[0]
                || plan.records.identities[0] != first.records.identities[0]
                || plan.records.memberships[0] != first.records.memberships[0]
                || !same_service_policy(service, first_service)
                || !device_ids.insert(plan.device_id)
                || !credential_ids.insert(plan.credential_id)
                || !fingerprints.insert(plan.spki_fingerprint.as_str())
            {
                return Err(records_error(
                    "group plans must share one tenant, caller, service and scope, with distinct device credentials",
                ));
            }
        }

        Ok(Self { plans })
    }

    /// Validate plans against host-supplied enrollment expectations. This
    /// keeps deployment policy in the caller while centralizing the record,
    /// scope, member-set and temporal-bound checks.
    pub fn from_expected(
        plans: impl IntoIterator<Item = ProvisioningPlan>,
        expected: ProvisioningGroupExpectation,
        now: DateTime<Utc>,
    ) -> Result<Self, ProvisioningError> {
        let group = Self::new(plans)?;
        let first = &group.plans[0];
        let devices: BTreeSet<_> = group.plans.iter().map(|plan| plan.device_id).collect();
        if expected.identity.user_id != first.user_id
            || devices != expected.device_ids
            || group.plans.iter().any(|plan| {
                let service = &plan.records.services[0];
                let grant = &plan.records.grants[0];
                plan.credential_expires_at <= now
                    || plan.tenant_id != expected.tenant_id
                    || plan.records.identities[0] != expected.identity
                    || plan.service_id != expected.service_id
                    || plan.operations != expected.operations
                    || service.service_type != expected.service_type
                    || service.capabilities != expected.capabilities
                    || match expected.grant_expires_by.as_ref() {
                        Some(deadline) => grant
                            .expires_at
                            .as_ref()
                            .is_none_or(|expiry| expiry <= &now || expiry > deadline),
                        None => grant
                            .expires_at
                            .as_ref()
                            .is_some_and(|expiry| expiry <= &now),
                    }
            })
        {
            return Err(records_error(
                "group plans do not match the expected enrollment policy",
            ));
        }
        Ok(group)
    }

    /// Require the exact tenant role for the creator of each member.
    /// This does not change an existing membership or any grant.
    pub fn require_creator_role(self, role: MembershipRole) -> Result<Self, ProvisioningError> {
        if self
            .plans
            .iter()
            .all(|plan| plan.records.memberships[0].role == role)
        {
            Ok(self)
        } else {
            Err(records_error("unexpected group creator role"))
        }
    }

    /// Add this group and optional explicitly authorized principals to a
    /// catalog fixture. Existing tenant records must match. An already-present
    /// member device is retained only when its exact credential is present;
    /// its established owner and display name are preserved. Existing grants
    /// are never replaced or recreated. The fixture is changed only on success.
    pub fn append_to(
        &self,
        fixture: &mut CatalogFixture,
        additional_principals: impl IntoIterator<Item = ProvisioningGroupPrincipal>,
        now: DateTime<Utc>,
    ) -> Result<(), ProvisioningError> {
        let first = &self.plans[0];
        let mut group = CatalogFixture {
            tenants: vec![first.records.tenants[0].clone()],
            users: vec![first.records.users[0].clone()],
            identities: vec![first.records.identities[0].clone()],
            memberships: vec![first.records.memberships[0].clone()],
            ..CatalogFixture::default()
        };
        for plan in &self.plans {
            let grant = &plan.records.grants[0];
            let credential = &plan.records.credentials[0];
            if !credential.active
                || credential.revoked_at.is_some()
                || credential.not_before > now
                || credential.expires_at <= now
            {
                return Err(records_error(
                    "group member credential is not currently valid",
                ));
            }
            if grant
                .expires_at
                .as_ref()
                .is_some_and(|expiry| *expiry <= now)
                || grant
                    .expires_at
                    .as_ref()
                    .is_some_and(|expiry| *expiry > plan.credential_expires_at)
            {
                return Err(records_error(
                    "group grant expiry is outside credential validity",
                ));
            }
            group.devices.push(plan.records.devices[0].clone());
            group.credentials.push(plan.records.credentials[0].clone());
            group.services.push(plan.records.services[0].clone());
            group.grants.push(grant.clone());
        }

        let mut principal_ids = HashSet::from([first.user_id]);
        for principal in additional_principals {
            if !principal_ids.insert(principal.identity.user_id) {
                return Err(records_error("duplicate group principal"));
            }
            let operations: Vec<_> = principal.operations.iter().cloned().collect();
            let operations = super::operation_set("group grant.operations", &operations)?;
            if self
                .plans
                .iter()
                .any(|plan| !operations.is_subset(&plan.operations))
                || principal
                    .expires_at
                    .as_ref()
                    .is_some_and(|expiry| *expiry <= now)
            {
                return Err(records_error(
                    "group principal grant exceeds member scope or has expired",
                ));
            }

            group.users.push(UserRecord {
                user_id: principal.identity.user_id,
                display_name: principal.display_name,
            });
            group.identities.push(principal.identity.clone());
            group.memberships.push(MembershipRecord {
                tenant_id: first.tenant_id,
                user_id: principal.identity.user_id,
                role: principal.role,
                active: true,
            });
            for plan in &self.plans {
                let mut grant = plan.records.grants[0].clone();
                grant.principal_id = principal.identity.user_id;
                grant.permissions = PermissionSet {
                    operations: operations.clone(),
                };
                grant.expires_at = intersect_expiry(grant.expires_at, principal.expires_at);
                if grant
                    .expires_at
                    .as_ref()
                    .is_some_and(|expiry| *expiry <= now)
                {
                    return Err(records_error(
                        "group principal grant expires before composition",
                    ));
                }
                group.grants.push(grant);
            }
        }

        let mut candidate = fixture.clone();
        merge_unique(&mut candidate.tenants, group.tenants, |record| {
            record.tenant_id
        })?;
        merge_unique(&mut candidate.users, group.users, |record| record.user_id)?;
        merge_unique(&mut candidate.identities, group.identities, |record| {
            (
                record.user_id,
                record.issuer.clone(),
                record.subject.clone(),
            )
        })?;
        merge_unique(&mut candidate.memberships, group.memberships, |record| {
            (record.tenant_id, record.user_id)
        })?;

        for device in group.devices {
            if candidate.devices.iter().any(|existing| {
                existing.tenant_id == device.tenant_id && existing.device_id == device.device_id
            }) {
                let matching_credential = group.credentials.iter().any(|credential| {
                    credential.tenant_id == device.tenant_id
                        && credential.device_id == device.device_id
                        && candidate
                            .credentials
                            .iter()
                            .any(|existing| existing == credential)
                });
                if !matching_credential {
                    return Err(records_error(
                        "existing group device does not have the planned credential",
                    ));
                }
            } else {
                candidate.devices.push(device);
            }
        }
        merge_unique(&mut candidate.credentials, group.credentials, |record| {
            (record.tenant_id, record.device_id, record.credential_id)
        })?;
        append_unless_key_exists(&mut candidate.services, group.services, |record| {
            (record.tenant_id, record.device_id, record.service_id)
        })?;
        append_unless_key_exists(&mut candidate.grants, group.grants, |record| {
            (
                record.tenant_id,
                record.principal_id,
                record.device_id,
                record.service_id,
            )
        })?;
        candidate.validate()?;
        *fixture = candidate;
        Ok(())
    }
}

fn validate_plan(plan: &ProvisioningPlan) -> Result<(), ProvisioningError> {
    plan.records.validate()?;
    let [tenant] = plan.records.tenants.as_slice() else {
        return Err(records_error("group member plan must contain one tenant"));
    };
    let [user] = plan.records.users.as_slice() else {
        return Err(records_error("group member plan must contain one caller"));
    };
    let [identity] = plan.records.identities.as_slice() else {
        return Err(records_error(
            "group member plan must contain one caller identity",
        ));
    };
    let [membership] = plan.records.memberships.as_slice() else {
        return Err(records_error(
            "group member plan must contain one membership",
        ));
    };
    let [device] = plan.records.devices.as_slice() else {
        return Err(records_error("group member plan must contain one device"));
    };
    let [credential] = plan.records.credentials.as_slice() else {
        return Err(records_error(
            "group member plan must contain one credential",
        ));
    };
    let [service] = plan.records.services.as_slice() else {
        return Err(records_error("group member plan must contain one service"));
    };
    let [grant] = plan.records.grants.as_slice() else {
        return Err(records_error("group member plan must contain one grant"));
    };

    let service_operations = service
        .capabilities
        .get("operations")
        .and_then(serde_json::Value::as_array)
        .and_then(|operations| {
            operations
                .iter()
                .map(serde_json::Value::as_str)
                .collect::<Option<Vec<_>>>()
        })
        .map(|operations| operations.into_iter().map(str::to_owned).collect())
        .ok_or_else(|| records_error("group member service has invalid operations"))?;
    super::check_grant(&service.service_type, &service_operations, &plan.operations)?;

    if tenant.tenant_id != plan.tenant_id
        || !tenant.active
        || user.user_id != plan.user_id
        || identity.user_id != plan.user_id
        || membership.tenant_id != plan.tenant_id
        || membership.user_id != plan.user_id
        || !membership.active
        || device.tenant_id != plan.tenant_id
        || device.device_id != plan.device_id
        || device.owner_user_id != plan.user_id
        || !device.active
        || credential.tenant_id != plan.tenant_id
        || credential.device_id != plan.device_id
        || credential.credential_id != plan.credential_id
        || credential.spki_fingerprint != plan.spki_fingerprint
        || credential.not_before != plan.credential_not_before
        || credential.expires_at != plan.credential_expires_at
        || credential.revoked_at.is_some()
        || !credential.active
        || service.tenant_id != plan.tenant_id
        || service.device_id != plan.device_id
        || service.service_id != plan.service_id
        || !service.active
        || grant.tenant_id != plan.tenant_id
        || grant.principal_id != plan.user_id
        || grant.device_id != plan.device_id
        || grant.service_id != plan.service_id
        || grant.permissions.operations != plan.operations
        || !grant.active
        || grant
            .expires_at
            .as_ref()
            .is_some_and(|expiry| *expiry > plan.credential_expires_at)
    {
        return Err(records_error(
            "group member plan records do not match its identity",
        ));
    }
    Ok(())
}

fn same_service_policy(
    left: &tunnel_catalog::ServiceSpec,
    right: &tunnel_catalog::ServiceSpec,
) -> bool {
    let mut left = left.clone();
    left.device_id = right.device_id;
    &left == right
}

fn merge_unique<T, K>(
    existing: &mut Vec<T>,
    incoming: Vec<T>,
    key: impl Fn(&T) -> K,
) -> Result<(), ProvisioningError>
where
    T: PartialEq,
    K: PartialEq,
{
    for record in incoming {
        if let Some(current) = existing.iter().find(|current| key(current) == key(&record)) {
            if current != &record {
                return Err(records_error(
                    "conflicting catalog record in group composition",
                ));
            }
        } else {
            existing.push(record);
        }
    }
    Ok(())
}

fn append_unless_key_exists<T, K>(
    existing: &mut Vec<T>,
    incoming: Vec<T>,
    key: impl Fn(&T) -> K,
) -> Result<(), ProvisioningError>
where
    K: PartialEq,
{
    for record in incoming {
        if existing.iter().any(|current| key(current) == key(&record)) {
            return Err(records_error(
                "group composition would recreate an existing record",
            ));
        }
        existing.push(record);
    }
    Ok(())
}

fn records_error(message: &'static str) -> ProvisioningError {
    ProvisioningError::Records(message.into())
}

fn intersect_expiry(
    member: Option<DateTime<Utc>>,
    cap: Option<DateTime<Utc>>,
) -> Option<DateTime<Utc>> {
    match (member, cap) {
        (Some(member), Some(cap)) => Some(member.min(cap)),
        (Some(member), None) => Some(member),
        (None, Some(cap)) => Some(cap),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use chrono::{DateTime, Duration, Utc};
    use tunnel_catalog::{
        CatalogFixture, CredentialRecord, FixtureDevice, GrantSpec, MembershipRecord,
        MembershipRole, PermissionSet, PrincipalIdentity, ServiceSpec, TenantRecord, UserRecord,
    };

    use super::{ProvisioningGroup, ProvisioningGroupExpectation, ProvisioningGroupPrincipal};
    use crate::provisioning::ProvisioningPlan;
    use uuid::Uuid;

    const SCOPE: &str = "service:invoke";
    const ISSUER: &str = "https://issuer.invalid";

    fn now() -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap()
    }

    fn plan(member: u128) -> ProvisioningPlan {
        let tenant_id = Uuid::from_u128(1);
        let user_id = Uuid::from_u128(2);
        let device_id = Uuid::from_u128(10 + member);
        let credential_id = Uuid::from_u128(20 + member);
        let service_id = Uuid::from_u128(3);
        let credential_not_before = now() - Duration::minutes(1);
        let credential_expires_at = now() + Duration::hours(1);
        let grant_expires_at = Some(now() + Duration::minutes(30));
        let operations = BTreeSet::from([SCOPE.to_owned()]);
        let records = CatalogFixture {
            tenants: vec![TenantRecord {
                tenant_id,
                display_name: "test tenant".into(),
                active: true,
            }],
            users: vec![UserRecord {
                user_id,
                display_name: "group caller".into(),
            }],
            identities: vec![PrincipalIdentity {
                issuer: ISSUER.into(),
                subject: "group-caller".into(),
                user_id,
            }],
            memberships: vec![MembershipRecord {
                tenant_id,
                user_id,
                role: MembershipRole::Member,
                active: true,
            }],
            devices: vec![FixtureDevice {
                tenant_id,
                device_id,
                owner_user_id: user_id,
                display_name: format!("member {member}"),
                active: true,
                last_seen_at: None,
            }],
            credentials: vec![CredentialRecord {
                tenant_id,
                device_id,
                credential_id,
                spki_fingerprint: format!("{member:064x}"),
                serial: Some(format!("{member}")),
                not_before: credential_not_before,
                expires_at: credential_expires_at,
                revoked_at: None,
                active: true,
            }],
            services: vec![ServiceSpec {
                tenant_id,
                device_id,
                service_id,
                service_type: "http-forward".into(),
                display_name: "group service".into(),
                capabilities: serde_json::json!({"operations": [SCOPE]}),
                version: 1,
                active: true,
            }],
            grants: vec![GrantSpec {
                tenant_id,
                principal_id: user_id,
                device_id,
                service_id,
                permissions: PermissionSet {
                    operations: operations.clone(),
                },
                constraints: serde_json::json!({}),
                expires_at: grant_expires_at,
                active: true,
            }],
        };
        ProvisioningPlan {
            records,
            tenant_id,
            user_id,
            device_id,
            credential_id,
            service_id,
            spki_fingerprint: format!("{member:064x}"),
            credential_not_before,
            credential_expires_at,
            operations,
        }
    }

    fn base_with_existing_member(first: &ProvisioningPlan) -> CatalogFixture {
        let owner_id = Uuid::from_u128(100);
        let device = &first.records.devices[0];
        CatalogFixture {
            tenants: first.records.tenants.clone(),
            users: vec![UserRecord {
                user_id: owner_id,
                display_name: "existing owner".into(),
            }],
            identities: vec![PrincipalIdentity {
                issuer: ISSUER.into(),
                subject: "existing-owner".into(),
                user_id: owner_id,
            }],
            memberships: vec![MembershipRecord {
                tenant_id: first.tenant_id,
                user_id: owner_id,
                role: MembershipRole::Member,
                active: true,
            }],
            devices: vec![FixtureDevice {
                tenant_id: device.tenant_id,
                device_id: device.device_id,
                owner_user_id: owner_id,
                display_name: "existing device name".into(),
                active: true,
                last_seen_at: None,
            }],
            credentials: first.records.credentials.clone(),
            ..CatalogFixture::default()
        }
    }

    fn extra_principal(expires_at: Option<DateTime<Utc>>) -> ProvisioningGroupPrincipal {
        ProvisioningGroupPrincipal {
            identity: PrincipalIdentity {
                issuer: ISSUER.into(),
                subject: "delegated-caller".into(),
                user_id: Uuid::from_u128(4),
            },
            display_name: "delegated caller".into(),
            role: MembershipRole::Member,
            operations: BTreeSet::from([SCOPE.to_owned()]),
            expires_at,
        }
    }

    fn expected(devices: BTreeSet<Uuid>) -> ProvisioningGroupExpectation {
        ProvisioningGroupExpectation {
            tenant_id: Uuid::from_u128(1),
            identity: PrincipalIdentity {
                issuer: ISSUER.into(),
                subject: "group-caller".into(),
                user_id: Uuid::from_u128(2),
            },
            service_id: Uuid::from_u128(3),
            service_type: "http-forward".into(),
            capabilities: serde_json::json!({"operations": [SCOPE]}),
            operations: BTreeSet::from([SCOPE.to_owned()]),
            device_ids: devices,
            grant_expires_by: Some(now() + Duration::minutes(40)),
        }
    }

    #[test]
    fn composes_member_records_and_only_explicit_additional_grants() {
        let plans = [plan(1), plan(2), plan(3)];
        let group = ProvisioningGroup::new(plans).unwrap();
        let mut fixture = base_with_existing_member(&plan(1));
        let owner_id = fixture.devices[0].owner_user_id;
        let existing_name = fixture.devices[0].display_name.clone();
        let grant_cap = now() + Duration::minutes(10);
        group
            .append_to(&mut fixture, [extra_principal(Some(grant_cap))], now())
            .unwrap();

        fixture.validate().unwrap();
        assert_eq!(fixture.devices.len(), 3);
        assert_eq!(fixture.credentials.len(), 3);
        assert_eq!(fixture.services.len(), 3);
        assert_eq!(fixture.grants.len(), 6);
        assert_eq!(fixture.devices[0].owner_user_id, owner_id);
        assert_eq!(fixture.devices[0].display_name, existing_name);
        for device in &fixture.devices {
            let grants: Vec<_> = fixture
                .grants
                .iter()
                .filter(|grant| grant.device_id == device.device_id)
                .collect();
            assert_eq!(grants.len(), 2);
            assert!(
                grants
                    .iter()
                    .any(|grant| grant.principal_id == Uuid::from_u128(2))
            );
            let delegated = grants
                .iter()
                .find(|grant| grant.principal_id == Uuid::from_u128(4))
                .unwrap();
            assert_eq!(
                delegated.permissions.operations,
                BTreeSet::from([SCOPE.into()])
            );
            assert_eq!(delegated.expires_at, Some(grant_cap));
        }
    }

    #[test]
    fn an_unbounded_grant_does_not_admit_an_expired_credential() {
        let mut member = plan(1);
        member.records.grants[0].expires_at = None;
        let expires = member.credential_expires_at;
        let group = ProvisioningGroup::new([member]).unwrap();
        let mut fixture = CatalogFixture::default();
        assert!(group.append_to(&mut fixture, [], expires).is_err());
        assert!(fixture.devices.is_empty());
    }

    #[test]
    fn binding_creator_role_does_not_promote_the_group_caller() {
        let group = || ProvisioningGroup::new([plan(1), plan(2)]).unwrap();
        assert!(group().require_creator_role(MembershipRole::Member).is_ok());
        assert!(group().require_creator_role(MembershipRole::Admin).is_err());
    }

    #[test]
    fn grant_expiry_intersection_preserves_each_single_bound() {
        let later = now() + Duration::minutes(30);
        let sooner = now() + Duration::minutes(10);
        assert_eq!(super::intersect_expiry(Some(later), None), Some(later));
        assert_eq!(super::intersect_expiry(None, Some(sooner)), Some(sooner));
        assert_eq!(
            super::intersect_expiry(Some(later), Some(sooner)),
            Some(sooner)
        );
        assert_eq!(super::intersect_expiry(None, None), None);
    }

    #[test]
    fn creator_grants_remain_the_only_group_grants_without_an_explicit_principal() {
        let group = ProvisioningGroup::new([plan(1), plan(2)]).unwrap();
        let mut fixture = CatalogFixture::default();
        group.append_to(&mut fixture, [], now()).unwrap();
        assert_eq!(fixture.grants.len(), 2);
        assert!(
            fixture
                .grants
                .iter()
                .all(|grant| grant.principal_id == Uuid::from_u128(2))
        );
    }

    #[test]
    fn absent_extra_expiry_cap_preserves_member_grant_expiry() {
        let group = ProvisioningGroup::new([plan(1), plan(2)]).unwrap();
        let mut fixture = CatalogFixture::default();
        group
            .append_to(&mut fixture, [extra_principal(None)], now())
            .unwrap();
        let delegated: Vec<_> = fixture
            .grants
            .iter()
            .filter(|grant| grant.principal_id == Uuid::from_u128(4))
            .collect();
        assert_eq!(delegated.len(), 2);
        assert!(
            delegated
                .iter()
                .all(|grant| { grant.expires_at == Some(now() + Duration::minutes(30)) })
        );
    }

    #[test]
    fn expected_policy_checks_identity_service_scope_devices_and_time() {
        let devices = BTreeSet::from([Uuid::from_u128(11), Uuid::from_u128(12)]);
        assert!(
            ProvisioningGroup::from_expected([plan(1), plan(2)], expected(devices.clone()), now())
                .is_ok()
        );

        let mut wrong_identity = expected(devices.clone());
        wrong_identity.identity.subject = "other-caller".into();
        assert!(
            ProvisioningGroup::from_expected([plan(1), plan(2)], wrong_identity, now()).is_err()
        );

        let mut wrong_capabilities = expected(devices.clone());
        wrong_capabilities.capabilities = serde_json::json!({"operations": ["other:invoke"]});
        assert!(
            ProvisioningGroup::from_expected([plan(1), plan(2)], wrong_capabilities, now())
                .is_err()
        );

        let mut wrong_devices = expected(BTreeSet::from([Uuid::from_u128(11)]));
        wrong_devices.grant_expires_by = Some(now() + Duration::minutes(10));
        assert!(
            ProvisioningGroup::from_expected([plan(1), plan(2)], wrong_devices, now()).is_err()
        );

        let mut expired_by_policy = expected(devices);
        expired_by_policy.grant_expires_by = Some(now() + Duration::minutes(10));
        assert!(
            ProvisioningGroup::from_expected([plan(1), plan(2)], expired_by_policy, now()).is_err()
        );
    }

    #[test]
    fn refuses_missing_or_duplicate_member_grants_and_mismatched_credentials() {
        let mut missing = plan(1);
        missing.records.grants.clear();
        assert!(ProvisioningGroup::new([missing, plan(2)]).is_err());

        let mut duplicated = plan(1);
        let duplicate = duplicated.records.grants[0].clone();
        duplicated.records.grants.push(duplicate);
        assert!(ProvisioningGroup::new([duplicated, plan(2)]).is_err());

        let mut duplicate_pin = plan(2);
        duplicate_pin.spki_fingerprint = plan(1).spki_fingerprint;
        duplicate_pin.records.credentials[0].spki_fingerprint =
            duplicate_pin.spki_fingerprint.clone();
        assert!(ProvisioningGroup::new([plan(1), duplicate_pin]).is_err());

        let mut duplicate_credential = plan(2);
        duplicate_credential.credential_id = plan(1).credential_id;
        duplicate_credential.records.credentials[0].credential_id =
            duplicate_credential.credential_id;
        assert!(ProvisioningGroup::new([plan(1), duplicate_credential]).is_err());

        let mut wrong_pin = plan(1);
        wrong_pin.records.credentials[0].spki_fingerprint = "f".repeat(64);
        assert!(ProvisioningGroup::new([wrong_pin, plan(2)]).is_err());
    }

    #[test]
    fn rejects_mixed_scope_duplicate_members_and_widened_grants() {
        let mut wrong_tenant = plan(2);
        wrong_tenant.tenant_id = Uuid::from_u128(99);
        assert!(ProvisioningGroup::new([plan(1), wrong_tenant]).is_err());
        assert!(ProvisioningGroup::new([plan(1), plan(1)]).is_err());

        let group = ProvisioningGroup::new([plan(1), plan(2)]).unwrap();
        let mut fixture = CatalogFixture::default();
        let mut wider = extra_principal(None);
        wider.operations.insert("service:admin".into());
        let before = fixture.clone();
        assert!(group.append_to(&mut fixture, [wider], now()).is_err());
        assert_eq!(fixture, before);
    }

    #[test]
    fn rejects_expired_caps_and_existing_grants_without_mutating_the_fixture() {
        let group = ProvisioningGroup::new([plan(1), plan(2)]).unwrap();
        let mut fixture = CatalogFixture::default();
        let before = fixture.clone();
        assert!(
            group
                .append_to(&mut fixture, [extra_principal(Some(now()))], now())
                .is_err()
        );
        assert_eq!(fixture, before);

        let mut fixture = CatalogFixture::default();
        group.append_to(&mut fixture, [], now()).unwrap();
        let before = fixture.clone();
        assert!(group.append_to(&mut fixture, [], now()).is_err());
        assert_eq!(fixture, before);
    }
}
