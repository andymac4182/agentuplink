//! Day-2 catalog changes on a provisioned, serving relay (task row M6-C31).
//!
//! `provision-catalog` runs once per namespace (M6-C21).  Before this module,
//! nothing shipped could change the catalog afterwards: no second user,
//! device, service or grant, no grant change, and no revocation, so every
//! outside tester needed a namespace of their own.  Eight `tunnel-relay`
//! subcommands sit on this module, each reading the relay's own serving
//! configuration exactly as `provision-catalog` does:
//!
//! * `add-user --config RELAY.toml --records USER.toml [--dry-run]`
//! * `add-device --config RELAY.toml --records DEVICE.toml [--dry-run]`
//! * `add-service --config RELAY.toml --records SERVICE.toml [--dry-run]`
//! * `set-grant --config RELAY.toml --records GRANT.toml [--dry-run]` (add or
//!   replace)
//! * `revoke-grant --config RELAY.toml --tenant T --user U --device D
//!   --service S [--dry-run]`
//! * `revoke-device --config RELAY.toml --tenant T --device D [--dry-run]`
//! * `revoke-credential --config RELAY.toml --tenant T --device D
//!   --credential C [--dry-run]`
//! * `add-credential --config RELAY.toml --records RENEWAL.toml [--dry-run]`
//!
//! A renewal record has one `[credential]` table:
//!
//! ```toml
//! [credential]
//! tenant = "..."
//! device = "..."
//! owner = "..."
//! previous_credential = "..."
//! id = "..."
//! certificate = "renewed-chain.pem"
//! overlap_until = "2026-12-20T12:00:00Z"
//! ```
//!
//! `certificate` is a leaf-first PEM chain, resolved relative to the records
//! document.  The chain is verified for the configured device CA and client
//! authentication before any SPKI or validity fields are derived.  The
//! command keeps the old credential active through `overlap_until`; the
//! catalog enforces that this is a bounded same-device replacement.
//!
//! **Writers.**  Each command is one atomic Redis script.  The four additions
//! use the `RedisCatalog::add_user`, `add_device`, `add_credential` and
//! `add_service` scripts, which require a provisioned namespace and the active
//! incarnation and Redis run, refuse any duplicate and overwrite nothing.
//! `set-grant` and
//! the revocations call the catalog's existing `upsert_grant`, `revoke_grant`,
//! `revoke_device` and `revoke_credential` unchanged -- the methods the row
//! found with no caller.  No command writes the incarnation, run or
//! reservation keys.
//!
//! **Dry runs.**  Every `--dry-run` applies the same record rules as the real
//! run -- the functions below, `provisioning`'s service-type, operation and
//! certificate rules, and the catalog's own `validate_*_addition` -- and
//! contacts no Redis.  Rules that depend on what the namespace already holds
//! (the tenant exists, the owner is a member, an identifier is new, the
//! service a grant names has these operations) can only be checked by the
//! write, inside its script, and the dry run says so by printing that it
//! contacted no Redis.
//!
//! **Pickup and revocation.**  The relay does not cache catalog records: every
//! device registration resolves the certificate's SPKI pin, and every consumer
//! request resolves the identity and authorizes the grant, against Redis.  A
//! record written here is therefore used by the next registration or request
//! with no restart.  A revoked grant refuses the next request; a revoked
//! device or credential also closes its live session at the owner actor's
//! next maintenance tick (500 ms), which reads the devices that changed first.
//!
//! Output carries identifiers, the SPKI pin and timestamps only; no record
//! body, certificate, key or token is printed or logged.

use std::{
    collections::BTreeSet,
    error::Error,
    ffi::OsString,
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
use serde::Deserialize;
use tunnel_catalog::{
    Catalog, CatalogError, CredentialRecord, FixtureDevice, GrantSpec, MembershipRecord,
    MembershipRole, PermissionSet, PrincipalIdentity, ServiceSpec, UserRecord,
    validate_device_addition, validate_service_addition, validate_user_addition,
};
use uuid::Uuid;

use crate::startup::ChangingCatalog;
use crate::{
    ServeConfig,
    provisioning::{
        DeviceCredential, ProvisioningError, ServiceSection, UserRole, check_grant,
        check_grant_expiry, device_credential, load_config, operation_set, read_bounded,
        service_capabilities, tls_material, verified_device_credential,
        verified_device_credential_from_pem,
    },
    redis_connection,
};

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

/// Parsed command line of one day-2 command.
#[derive(Debug)]
struct Arguments {
    config: PathBuf,
    records: Option<PathBuf>,
    ids: Vec<(&'static str, Uuid)>,
    dry_run: bool,
}

impl Arguments {
    fn id(&self, flag: &str) -> Uuid {
        self.ids
            .iter()
            .find(|(name, _)| *name == flag)
            .map(|(_, id)| *id)
            .expect("parse_arguments requires every declared identifier flag")
    }
}

/// `--config PATH`, then either `--records PATH` or the given identifier
/// flags, each exactly once, and an optional `--dry-run`.
fn parse_arguments(
    args: &[OsString],
    usage: &'static str,
    records: bool,
    id_flags: &[&'static str],
) -> Result<Arguments, ProvisioningError> {
    let mut config = None;
    let mut records_path = None;
    let mut ids: Vec<(&'static str, Uuid)> = Vec::new();
    let mut dry_run = false;
    let mut index = 0;
    while index < args.len() {
        let argument = args[index]
            .to_str()
            .ok_or(ProvisioningError::Usage(usage))?;
        if argument == "--dry-run" {
            if dry_run {
                return Err(ProvisioningError::Usage(usage));
            }
            dry_run = true;
            index += 1;
            continue;
        }
        let value = args
            .get(index + 1)
            .filter(|value| !value.is_empty())
            .ok_or(ProvisioningError::Usage(usage))?;
        match argument {
            "--config" | "--records" if argument == "--config" || records => {
                let slot = if argument == "--config" {
                    &mut config
                } else {
                    &mut records_path
                };
                if slot.replace(PathBuf::from(value)).is_some() {
                    return Err(ProvisioningError::Usage(usage));
                }
            }
            flag => {
                let Some(name) = id_flags.iter().find(|name| **name == flag) else {
                    return Err(ProvisioningError::Usage(usage));
                };
                if ids.iter().any(|(seen, _)| seen == name) {
                    return Err(ProvisioningError::Usage(usage));
                }
                let id = value
                    .to_str()
                    .and_then(|text| text.parse::<Uuid>().ok())
                    .ok_or(ProvisioningError::Usage(usage))?;
                ids.push((name, id));
            }
        }
        index += 2;
    }
    if ids.len() != id_flags.len() || (records && records_path.is_none()) {
        return Err(ProvisioningError::Usage(usage));
    }
    Ok(Arguments {
        config: config.ok_or(ProvisioningError::Usage(usage))?,
        records: records_path,
        ids,
        dry_run,
    })
}

// ---------------------------------------------------------------------------
// Records documents
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UserDocument {
    user: NewUser,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewUser {
    /// The existing tenant the user joins.
    tenant: Uuid,
    id: Uuid,
    display_name: String,
    /// The `sub` claim the relay's `oidc_issuer` puts in this user's tokens.
    oidc_subject: Option<String>,
    external_identity: Option<crate::provisioning::ExternalIdentity>,
    #[serde(default)]
    role: UserRole,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceDocument {
    device: NewDevice,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewDevice {
    tenant: Uuid,
    /// The user who owns the device: an existing member of `tenant`.
    owner: Uuid,
    id: Uuid,
    display_name: String,
    /// The device's issued certificate, relative to the records document.
    certificate: PathBuf,
    credential_id: Option<Uuid>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialDocument {
    credential: NewCredential,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewCredential {
    tenant: Uuid,
    device: Uuid,
    owner: Uuid,
    previous_credential: Uuid,
    /// Stable across retries so a dispatched write with a lost reply can be
    /// reconciled against the authoritative catalog.
    id: Uuid,
    /// The issued leaf-first certificate chain, relative to this document.
    certificate: PathBuf,
    /// Absolute UTC time through which the previous credential remains
    /// accepted.  Redis applies the old-credential expiry bound atomically.
    overlap_until: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceDocument {
    service: NewService,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewService {
    tenant: Uuid,
    device: Uuid,
    id: Uuid,
    #[serde(rename = "type")]
    service_type: String,
    display_name: String,
    operations: Vec<String>,
    #[serde(default)]
    http_forward_profile: Option<String>,
    #[serde(default)]
    exit_node_group_id: Option<String>,
    #[serde(default)]
    forward_authorization: bool,
    #[serde(default)]
    proxy_options: Option<tunnel_http_forward::proxy::Options>,
    #[serde(default)]
    http_body_zstd: Option<bool>,
    #[serde(default)]
    fs_case_sensitivity: Option<String>,
    #[serde(default)]
    fs_features: Option<Vec<String>>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantDocument {
    grant: NewGrant,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewGrant {
    tenant: Uuid,
    user: Uuid,
    device: Uuid,
    service: Uuid,
    operations: Vec<String>,
    expires_at: Option<DateTime<Utc>>,
}

fn read_document<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, ProvisioningError> {
    let bytes = read_bounded(path, "the records document").map_err(ProvisioningError::Records)?;
    let text = String::from_utf8(bytes)
        .map_err(|_| ProvisioningError::Records("the records document is not UTF-8".into()))?;
    toml::from_str(&text).map_err(|error| {
        ProvisioningError::Records(crate::config::toml_error_summary(&error, &text).to_string())
    })
}

// ---------------------------------------------------------------------------
// Plans: every rule a dry run can apply, shared with the write
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct UserPlan {
    pub user: UserRecord,
    pub identity: PrincipalIdentity,
    pub membership: MembershipRecord,
}

impl UserPlan {
    fn summary(&self) -> String {
        format!(
            "tenant={} user={} role={}",
            self.membership.tenant_id,
            self.user.user_id,
            self.membership.role.as_str()
        )
    }
}

/// Build the records of `add-user` without contacting Redis.
pub fn plan_add_user(records_path: &Path, issuer: &str) -> Result<UserPlan, ProvisioningError> {
    plan_user_with_provider(records_path, issuer, None)
}

/// The same offline planner as `add-user --dry-run`, including external
/// identity policies. No verifier request or catalog mutation occurs.
pub fn plan_add_user_for_config(
    records_path: &Path,
    config: &ServeConfig,
) -> Result<UserPlan, ProvisioningError> {
    config
        .validate()
        .map_err(|e| ProvisioningError::Records(e.to_string()))?;
    plan_user_with_provider(
        records_path,
        &config.oidc_issuer,
        config.caller_verification.as_ref(),
    )
}

fn plan_user_with_provider(
    records_path: &Path,
    issuer: &str,
    verifier: Option<&crate::caller_verification::VerifierConfig>,
) -> Result<UserPlan, ProvisioningError> {
    let UserDocument { user } = read_document(records_path)?;
    let plan = UserPlan {
        user: UserRecord {
            user_id: user.id,
            display_name: user.display_name,
        },
        identity: crate::provisioning::principal_identity(
            user.id,
            issuer,
            user.oidc_subject,
            user.external_identity,
            verifier,
        )?,
        membership: MembershipRecord {
            tenant_id: user.tenant,
            user_id: user.id,
            role: match user.role {
                UserRole::Member => MembershipRole::Member,
                UserRole::Admin => MembershipRole::Admin,
            },
            active: true,
        },
    };
    validate_user_addition(&plan.user, &plan.identity, &plan.membership)?;
    Ok(plan)
}

#[derive(Clone, Debug)]
pub struct DevicePlan {
    pub device: FixtureDevice,
    pub credential: CredentialRecord,
}

impl DevicePlan {
    fn summary(&self) -> String {
        format!(
            "tenant={} device={} owner={} credential={} spki_sha256={} credential_valid={}..{}",
            self.device.tenant_id,
            self.device.device_id,
            self.device.owner_user_id,
            self.credential.credential_id,
            self.credential.spki_fingerprint,
            self.credential.not_before.to_rfc3339(),
            self.credential.expires_at.to_rfc3339(),
        )
    }
}

/// A validated same-device credential replacement.  The plan contains only
/// public certificate metadata; the PEM bytes are consumed during planning
/// and are never retained in the plan or sent to Redis.
#[derive(Clone, Debug)]
pub struct CredentialPlan {
    pub tenant_id: Uuid,
    pub device_id: Uuid,
    pub owner_user_id: Uuid,
    pub previous_credential_id: Uuid,
    pub credential: CredentialRecord,
    pub overlap_until: DateTime<Utc>,
}

impl CredentialPlan {
    fn summary(&self) -> String {
        format!(
            "tenant={} device={} owner={} previous_credential={} credential={} spki_sha256={} credential_valid={}..{} overlap_until={}",
            self.tenant_id,
            self.device_id,
            self.owner_user_id,
            self.previous_credential_id,
            self.credential.credential_id,
            self.credential.spki_fingerprint,
            self.credential.not_before.to_rfc3339(),
            self.credential.expires_at.to_rfc3339(),
            self.overlap_until.to_rfc3339(),
        )
    }
}

/// Trusted identifiers supplied by an embedded operator before planning a
/// same-device credential replacement.  Keeping the relationship fields in a
/// named value prevents callers from accidentally swapping adjacent UUID
/// arguments at an FFI boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CredentialPlanInput {
    pub tenant_id: Uuid,
    pub device_id: Uuid,
    pub owner_user_id: Uuid,
    pub previous_credential_id: Uuid,
    pub credential_id: Uuid,
}

/// Build a renewal plan from trusted identity fields and PEM bytes.
///
/// This is the reusable boundary for embedded callers: it does not read
/// files, parse command-line text, or connect to Redis.  The caller supplies
/// the configured CA bytes and all tenant/device/owner IDs; the certificate
/// chain is verified by the transport verifier before its public metadata is
/// used.  `credential_id` must be freshly selected by the caller and retained
/// across retries so an uncertain write can be reconciled safely.
pub fn plan_add_credential_from_pem(
    input: CredentialPlanInput,
    certificate_pem: &[u8],
    ca_pem: &[u8],
    overlap_until: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<CredentialPlan, ProvisioningError> {
    if input.tenant_id.is_nil()
        || input.device_id.is_nil()
        || input.owner_user_id.is_nil()
        || input.previous_credential_id.is_nil()
        || input.credential_id.is_nil()
        || input.previous_credential_id == input.credential_id
    {
        return Err(ProvisioningError::Records(
            "credential identifiers must be non-nil and the replacement id must differ from the predecessor"
                .into(),
        ));
    }
    let credential =
        verified_device_credential_from_pem(certificate_pem, ca_pem, input.device_id, now)?;
    let overlap = overlap_until.signed_duration_since(now);
    if overlap <= chrono::Duration::zero() || overlap > chrono::Duration::hours(24) {
        return Err(ProvisioningError::Records(
            "credential.overlap_until must be in the future and no more than 24 hours from now"
                .into(),
        ));
    }
    if overlap_until > credential.expires_at {
        return Err(ProvisioningError::Records(
            "credential.overlap_until cannot be after the new certificate expires".into(),
        ));
    }
    Ok(CredentialPlan {
        tenant_id: input.tenant_id,
        device_id: input.device_id,
        owner_user_id: input.owner_user_id,
        previous_credential_id: input.previous_credential_id,
        credential: CredentialRecord {
            tenant_id: input.tenant_id,
            device_id: input.device_id,
            credential_id: input.credential_id,
            spki_fingerprint: credential.spki_fingerprint,
            serial: Some(credential.serial),
            not_before: credential.not_before,
            expires_at: credential.expires_at,
            revoked_at: None,
            active: true,
        },
        overlap_until,
    })
}

/// Build a renewal plan from a records document and the relay's configured
/// device CA.  Relative certificate paths are anchored to the document, as
/// with every other catalog-change records file.
pub fn plan_add_credential(
    records_path: &Path,
    device_ca_pem: &[u8],
    now: DateTime<Utc>,
) -> Result<CredentialPlan, ProvisioningError> {
    let CredentialDocument { credential } = read_document(records_path)?;
    let certificate_path = records_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(&credential.certificate);
    let certificate_pem = read_bounded(&certificate_path, "credential.certificate")
        .map_err(ProvisioningError::Certificate)?;
    plan_add_credential_from_pem(
        CredentialPlanInput {
            tenant_id: credential.tenant,
            device_id: credential.device,
            owner_user_id: credential.owner,
            previous_credential_id: credential.previous_credential,
            credential_id: credential.id,
        },
        &certificate_pem,
        device_ca_pem,
        credential.overlap_until,
        now,
    )
}

/// Build the records of `add-device` without contacting Redis: the
/// certificate is parsed and checked as `provision-catalog` checks it.
pub fn plan_add_device(
    records_path: &Path,
    now: DateTime<Utc>,
) -> Result<DevicePlan, ProvisioningError> {
    let DeviceDocument { device } = read_document(records_path)?;
    let certificate_path = records_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(&device.certificate);
    let DeviceCredential {
        spki_fingerprint,
        serial,
        not_before,
        expires_at,
    } = device_credential(&certificate_path, device.id, now)?;
    let plan = DevicePlan {
        device: FixtureDevice {
            tenant_id: device.tenant,
            device_id: device.id,
            owner_user_id: device.owner,
            display_name: device.display_name,
            active: true,
            last_seen_at: None,
        },
        credential: CredentialRecord {
            tenant_id: device.tenant,
            device_id: device.id,
            credential_id: device.credential_id.unwrap_or_else(Uuid::new_v4),
            spki_fingerprint,
            serial: Some(serial),
            not_before,
            expires_at,
            revoked_at: None,
            active: true,
        },
    };
    validate_device_addition(&plan.device, &plan.credential)?;
    Ok(plan)
}

/// Build the `add-device` records after verifying the certificate chain and
/// client-auth purpose against the relay's configured device CA.  The command
/// uses this variant, including in `--dry-run`; [`plan_add_device`] remains a
/// parser-only compatibility helper for synthetic library fixtures.
pub fn plan_add_device_with_ca(
    records_path: &Path,
    device_ca_pem: &[u8],
    now: DateTime<Utc>,
) -> Result<DevicePlan, ProvisioningError> {
    let DeviceDocument { device } = read_document(records_path)?;
    let certificate_path = records_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(&device.certificate);
    let DeviceCredential {
        spki_fingerprint,
        serial,
        not_before,
        expires_at,
    } = verified_device_credential(&certificate_path, device_ca_pem, device.id, now)?;
    let plan = DevicePlan {
        device: FixtureDevice {
            tenant_id: device.tenant,
            device_id: device.id,
            owner_user_id: device.owner,
            display_name: device.display_name,
            active: true,
            last_seen_at: None,
        },
        credential: CredentialRecord {
            tenant_id: device.tenant,
            device_id: device.id,
            credential_id: device.credential_id.unwrap_or_else(Uuid::new_v4),
            spki_fingerprint,
            serial: Some(serial),
            not_before,
            expires_at,
            revoked_at: None,
            active: true,
        },
    };
    validate_device_addition(&plan.device, &plan.credential)?;
    Ok(plan)
}

#[derive(Clone, Debug)]
pub struct ServicePlan {
    pub service: ServiceSpec,
    pub operations: BTreeSet<String>,
}

impl ServicePlan {
    fn summary(&self) -> String {
        let mut summary = format!(
            "tenant={} device={} service={} service_type={}",
            self.service.tenant_id,
            self.service.device_id,
            self.service.service_id,
            self.service.service_type
        );
        // A boolean opt-in is included only when true; missing and false
        // remain absent from the catalog and from this dry-run summary.
        for capability in [
            crate::HTTP_FORWARD_PROFILE_CAPABILITY,
            crate::service_capabilities::EXIT_NODE_GROUP_ID_CAPABILITY,
            crate::service_capabilities::FORWARD_AUTHORIZATION_CAPABILITY,
            crate::FS_CASE_SENSITIVITY_CAPABILITY,
        ] {
            if let Some(value) = self
                .service
                .capabilities
                .get(capability)
                .and_then(serde_json::Value::as_str)
            {
                summary.push_str(&format!(" {capability}={value}"));
            } else if crate::service_capabilities::opted_in(&self.service.capabilities, capability)
            {
                summary.push_str(&format!(" {capability}=true"));
            }
        }
        summary.push_str(&crate::provisioning::body_zstd_summary(
            &self.service.capabilities,
        ));
        summary.push_str(&crate::provisioning::proxy_options_summary(
            &self.service.capabilities,
        ));
        summary.push_str(&crate::provisioning::fs_features_summary(
            &self.service.capabilities,
        ));
        summary.push_str(&format!(
            " operations={}",
            self.operations
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(",")
        ));
        summary
    }
}

/// Build the record of `add-service` without contacting Redis, with the
/// service-type rules `provision-catalog` applies (M6-C57).
pub fn plan_add_service(
    records_path: &Path,
    served_profiles: &[String],
) -> Result<ServicePlan, ProvisioningError> {
    let ServiceDocument { service } = read_document(records_path)?;
    let operations = operation_set("service.operations", &service.operations)?;
    let section = ServiceSection {
        id: service.id,
        service_type: service.service_type.clone(),
        display_name: service.display_name.clone(),
        operations: service.operations.clone(),
        http_forward_profile: service.http_forward_profile,
        exit_node_group_id: service.exit_node_group_id,
        forward_authorization: service.forward_authorization,
        proxy_options: service.proxy_options,
        http_body_zstd: service.http_body_zstd,
        fs_case_sensitivity: service.fs_case_sensitivity,
        fs_features: service.fs_features,
    };
    let capabilities = service_capabilities(&section, &operations, served_profiles)?;
    let plan = ServicePlan {
        service: ServiceSpec {
            tenant_id: service.tenant,
            device_id: service.device,
            service_id: service.id,
            service_type: service.service_type,
            display_name: service.display_name,
            capabilities,
            version: 1,
            active: true,
        },
        operations,
    };
    validate_service_addition(&plan.service)?;
    Ok(plan)
}

#[derive(Clone, Debug)]
pub struct GrantPlan {
    pub grant: GrantSpec,
}

impl GrantPlan {
    fn summary(&self) -> String {
        format!(
            "tenant={} user={} device={} service={} grant_operations={}{}",
            self.grant.tenant_id,
            self.grant.principal_id,
            self.grant.device_id,
            self.grant.service_id,
            self.grant
                .permissions
                .operations
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(","),
            self.grant
                .expires_at
                .map(|expiry| format!(" expires_at={}", expiry.to_rfc3339()))
                .unwrap_or_default(),
        )
    }
}

/// Build the grant of `set-grant` without contacting Redis.  The write also
/// checks it against the service record (`check_grant`).
pub fn plan_set_grant(
    records_path: &Path,
    now: DateTime<Utc>,
) -> Result<GrantPlan, ProvisioningError> {
    let GrantDocument { grant } = read_document(records_path)?;
    let operations = operation_set("grant.operations", &grant.operations)?;
    check_grant_expiry(grant.expires_at, now)?;
    Ok(GrantPlan {
        grant: GrantSpec {
            tenant_id: grant.tenant,
            principal_id: grant.user,
            device_id: grant.device,
            service_id: grant.service,
            permissions: PermissionSet { operations },
            constraints: serde_json::json!({}),
            expires_at: grant.expires_at,
            active: true,
        },
    })
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

fn dry_run_line(config: &ServeConfig, command: &str, summary: &str) -> String {
    format!(
        "Catalog change is valid for {}: {command} {summary}. \
         This dry run contacted no Redis authority and wrote nothing.",
        catalog_scope(config)
    )
}

fn catalog_scope(config: &ServeConfig) -> String {
    match &config.redis_cluster {
        Some(cluster) => format!(
            "namespace {} partition {}",
            config.redis_namespace, cluster.partition
        ),
        None => format!("namespace {}", config.redis_namespace),
    }
}

fn served_profiles(config: &ServeConfig) -> &[String] {
    config
        .http_forward
        .as_ref()
        .map_or(&[][..], |http_forward| http_forward.profiles.as_slice())
}

/// The connection `serve` makes, including its active-incarnation and
/// Redis-run fence: a change is only written where a relay is serving.
async fn connect(config: &ServeConfig) -> Result<ChangingCatalog, ProvisioningError> {
    let catalog = redis_connection::connect_profile(
        &config.redis_endpoint()?,
        &config.redis_namespace,
        &config.deployment_incarnation,
        &tls_material(config),
        config.redis_cluster.as_ref(),
    )
    .await?;
    if config.redis_cluster.is_some() {
        // Cluster construction is staged so first activation and recovery can
        // configure the same partition without adopting it. Ordinary writers
        // check its active, provisioned authority before changing records.
        catalog
            .ensure_provisioned()
            .await
            .map_err(ProvisioningError::from)?;
    }
    ChangingCatalog::new(catalog, config)
        .map_err(|error| ProvisioningError::Records(error.to_string()))
}

/// Prefix a catalog refusal with the command and the record it concerns.
fn refused(command: &str, what: &str, error: CatalogError) -> ProvisioningError {
    ProvisioningError::Records(format!("{command} refused for {what}: {error}"))
}

fn credential_write_error(plan: &CredentialPlan, error: CatalogError) -> ProvisioningError {
    match error {
        CatalogError::WriteOutcomeUnknown(cause) => ProvisioningError::WriteOutcomeUnknown {
            credential_id: plan.credential.credential_id,
            previous_credential_id: plan.previous_credential_id,
            cause,
        },
        other => refused(
            "add-credential",
            &format!(
                "credential {} for device {}",
                plan.credential.credential_id, plan.device_id
            ),
            other,
        ),
    }
}

const ADD_USER_USAGE: &str = "add-user requires --config PATH --records PATH [--dry-run]";
const RECHECK_USAGE: &str = "recheck-devices requires --config PATH";
const ADD_DEVICE_USAGE: &str = "add-device requires --config PATH --records PATH [--dry-run]";
const ADD_CREDENTIAL_USAGE: &str =
    "add-credential requires --config PATH --records PATH [--dry-run]";
const ADD_SERVICE_USAGE: &str = "add-service requires --config PATH --records PATH [--dry-run]";
const SET_GRANT_USAGE: &str = "set-grant requires --config PATH --records PATH [--dry-run]";
const SET_BODY_ZSTD_USAGE: &str = "set-body-zstd requires --config PATH --tenant UUID \
     --device UUID --service UUID --state on|off [--dry-run]";
const REVOKE_GRANT_USAGE: &str = "revoke-grant requires --config PATH --tenant UUID --user UUID \
     --device UUID --service UUID [--dry-run]";
const REVOKE_DEVICE_USAGE: &str =
    "revoke-device requires --config PATH --tenant UUID --device UUID [--dry-run]";
const REVOKE_CREDENTIAL_USAGE: &str = "revoke-credential requires --config PATH --tenant UUID \
     --device UUID --credential UUID [--dry-run]";

/// Rebuild a derived index only during an explicit maintenance window.
/// Stop relays and catalog writers first, including older versions.
pub async fn rebuild_exit_node_group_index(args: &[OsString]) -> Result<String, Box<dyn Error>> {
    const USAGE: &str = "rebuild-exit-node-group-index requires --config PATH --writers-stopped";
    let path = match args {
        [flag, path, ack]
            if flag == "--config" && ack == "--writers-stopped" && !path.is_empty() =>
        {
            path
        }
        [ack, flag, path]
            if flag == "--config" && ack == "--writers-stopped" && !path.is_empty() =>
        {
            path
        }
        _ => return Err(ProvisioningError::Usage(USAGE).into()),
    };
    let config = load_config(Path::new(path))?;
    let catalog = connect(&config).await?;
    let count = catalog
        .rebuild_exit_node_group_index()
        .await
        .map_err(|error| refused("rebuild-exit-node-group-index", "group index", error))?;
    Ok(format!(
        "Rebuilt {count} exit group memberships in {}.",
        catalog_scope(&config)
    ))
}

/// `tunnel-relay recheck-devices`, for whoever changed a record by hand: the
/// catalog's own commands tell the relays which device to look at (M6-C900).
pub async fn recheck_devices(args: &[OsString]) -> Result<String, Box<dyn Error>> {
    let [flag, path] = args else {
        return Err(ProvisioningError::Usage(RECHECK_USAGE).into());
    };
    if flag != "--config" || path.is_empty() {
        return Err(ProvisioningError::Usage(RECHECK_USAGE).into());
    }
    let config = load_config(Path::new(path))?;
    let checked = connect(&config).await?.recheck_devices().await;
    checked.map_err(|error| refused("recheck-devices", "devices", error))?;
    Ok(format!(
        "Every relay checks its connected devices in {} now.",
        catalog_scope(&config)
    ))
}

/// `tunnel-relay add-user`.  Returns the line to print.
pub async fn add_user(args: &[OsString]) -> Result<String, Box<dyn Error>> {
    let arguments = parse_arguments(args, ADD_USER_USAGE, true, &[])?;
    let config = load_config(&arguments.config)?;
    let records = arguments.records.as_deref().expect("records required");
    let plan = plan_add_user_for_config(records, &config)?;
    if arguments.dry_run {
        return Ok(dry_run_line(&config, "add-user", &plan.summary()));
    }
    let catalog = connect(&config).await?;
    catalog
        .add_user(&plan.user, &plan.identity, &plan.membership)
        .await
        .map_err(|error| refused("add-user", &format!("user {}", plan.user.user_id), error))?;
    Ok(format!(
        "Added to {}: {}.",
        catalog_scope(&config),
        plan.summary()
    ))
}

/// `tunnel-relay add-device`.  Returns the line to print.
pub async fn add_device(args: &[OsString]) -> Result<String, Box<dyn Error>> {
    let arguments = parse_arguments(args, ADD_DEVICE_USAGE, true, &[])?;
    let config = load_config(&arguments.config)?;
    let records = arguments.records.as_deref().expect("records required");
    let device_ca_pem = read_bounded(&config.device_tls_client_ca, "configured device CA")
        .map_err(ProvisioningError::Certificate)?;
    let plan = plan_add_device_with_ca(records, &device_ca_pem, Utc::now())?;
    if arguments.dry_run {
        return Ok(dry_run_line(&config, "add-device", &plan.summary()));
    }
    let catalog = connect(&config).await?;
    catalog
        .add_device(&plan.device, &plan.credential)
        .await
        .map_err(|error| {
            refused(
                "add-device",
                &format!("device {}", plan.device.device_id),
                error,
            )
        })?;
    Ok(format!(
        "Added to {}: {}.",
        catalog_scope(&config),
        plan.summary()
    ))
}

/// `tunnel-relay add-credential`: publish a new key's credential for an
/// existing device, retaining the previous credential through the bounded
/// overlap deadline.  Certificate verification happens before Redis is
/// contacted, and the catalog performs the owner/device/old-credential
/// relationship and validity-extension checks atomically.
pub async fn add_credential(args: &[OsString]) -> Result<String, Box<dyn Error>> {
    let arguments = parse_arguments(args, ADD_CREDENTIAL_USAGE, true, &[])?;
    let config = load_config(&arguments.config)?;
    let records = arguments.records.as_deref().expect("records required");
    let device_ca_pem = read_bounded(&config.device_tls_client_ca, "configured device CA")
        .map_err(ProvisioningError::Certificate)?;
    let plan = plan_add_credential(records, &device_ca_pem, Utc::now())?;
    if arguments.dry_run {
        return Ok(dry_run_line(&config, "add-credential", &plan.summary()));
    }
    let catalog = connect(&config).await?;
    catalog
        .add_credential(
            plan.owner_user_id,
            plan.previous_credential_id,
            &plan.credential,
            plan.overlap_until,
        )
        .await
        .map_err(|error| credential_write_error(&plan, error))?;
    Ok(format!(
        "Added credential in {}: {}.",
        catalog_scope(&config),
        plan.summary()
    ))
}

/// `tunnel-relay add-service`.  Returns the line to print.
pub async fn add_service(args: &[OsString]) -> Result<String, Box<dyn Error>> {
    let arguments = parse_arguments(args, ADD_SERVICE_USAGE, true, &[])?;
    let config = load_config(&arguments.config)?;
    let records = arguments.records.as_deref().expect("records required");
    let plan = plan_add_service(records, served_profiles(&config))?;
    if arguments.dry_run {
        return Ok(dry_run_line(&config, "add-service", &plan.summary()));
    }
    let catalog = connect(&config).await?;
    catalog.add_service(&plan.service).await.map_err(|error| {
        refused(
            "add-service",
            &format!("service {}", plan.service.service_id),
            error,
        )
    })?;
    Ok(format!(
        "Added to {}: {}.",
        catalog_scope(&config),
        plan.summary()
    ))
}

/// `tunnel-relay set-grant`: add a grant, or replace the grant for the same
/// user, device and service.  Returns the line to print.
pub async fn set_grant(args: &[OsString]) -> Result<String, Box<dyn Error>> {
    let arguments = parse_arguments(args, SET_GRANT_USAGE, true, &[])?;
    let config = load_config(&arguments.config)?;
    let records = arguments.records.as_deref().expect("records required");
    let plan = plan_set_grant(records, Utc::now())?;
    if arguments.dry_run {
        return Ok(dry_run_line(&config, "set-grant", &plan.summary()));
    }
    let catalog = connect(&config).await?;
    let grant = &plan.grant;
    let what = format!("service {} on device {}", grant.service_id, grant.device_id);
    // `upsert_grant` requires only that the device exists.  A grant on a
    // revoked device authorizes nothing, so reporting "Added grant" for one
    // would mislead the operator (M6-C31 review): refuse it.
    match catalog
        .device_active(grant.tenant_id, grant.device_id)
        .await
        .map_err(|error| refused("set-grant", &what, error))?
    {
        Some(true) => {}
        Some(false) => {
            return Err(ProvisioningError::Records(format!(
                "set-grant refused for {what}: the device is revoked; a revoked device \
                 cannot be granted anything"
            ))
            .into());
        }
        None => {
            return Err(ProvisioningError::Records(format!(
                "set-grant refused for {what}: no device with that identifier in tenant {}",
                grant.tenant_id
            ))
            .into());
        }
    }
    // The service's type and operations decide which grants authorize
    // anything; the catalog's grant script checks only that it exists.
    let service = catalog
        .read_service(grant.tenant_id, grant.device_id, grant.service_id)
        .await
        .map_err(|error| refused("set-grant", &what, error))?
        .filter(|service| service.active)
        .ok_or_else(|| {
            ProvisioningError::Records(format!(
                "set-grant refused for {what}: no active service with that identifier in \
                 tenant {}",
                grant.tenant_id
            ))
        })?;
    let service_operations: BTreeSet<String> = service
        .capabilities
        .get("operations")
        .and_then(serde_json::Value::as_array)
        .map(|operations| {
            operations
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    check_grant(
        &service.service_type,
        &service_operations,
        &grant.permissions.operations,
    )?;
    let snapshot = catalog
        .upsert_grant(grant)
        .await
        .map_err(|error| match error {
            CatalogError::InvalidInput("grant tenant relationship") => {
                ProvisioningError::Records(format!(
                    "set-grant refused for {what}: user {} must be an active member of tenant {}, \
                 and the tenant, device and service must exist",
                    grant.principal_id, grant.tenant_id
                ))
            }
            other => refused("set-grant", &what, other),
        })?;
    Ok(format!(
        "{} grant in {}: {} revision={}.",
        if snapshot.revision == 1 {
            "Added"
        } else {
            "Replaced"
        },
        catalog_scope(&config),
        plan.summary(),
        snapshot.revision
    ))
}

/// Take `--state on|off` out of the arguments.
fn take_state(args: &[OsString]) -> Result<(bool, Vec<OsString>), ProvisioningError> {
    let usage = || ProvisioningError::Usage(SET_BODY_ZSTD_USAGE);
    let at = args
        .iter()
        .position(|argument| argument == "--state")
        .ok_or_else(usage)?;
    let state = match args.get(at + 1).and_then(|value| value.to_str()) {
        Some("on") => true,
        Some("off") => false,
        _ => return Err(usage()),
    };
    let mut rest = args.to_vec();
    rest.drain(at..at + 2);
    Ok((state, rest))
}

/// The service's capabilities with body compression allowed or refused.
fn with_body_zstd(
    service: &ServiceSpec,
    allowed: bool,
) -> Result<serde_json::Value, ProvisioningError> {
    let profile = service
        .capabilities
        .get(crate::HTTP_FORWARD_PROFILE_CAPABILITY)
        .and_then(serde_json::Value::as_str);
    if service.service_type != crate::HTTP_FORWARD_SERVICE_TYPE
        || profile != Some(tunnel_http_forward::proxy::PROFILE_ID)
    {
        return Err(ProvisioningError::Records(format!(
            "set-body-zstd refused for service {}: only an \"http-proxy-v1\" service \
             compresses bodies, so there is nothing to change",
            service.service_id
        )));
    }
    let mut capabilities = service.capabilities.clone();
    capabilities[crate::service_capabilities::HTTP_BODY_ZSTD_CAPABILITY] = allowed.into();
    Ok(capabilities)
}

/// `tunnel-relay set-body-zstd`: allow or refuse compressed HTTP bodies for
/// one service of one device (M6-C867).  Returns the line to print.
pub async fn set_body_zstd(args: &[OsString]) -> Result<String, Box<dyn Error>> {
    let (allowed, args) = take_state(args)?;
    let arguments = parse_arguments(
        &args,
        SET_BODY_ZSTD_USAGE,
        false,
        &["--tenant", "--device", "--service"],
    )?;
    let config = load_config(&arguments.config)?;
    let (tenant, device, service) = (
        arguments.id("--tenant"),
        arguments.id("--device"),
        arguments.id("--service"),
    );
    let summary =
        format!("tenant={tenant} device={device} service={service} http_body_zstd={allowed}");
    if arguments.dry_run {
        return Ok(dry_run_line(&config, "set-body-zstd", &summary));
    }
    let catalog = connect(&config).await?;
    let what = || format!("active service (device={device} service={service})");
    let record = catalog
        .read_service(tenant, device, service)
        .await
        .map_err(|error| refused("set-body-zstd", &what(), error))?
        .filter(|record| record.active)
        .ok_or_else(|| not_found("set-body-zstd", what(), CatalogError::NotFound))?;
    let capabilities = with_body_zstd(&record, allowed)?;
    let version = catalog
        .replace_service_capabilities(&record, &capabilities)
        .await
        .map_err(|error| not_found("set-body-zstd", what(), error))?;
    Ok(format!(
        "Changed service in {}: {summary} version={version}. New requests follow it \
         now; a request already admitted keeps what it started with.",
        catalog_scope(&config)
    ))
}

fn not_found(command: &str, what: String, error: CatalogError) -> ProvisioningError {
    match error {
        CatalogError::NotFound => {
            ProvisioningError::Records(format!("{command} refused: no {what} in this namespace"))
        }
        other => refused(command, &what, other),
    }
}

/// `tunnel-relay revoke-grant`.  Returns the line to print.
pub async fn revoke_grant(args: &[OsString]) -> Result<String, Box<dyn Error>> {
    let arguments = parse_arguments(
        args,
        REVOKE_GRANT_USAGE,
        false,
        &["--tenant", "--user", "--device", "--service"],
    )?;
    let config = load_config(&arguments.config)?;
    let (tenant, user, device, service) = (
        arguments.id("--tenant"),
        arguments.id("--user"),
        arguments.id("--device"),
        arguments.id("--service"),
    );
    let summary = format!("tenant={tenant} user={user} device={device} service={service}");
    if arguments.dry_run {
        return Ok(dry_run_line(&config, "revoke-grant", &summary));
    }
    let catalog = connect(&config).await?;
    let revision = catalog
        .revoke_grant(tenant, user, device, service, Utc::now())
        .await
        .map_err(|error| not_found("revoke-grant", format!("grant ({summary})"), error))?;
    Ok(format!(
        "Revoked grant in {}: {summary} revision={revision}. New requests are \
         refused now; a stream already admitted ends within its 5 s authorization snapshot.",
        catalog_scope(&config)
    ))
}

/// `tunnel-relay revoke-device`: deactivate a device, every credential and
/// grant it has, and its owner lease.  Returns the line to print.
pub async fn revoke_device(args: &[OsString]) -> Result<String, Box<dyn Error>> {
    let arguments = parse_arguments(args, REVOKE_DEVICE_USAGE, false, &["--tenant", "--device"])?;
    let config = load_config(&arguments.config)?;
    let (tenant, device) = (arguments.id("--tenant"), arguments.id("--device"));
    let summary = format!("tenant={tenant} device={device}");
    if arguments.dry_run {
        return Ok(dry_run_line(&config, "revoke-device", &summary));
    }
    let catalog = connect(&config).await?;
    let version = catalog
        .revoke_device(tenant, device, Utc::now())
        .await
        .map_err(|error| not_found("revoke-device", format!("device ({summary})"), error))?;
    Ok(format!(
        "Revoked device in {}: {summary} device_version={version}. Its credentials \
         and grants are revoked and its live session is closed at the relay's next \
         maintenance check.",
        catalog_scope(&config)
    ))
}

/// `tunnel-relay revoke-credential`: revoke one credential of a device, as
/// for a lost key.  Returns the line to print.
pub async fn revoke_credential(args: &[OsString]) -> Result<String, Box<dyn Error>> {
    let arguments = parse_arguments(
        args,
        REVOKE_CREDENTIAL_USAGE,
        false,
        &["--tenant", "--device", "--credential"],
    )?;
    let config = load_config(&arguments.config)?;
    let (tenant, device, credential) = (
        arguments.id("--tenant"),
        arguments.id("--device"),
        arguments.id("--credential"),
    );
    let summary = format!("tenant={tenant} device={device} credential={credential}");
    if arguments.dry_run {
        return Ok(dry_run_line(&config, "revoke-credential", &summary));
    }
    let catalog = connect(&config).await?;
    let version = catalog
        .revoke_credential(tenant, device, credential, Utc::now())
        .await
        .map_err(|error| {
            not_found(
                "revoke-credential",
                format!("active credential ({summary})"),
                error,
            )
        })?;
    Ok(format!(
        "Revoked credential in {}: {summary} device_version={version}. A session \
         using it is closed at the relay's next maintenance check.",
        catalog_scope(&config)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    const TENANT: &str = "6f1d7a3e-0b0c-4c1e-9f55-1a2b3c4d5e01";
    const USER: &str = "6f1d7a3e-0b0c-4c1e-9f55-1a2b3c4d5e02";
    const DEVICE: &str = "6f1d7a3e-0b0c-4c1e-9f55-1a2b3c4d5e03";
    const SERVICE: &str = "6f1d7a3e-0b0c-4c1e-9f55-1a2b3c4d5e04";

    #[test]
    fn body_compression_is_changed_only_on_an_http_proxy_service() {
        let args = |list: &[&str]| list.iter().map(OsString::from).collect::<Vec<_>>();
        for (list, expected) in [
            (&["--state", "on", "--dry-run"][..], Some((true, 1))),
            (&["--config", "a", "--state", "off"], Some((false, 2))),
            (&["--state"], None),
            (&["--state", "true"], None),
            (&["--config", "a"], None),
        ] {
            let taken = take_state(&args(list)).ok();
            assert_eq!(
                taken.map(|(on, rest)| (on, rest.len())),
                expected,
                "{list:?}"
            );
        }
        // A second --state is left over, and no flag has that name.
        let (_, rest) = take_state(&args(&["--state", "on", "--state", "off"])).unwrap();
        assert!(parse_arguments(&rest, SET_BODY_ZSTD_USAGE, false, &[]).is_err());

        let service = |service_type: &str, capabilities| ServiceSpec {
            tenant_id: Uuid::nil(),
            device_id: Uuid::nil(),
            service_id: Uuid::nil(),
            service_type: service_type.into(),
            display_name: String::new(),
            capabilities,
            version: 1,
            active: true,
        };
        let proxy = service(
            "http-forward",
            serde_json::json!({
                "operations": ["http:invoke"],
                "http_forward_profile": "http-proxy-v1",
                "proxy_options": {"cookies": true},
            }),
        );
        for allowed in [true, false] {
            let changed = with_body_zstd(&proxy, allowed).unwrap();
            assert_eq!(
                crate::service_capabilities::allows_body_zstd(&changed),
                allowed
            );
            let mut expected = proxy.capabilities.clone();
            expected["http_body_zstd"] = allowed.into();
            assert_eq!(changed, expected, "nothing else changes");
        }
        for other in [
            service("echo", serde_json::json!({"operations": ["echo:invoke"]})),
            service(
                "http-forward",
                serde_json::json!({"http_forward_profile": "mcp-2025-11-25"}),
            ),
        ] {
            let error = with_body_zstd(&other, false).unwrap_err().to_string();
            assert!(error.contains("nothing to change"), "{error}");
        }
    }

    #[test]
    fn arguments_require_each_flag_once_and_refuse_anything_else() {
        let parsed = parse_arguments(
            &args(&["--config", "r.toml", "--records", "u.toml", "--dry-run"]),
            ADD_USER_USAGE,
            true,
            &[],
        )
        .expect("complete records arguments");
        assert!(parsed.dry_run);
        assert_eq!(parsed.records, Some(PathBuf::from("u.toml")));
        let parsed = parse_arguments(
            &args(&["--tenant", TENANT, "--config", "r.toml", "--device", DEVICE]),
            REVOKE_DEVICE_USAGE,
            false,
            &["--tenant", "--device"],
        )
        .expect("complete identifier arguments");
        assert_eq!(parsed.id("--device").to_string(), DEVICE);
        assert!(!parsed.dry_run);
        for (bad, records, flags) in [
            (&["--config", "r"][..], true, &[][..]),
            (&["--records", "u"][..], true, &[][..]),
            (
                &["--config", "r", "--records", "u", "--force"][..],
                true,
                &[][..],
            ),
            (
                &["--config", "r", "--records", "u", "--dry-run", "--dry-run"][..],
                true,
                &[][..],
            ),
            (
                &["--config", "r", "--config", "s", "--records", "u"][..],
                true,
                &[][..],
            ),
            (&["--config", "", "--records", "u"][..], true, &[][..]),
            // Revocations take identifiers, never a records document.
            (
                &[
                    "--config",
                    "r",
                    "--records",
                    "u",
                    "--tenant",
                    TENANT,
                    "--device",
                    DEVICE,
                ][..],
                false,
                &["--tenant", "--device"][..],
            ),
            (
                &["--config", "r", "--tenant", TENANT][..],
                false,
                &["--tenant", "--device"][..],
            ),
            (
                &[
                    "--config",
                    "r",
                    "--tenant",
                    "not-a-uuid",
                    "--device",
                    DEVICE,
                ][..],
                false,
                &["--tenant", "--device"][..],
            ),
            (
                &[
                    "--config", "r", "--tenant", TENANT, "--tenant", TENANT, "--device", DEVICE,
                ][..],
                false,
                &["--tenant", "--device"][..],
            ),
            (
                &[
                    "--config", "r", "--tenant", TENANT, "--device", DEVICE, "--user", USER,
                ][..],
                false,
                &["--tenant", "--device"][..],
            ),
            (&["--config"][..], false, &[][..]),
        ] {
            assert!(
                parse_arguments(&args(bad), REVOKE_DEVICE_USAGE, records, flags).is_err(),
                "{bad:?} must be refused"
            );
        }
    }

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn scratch() -> Scratch {
        let dir = std::env::temp_dir().join(format!("m6c31-plan-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create scratch directory");
        Scratch(dir)
    }

    fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, text).expect("write document");
        path
    }

    #[test]
    fn add_user_plan_binds_the_relay_issuer_and_refuses_bad_documents() {
        let dir = scratch();
        let path = write(
            &dir.0,
            "user.toml",
            &format!(
                "[user]\ntenant = \"{TENANT}\"\nid = \"{USER}\"\ndisplay_name = \"u\"\n\
                 oidc_subject = \"second-user\"\nrole = \"admin\"\n"
            ),
        );
        let plan = plan_add_user(&path, "https://issuer.invalid/").expect("valid user");
        assert_eq!(plan.identity.issuer, "https://issuer.invalid/");
        assert_eq!(plan.identity.subject, "second-user");
        assert_eq!(plan.membership.role, MembershipRole::Admin);
        assert_eq!(plan.membership.tenant_id.to_string(), TENANT);
        // The catalog's own identity rule, applied offline.
        let blank = write(
            &dir.0,
            "blank.toml",
            &format!(
                "[user]\ntenant = \"{TENANT}\"\nid = \"{USER}\"\ndisplay_name = \"u\"\n\
                 oidc_subject = \"  \"\n"
            ),
        );
        let error = plan_add_user(&blank, "https://issuer.invalid/").expect_err("blank subject");
        assert!(error.to_string().contains("user addition"), "{error}");
        // No tenant, an unknown field: refused by the document schema.
        let missing = write(
            &dir.0,
            "missing.toml",
            &format!("[user]\nid = \"{USER}\"\ndisplay_name = \"u\"\noidc_subject = \"s\"\n"),
        );
        assert!(plan_add_user(&missing, "https://issuer.invalid/").is_err());
        let extra = write(
            &dir.0,
            "extra.toml",
            &format!(
                "[user]\ntenant = \"{TENANT}\"\nid = \"{USER}\"\ndisplay_name = \"u\"\n\
                 oidc_subject = \"s\"\ndevice = \"{DEVICE}\"\n"
            ),
        );
        assert!(plan_add_user(&extra, "https://issuer.invalid/").is_err());
    }

    fn certificate(san: &str) -> String {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("generate key");
        let mut params = rcgen::CertificateParams::default();
        params.subject_alt_names.push(rcgen::SanType::URI(
            san.to_owned().try_into().expect("URI SAN"),
        ));
        params.self_signed(&key).expect("self-sign").pem()
    }

    fn trusted_device_certificate(device_id: Uuid) -> (String, String) {
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
            KeyUsagePurpose, SanType,
        };
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("ca key");
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = ca_params.self_signed(&ca_key).expect("ca certificate");
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("leaf key");
        let mut leaf_params = CertificateParams::default();
        leaf_params.subject_alt_names.push(SanType::URI(
            format!("urn:agent-tunnel:device:{device_id}")
                .try_into()
                .expect("device SAN"),
        ));
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let leaf = leaf_params
            .signed_by(
                &leaf_key,
                &rcgen::Issuer::from_ca_cert_der(ca.der(), &ca_key)
                    .expect("synthetic certificate authority"),
            )
            .expect("leaf certificate");
        (leaf.pem(), ca.pem())
    }

    #[test]
    fn add_device_plan_derives_the_credential_and_refuses_another_device_certificate() {
        let dir = scratch();
        let document = format!(
            "[device]\ntenant = \"{TENANT}\"\nowner = \"{USER}\"\nid = \"{DEVICE}\"\n\
             display_name = \"d\"\ncertificate = \"device.pem\"\n"
        );
        let path = write(&dir.0, "device.toml", &document);
        write(
            &dir.0,
            "device.pem",
            &certificate(&format!("urn:agent-tunnel:device:{DEVICE}")),
        );
        let plan = plan_add_device(&path, Utc::now()).expect("valid device");
        assert_eq!(plan.device.owner_user_id.to_string(), USER);
        assert_eq!(plan.credential.spki_fingerprint.len(), 64);
        assert!(plan.summary().contains("spki_sha256="));
        write(
            &dir.0,
            "device.pem",
            &certificate(&format!("urn:agent-tunnel:device:{}", Uuid::new_v4())),
        );
        let error = plan_add_device(&path, Utc::now()).expect_err("another device's SAN");
        assert!(error.to_string().contains("must name device.id"), "{error}");
    }

    #[test]
    fn ca_bound_add_device_requires_the_configured_client_ca() {
        let dir = scratch();
        let device_id = Uuid::parse_str(DEVICE).expect("device id");
        let document = format!(
            "[device]\ntenant = \"{TENANT}\"\nowner = \"{USER}\"\nid = \"{DEVICE}\"\n\
             display_name = \"d\"\ncertificate = \"device.pem\"\n"
        );
        let path = write(&dir.0, "device.toml", &document);
        let (certificate, ca) = trusted_device_certificate(device_id);
        write(&dir.0, "device.pem", &certificate);
        let plan = plan_add_device_with_ca(&path, ca.as_bytes(), Utc::now())
            .expect("trusted client certificate");
        assert_eq!(plan.device.device_id, device_id);

        let other_ca = trusted_device_certificate(Uuid::new_v4()).1;
        let refused = plan_add_device_with_ca(&path, other_ca.as_bytes(), Utc::now())
            .expect_err("certificate from another CA");
        assert!(refused.to_string().contains("certificate"), "{refused}");
    }

    #[test]
    fn renewal_plan_verifies_client_chain_binds_device_and_bounds_overlap() {
        let device_id = Uuid::parse_str(DEVICE).expect("device id");
        let (certificate, ca) = trusted_device_certificate(device_id);
        let now = Utc::now();
        let replacement = Uuid::new_v4();
        let plan = plan_add_credential_from_pem(
            CredentialPlanInput {
                tenant_id: Uuid::parse_str(TENANT).expect("tenant"),
                device_id,
                owner_user_id: Uuid::parse_str(USER).expect("owner"),
                previous_credential_id: Uuid::new_v4(),
                credential_id: replacement,
            },
            certificate.as_bytes(),
            ca.as_bytes(),
            now + chrono::Duration::hours(1),
            now,
        )
        .expect("trusted renewal certificate");
        assert_eq!(plan.device_id, device_id);
        assert_eq!(plan.credential.credential_id, replacement);
        assert!(plan.credential.active);
        assert_eq!(plan.credential.revoked_at, None);

        let past = plan_add_credential_from_pem(
            CredentialPlanInput {
                tenant_id: plan.tenant_id,
                device_id,
                owner_user_id: plan.owner_user_id,
                previous_credential_id: plan.previous_credential_id,
                credential_id: Uuid::new_v4(),
            },
            certificate.as_bytes(),
            ca.as_bytes(),
            now,
            now,
        )
        .expect_err("zero overlap");
        assert!(past.to_string().contains("overlap_until"), "{past}");

        let too_long = plan_add_credential_from_pem(
            CredentialPlanInput {
                tenant_id: plan.tenant_id,
                device_id,
                owner_user_id: plan.owner_user_id,
                previous_credential_id: plan.previous_credential_id,
                credential_id: Uuid::new_v4(),
            },
            certificate.as_bytes(),
            ca.as_bytes(),
            now + chrono::Duration::hours(24) + chrono::Duration::seconds(1),
            now,
        )
        .expect_err("overlap exceeds 24 hours");
        assert!(too_long.to_string().contains("24 hours"), "{too_long}");
    }

    #[test]
    fn renewal_plan_refuses_wrong_ca_purpose_role_and_oversized_chain() {
        let device_id = Uuid::parse_str(DEVICE).expect("device id");
        let (certificate, ca) = trusted_device_certificate(device_id);
        let other_ca = trusted_device_certificate(Uuid::new_v4()).1;
        let now = Utc::now();
        let common = |certificate: &[u8], ca: &[u8]| {
            plan_add_credential_from_pem(
                CredentialPlanInput {
                    tenant_id: Uuid::parse_str(TENANT).expect("tenant"),
                    device_id,
                    owner_user_id: Uuid::parse_str(USER).expect("owner"),
                    previous_credential_id: Uuid::new_v4(),
                    credential_id: Uuid::new_v4(),
                },
                certificate,
                ca,
                now + chrono::Duration::hours(1),
                now,
            )
        };
        let wrong_ca = common(certificate.as_bytes(), other_ca.as_bytes())
            .expect_err("untrusted renewal chain");
        assert!(wrong_ca.to_string().contains("certificate"), "{wrong_ca}");

        // Cross the DER limit while staying below the separate PEM file
        // bound. A fixed repeat count trips the wrong guard for ML-DSA.
        let der_bytes = tunnel_transport::pem::certs(&mut certificate.as_bytes())
            .next()
            .expect("one leaf")
            .expect("valid PEM")
            .as_ref()
            .len();
        let oversized =
            certificate.repeat(crate::provisioning::MAX_RENEWAL_CHAIN_DER_BYTES / der_bytes + 1);
        assert!(oversized.len() <= crate::provisioning::MAX_PROVISIONING_FILE_BYTES as usize);
        let too_large =
            common(oversized.as_bytes(), ca.as_bytes()).expect_err("oversized renewal chain");
        assert!(too_large.to_string().contains("DER"), "{too_large}");
        let above_pem_cap =
            vec![b' '; crate::provisioning::MAX_PROVISIONING_FILE_BYTES as usize + 1];
        let pem_error = common(&above_pem_cap, ca.as_bytes()).expect_err("PEM file too large");
        assert!(pem_error.to_string().contains("PEM"), "{pem_error}");

        let peer = {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("peer key");
            let mut params = rcgen::CertificateParams::default();
            params.subject_alt_names.push(rcgen::SanType::URI(
                "urn:agent-tunnel:peer:relay-01"
                    .try_into()
                    .expect("peer SAN"),
            ));
            params.self_signed(&key).expect("peer certificate").pem()
        };
        let peer_error = common(peer.as_bytes(), ca.as_bytes()).expect_err("peer role");
        assert!(
            peer_error.to_string().contains("certificate"),
            "{peer_error}"
        );
    }

    #[test]
    fn renewal_records_are_relative_and_strict() {
        let dir = scratch();
        let device_id = Uuid::parse_str(DEVICE).expect("device id");
        let (certificate, ca) = trusted_device_certificate(device_id);
        write(&dir.0, "renewed.pem", &certificate);
        let now = Utc::now();
        let records = write(
            &dir.0,
            "renewal.toml",
            &format!(
                "[credential]\ntenant = \"{TENANT}\"\ndevice = \"{DEVICE}\"\nowner = \"{USER}\"\n\
                 previous_credential = \"{}\"\nid = \"{}\"\ncertificate = \"renewed.pem\"\n\
                 overlap_until = \"{}\"\n",
                Uuid::new_v4(),
                Uuid::new_v4(),
                (now + chrono::Duration::hours(1)).to_rfc3339()
            ),
        );
        let plan = plan_add_credential(&records, ca.as_bytes(), now).expect("renewal records");
        assert_eq!(plan.device_id, device_id);
        let missing_id = write(
            &dir.0,
            "missing-id.toml",
            &fs::read_to_string(&records)
                .expect("records")
                .replace(&format!("id = \"{}\"\n", plan.credential.credential_id), ""),
        );
        assert!(
            plan_add_credential(&missing_id, ca.as_bytes(), now).is_err(),
            "a renewal must name a stable replacement ID"
        );
        let extra = write(
            &dir.0,
            "extra.toml",
            &format!(
                "{}\n[credential.extra]\nvalue = true\n",
                fs::read_to_string(&records).expect("records")
            ),
        );
        assert!(plan_add_credential(&extra, ca.as_bytes(), now).is_err());

        let unknown = credential_write_error(
            &plan,
            CatalogError::WriteOutcomeUnknown(tunnel_catalog::UnknownWriteCause::ReplyTimeout),
        );
        let message = unknown.to_string();
        assert!(message.contains("outcome unknown"), "{message}");
        assert!(
            message.contains(&plan.credential.credential_id.to_string()),
            "{message}"
        );
        assert!(message.contains("reconcile"), "{message}");
        assert!(message.contains("Do not retry"), "{message}");
    }

    #[test]
    fn add_service_plan_applies_the_provisioning_service_rules() {
        let dir = scratch();
        let base = format!(
            "[service]\ntenant = \"{TENANT}\"\ndevice = \"{DEVICE}\"\nid = \"{SERVICE}\"\n\
             display_name = \"s\"\n"
        );
        let echo = write(
            &dir.0,
            "echo.toml",
            &format!("{base}type = \"echo\"\noperations = [\"echo:invoke\"]\n"),
        );
        let plan = plan_add_service(&echo, &[]).expect("echo service");
        assert_eq!(
            plan.service.capabilities,
            serde_json::json!({"operations": ["echo:invoke"]})
        );
        let mcp = write(
            &dir.0,
            "mcp.toml",
            &format!(
                "{base}type = \"http-forward\"\noperations = [\"http:invoke\"]\n\
                 http_forward_profile = \"mcp-2025-11-25\"\n"
            ),
        );
        let error = plan_add_service(&mcp, &[]).expect_err("profile not served");
        assert!(
            error.to_string().contains("is not served by this relay"),
            "{error}"
        );
        let plan = plan_add_service(&mcp, &["mcp-2025-11-25".to_owned()]).expect("served");
        assert!(
            plan.summary()
                .contains("http_forward_profile=mcp-2025-11-25")
        );
        let group = "6f1d7a3e-0b0c-4c1e-9f55-1a2b3c4d5e05";
        let proxy = write(
            &dir.0,
            "proxy.toml",
            &format!(
                "{base}type = \"http-forward\"\noperations = [\"http:invoke\"]\n\
                 http_forward_profile = \"http-proxy-v1\"\nexit_node_group_id = \"{group}\"\n"
            ),
        );
        let plan =
            plan_add_service(&proxy, &["http-proxy-v1".to_owned()]).expect("proxy group service");
        assert_eq!(
            plan.service.capabilities[crate::service_capabilities::EXIT_NODE_GROUP_ID_CAPABILITY],
            serde_json::Value::String(group.into())
        );
        assert!(
            plan.summary()
                .contains(&format!("exit_node_group_id={group}"))
        );
        let forwarding = write(
            &dir.0,
            "proxy-forward-authorization.toml",
            &format!(
                "{base}type = \"http-forward\"\noperations = [\"http:invoke\"]\n\
                 http_forward_profile = \"http-proxy-v1\"\nforward_authorization = true\n"
            ),
        );
        let plan = plan_add_service(&forwarding, &["http-proxy-v1".to_owned()])
            .expect("proxy authorization forwarding opt-in");
        assert_eq!(
            plan.service.capabilities
                [crate::service_capabilities::FORWARD_AUTHORIZATION_CAPABILITY],
            serde_json::Value::Bool(true)
        );
        assert!(plan.summary().contains("forward_authorization=true"));
        let no_forwarding = write(
            &dir.0,
            "proxy-no-forward-authorization.toml",
            &format!(
                "{base}type = \"http-forward\"\noperations = [\"http:invoke\"]\n\
                 http_forward_profile = \"http-proxy-v1\"\n"
            ),
        );
        let plan = plan_add_service(&no_forwarding, &["http-proxy-v1".to_owned()])
            .expect("proxy without authorization forwarding");
        assert!(
            plan.service
                .capabilities
                .get(crate::service_capabilities::FORWARD_AUTHORIZATION_CAPABILITY)
                .is_none()
        );
        let mcp_forwarding = write(
            &dir.0,
            "mcp-forward-authorization.toml",
            &format!(
                "{base}type = \"http-forward\"\noperations = [\"http:invoke\"]\n\
                 http_forward_profile = \"mcp-2025-11-25\"\nforward_authorization = true\n"
            ),
        );
        assert!(
            plan_add_service(&mcp_forwarding, &["mcp-2025-11-25".to_owned()])
                .expect_err("authorization forwarding on MCP")
                .to_string()
                .contains("applies only")
        );
        for (field, expected) in [
            ("", None),
            ("http_body_zstd = false\n", Some(false)),
            ("http_body_zstd = true\n", Some(true)),
        ] {
            let service = write(
                &dir.0,
                "proxy-body-zstd.toml",
                &format!(
                    "{base}type = \"http-forward\"\noperations = [\"http:invoke\"]\n\
                     http_forward_profile = \"http-proxy-v1\"\n{field}"
                ),
            );
            let plan = plan_add_service(&service, &["http-proxy-v1".to_owned()]).expect(field);
            assert_eq!(
                plan.service
                    .capabilities
                    .get(crate::service_capabilities::HTTP_BODY_ZSTD_CAPABILITY),
                expected.map(serde_json::Value::Bool).as_ref()
            );
            for value in [true, false] {
                assert_eq!(
                    plan.summary().contains(&format!(" http_body_zstd={value}")),
                    expected == Some(value)
                );
            }
        }
        let mcp_zstd = write(
            &dir.0,
            "mcp-body-zstd.toml",
            &format!(
                "{base}type = \"http-forward\"\noperations = [\"http:invoke\"]\n\
                 http_forward_profile = \"mcp-2025-11-25\"\nhttp_body_zstd = true\n"
            ),
        );
        let error = plan_add_service(&mcp_zstd, &["mcp-2025-11-25".to_owned()])
            .expect_err("body compression on MCP")
            .to_string();
        assert!(error.contains("http_body_zstd applies only"), "{error}");
        let invalid_profile = write(
            &dir.0,
            "invalid-group-profile.toml",
            &format!(
                "{base}type = \"http-forward\"\noperations = [\"http:invoke\"]\n\
                 http_forward_profile = \"mcp-2025-11-25\"\nexit_node_group_id = \"{group}\"\n"
            ),
        );
        assert!(
            plan_add_service(&invalid_profile, &["mcp-2025-11-25".to_owned()])
                .expect_err("group on non-proxy profile")
                .to_string()
                .contains("applies only")
        );
        let files = write(
            &dir.0,
            "files.toml",
            &format!("{base}type = \"files\"\noperations = [\"files:read\"]\n"),
        );
        assert!(plan_add_service(&files, &[]).is_err());

        let fs = write(
            &dir.0,
            "fs-native-rename.toml",
            &format!(
                "{base}type = \"fs\"\noperations = [\"fs:connect\", \"fs:write\", \"fs:delete\"]\n\
                 fs_case_sensitivity = \"sensitive\"\nfs_features = [\"atomicRename\"]\n"
            ),
        );
        let plan = plan_add_service(&fs, &[]).expect("filesystem service with native rename");
        assert_eq!(
            plan.service.capabilities[crate::FS_FEATURES_CAPABILITY],
            serde_json::json!(["atomicRename"])
        );
        assert!(plan.summary().contains("fs_features=atomicRename"));
    }

    #[test]
    fn set_grant_plan_refuses_wildcards_and_past_expiry_and_check_grant_applies_service_rules() {
        let dir = scratch();
        let grant = |operations: &str, expiry: &str| {
            format!(
                "[grant]\ntenant = \"{TENANT}\"\nuser = \"{USER}\"\ndevice = \"{DEVICE}\"\n\
                 service = \"{SERVICE}\"\noperations = {operations}\n{expiry}"
            )
        };
        let ok = write(&dir.0, "ok.toml", &grant("[\"echo:invoke\"]", ""));
        let plan = plan_set_grant(&ok, Utc::now()).expect("valid grant");
        assert!(plan.grant.permissions.allows("echo:invoke"));
        let wildcard = write(&dir.0, "wild.toml", &grant("[\"*\"]", ""));
        assert!(
            plan_set_grant(&wildcard, Utc::now())
                .expect_err("wildcard")
                .to_string()
                .contains("wildcards are not supported")
        );
        let past = write(
            &dir.0,
            "past.toml",
            &grant(
                "[\"echo:invoke\"]",
                "expires_at = \"2020-01-01T00:00:00Z\"\n",
            ),
        );
        assert!(
            plan_set_grant(&past, Utc::now())
                .expect_err("past expiry")
                .to_string()
                .contains("already in the past")
        );
        // What the write checks against the service record it reads.
        let set = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        assert!(check_grant("echo", &set(&["echo:invoke"]), &set(&["echo:invoke"])).is_ok());
        assert!(check_grant("echo", &set(&["echo:invoke"]), &set(&["fs:read"])).is_err());
        assert!(check_grant("fs", &set(&["fs:connect", "fs:read"]), &set(&["fs:read"])).is_err());
    }
}
