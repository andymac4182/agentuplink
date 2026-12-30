//! Operator bootstrap of one relay's Redis authority (task row M6-C21).
//!
//! Before this module, nothing shipped could create the records a relay
//! authorizes against -- tenant, user and issuer identity, membership, device,
//! device credential, service and grant -- or activate the first deployment
//! incarnation `serve` requires.  Only the test harness could, through
//! `Catalog::seed_fixture` (refused outside `test-`/`fixture-` namespaces) and
//! `RedisCatalog::activate_deployment_incarnation` (which will also *replace*
//! an incarnation, a recovery transition).
//!
//! Two `tunnel-relay` subcommands sit on this module:
//!
//! * `activate-first-incarnation --config RELAY.toml` binds the relay's
//!   configured `deployment_incarnation` to an **empty** namespace, using
//!   `RedisCatalog::activate_first_deployment_incarnation`, which refuses any
//!   namespace that already holds a key.
//! * `provision-catalog --config RELAY.toml --records RECORDS.toml
//!   [--dry-run]` writes exactly one tenant, one user, one device with one
//!   credential, one service and one grant, using
//!   `RedisCatalog::provision_initial_catalog`, which applies the fixture
//!   seed's own validation, reservation and writer.  The service is an
//!   `echo`, an `http-forward` (selected by `http_forward_profile`) or an
//!   `fs` export, written with the capability the relay serves its type by;
//!   the dry run refuses any other type and any record of these types the
//!   relay could not serve (task row M6-C57).
//!
//! **What this module decides, and what it deliberately does not.**  It reads
//! the relay's own `ServeConfig` for the Redis authority, namespace,
//! incarnation and caller policies, so the records land where `serve` will
//! look and the identity binds to the provider `serve` will verify. It derives
//! the credential's SPKI pin, serial and validity from the device certificate
//! with `tunnel_transport::leaf_identity_from_der`, the parser the device
//! listener applies after the handshake, and it requires that certificate's
//! `urn:agent-tunnel:device:<id>` SAN to name the provisioned device -- the
//! comparison registration makes.  Every relationship, uniqueness and bound
//! rule belongs to `tunnel_catalog` and is not restated here.
//!
//! No record body, certificate body, key or token is printed or logged:
//! output carries identifiers, the SPKI pin (a public-key digest) and
//! timestamps only.

use std::{
    collections::BTreeSet,
    error::Error,
    ffi::OsString,
    fmt, fs,
    io::Read,
    path::{Path, PathBuf},
};

use chrono::{DateTime, TimeZone, Utc};
use serde::Deserialize;
use tunnel_catalog::{
    CatalogError, CatalogFixture, CredentialRecord, FixtureDevice, GrantSpec, MembershipRecord,
    MembershipRole, PermissionSet, PrincipalIdentity, RedisCatalog, ServiceSpec, TenantRecord,
    UnknownWriteCause, UserRecord,
};
use tunnel_transport::{
    CertificateRole, TlsIdentity, leaf_identity_from_der, verify_device_certificate_chain_pem,
};
use uuid::Uuid;

use crate::{
    ServeConfig,
    redis_connection::{self, RedisConnectionError, RedisTlsMaterialPaths},
    service_capabilities::{
        EXIT_NODE_GROUP_ID_CAPABILITY, FORWARD_AUTHORIZATION_CAPABILITY, HTTP_BODY_ZSTD_CAPABILITY,
        PROXY_OPTIONS_CAPABILITY, opted_in,
    },
};

/// Largest records document or device certificate file accepted.
pub const MAX_PROVISIONING_FILE_BYTES: u64 = 256 * 1024;

/// Failures of the operator bootstrap commands.  Messages carry field names,
/// identifiers and the catalog's own static refusal text, never file bodies,
/// Redis URLs or backend error text.
#[derive(Debug)]
pub enum ProvisioningError {
    Usage(&'static str),
    Records(String),
    Certificate(String),
    Redis(RedisConnectionError),
    Catalog(CatalogError),
    /// A dispatched credential replacement may have committed.  The stable
    /// replacement identifier is retained so an operator can reconcile the
    /// authority before taking another action.
    WriteOutcomeUnknown {
        credential_id: Uuid,
        previous_credential_id: Uuid,
        cause: UnknownWriteCause,
    },
}

impl fmt::Display for ProvisioningError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message) => formatter.write_str(message),
            Self::Records(message) => write!(formatter, "invalid provisioning records: {message}"),
            Self::Certificate(message) => {
                write!(formatter, "invalid device certificate: {message}")
            }
            Self::Redis(error) => write!(formatter, "{error}"),
            Self::Catalog(error) => write!(formatter, "{error}"),
            Self::WriteOutcomeUnknown {
                credential_id,
                previous_credential_id,
                cause,
            } => write!(
                formatter,
                "add-credential outcome unknown after dispatch ({}) for credential {credential_id} (predecessor {previous_credential_id}); the write may have committed. Do not retry automatically: reconcile the authoritative catalog for credential {credential_id} before taking further action",
                cause.as_str(),
            ),
        }
    }
}

impl Error for ProvisioningError {}

impl From<RedisConnectionError> for ProvisioningError {
    fn from(error: RedisConnectionError) -> Self {
        Self::Redis(error)
    }
}

impl From<CatalogError> for ProvisioningError {
    fn from(error: CatalogError) -> Self {
        Self::Catalog(error)
    }
}

/// The operator's records document: one of each record, nothing optional that
/// the relay would need later.  Unknown fields are refused so a misspelt key
/// cannot silently fall back to a default.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisioningRecords {
    pub tenant: TenantSection,
    pub user: UserSection,
    pub device: DeviceSection,
    pub service: ServiceSection,
    pub grant: GrantSection,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantSection {
    pub id: Uuid,
    pub display_name: String,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum UserRole {
    #[default]
    Member,
    Admin,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserSection {
    pub id: Uuid,
    pub display_name: String,
    /// The `sub` claim the relay's `oidc_issuer` puts in this user's tokens.
    pub oidc_subject: Option<String>,
    /// A pre-provisioned binding for an explicitly configured external policy.
    pub external_identity: Option<ExternalIdentity>,
    #[serde(default)]
    pub role: UserRole,
}

/// Stable provider identity. This is operator input, never token material.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalIdentity {
    pub issuer: String,
    pub subject: String,
}

pub(crate) fn principal_identity(
    user_id: Uuid,
    oidc_issuer: &str,
    oidc_subject: Option<String>,
    external: Option<ExternalIdentity>,
    verifier: Option<&crate::caller_verification::VerifierConfig>,
) -> Result<PrincipalIdentity, ProvisioningError> {
    let (issuer, subject) = match (oidc_subject, external) {
        (Some(subject), None) if verifier.is_none_or(|v| v.uses_oidc()) => {
            (oidc_issuer.to_owned(), subject)
        }
        (None, Some(ExternalIdentity { issuer, subject })) => {
            let namespace = verifier
                .and_then(|v| v.principal_namespace(&issuer, &subject))
                .ok_or_else(|| {
                    ProvisioningError::Records(
                        "external_identity must match a configured caller policy".into(),
                    )
                })?;
            (namespace, subject)
        }
        _ => {
            return Err(ProvisioningError::Records(
                "user requires exactly one of oidc_subject or a configured external_identity"
                    .into(),
            ));
        }
    };
    Ok(PrincipalIdentity {
        issuer,
        subject,
        user_id,
    })
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceSection {
    pub id: Uuid,
    pub display_name: String,
    /// The device's issued certificate (PEM, leaf first), relative to the
    /// records document.
    pub certificate: PathBuf,
    /// Optional; a fresh identifier is generated and printed when absent.
    pub credential_id: Option<Uuid>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSection {
    pub id: Uuid,
    #[serde(rename = "type")]
    pub service_type: String,
    pub display_name: String,
    pub operations: Vec<String>,
    /// Required on an `http-forward` service, refused on any other: the
    /// pinned application profile, including `http-proxy-v1` for a dedicated
    /// proxy listener. The relay's own
    /// `[http_forward] profiles` must list it (task row M6-C57).
    #[serde(default)]
    pub http_forward_profile: Option<String>,
    /// Optional only for the standalone `http-proxy-v1` profile.  A shared
    /// value lets separately registered device services form one active-active
    /// HTTP group without changing their device-scoped service keys.
    #[serde(default)]
    pub exit_node_group_id: Option<String>,
    /// Optional only for the standalone `http-proxy-v1` profile. When true,
    /// the proxy may map `X-Authorization` to the origin `Authorization`;
    /// missing and false both keep this capability absent from the catalog.
    #[serde(default)]
    pub forward_authorization: bool,
    /// Optional only for the standalone `http-proxy-v1` profile: what the
    /// proxy lets through for this service beyond its defaults.  The device's
    /// export has to allow the same.
    #[serde(default)]
    pub proxy_options: Option<tunnel_http_forward::proxy::Options>,
    /// Only for the standalone `http-proxy-v1` profile, whose HTTP bodies are
    /// compressed between the relay and the exit unless this is false. Set it
    /// to false for a service whose bodies mix secrets with text an outsider
    /// can choose. Missing keeps it absent from the catalog, which means on.
    #[serde(default)]
    pub http_body_zstd: Option<bool>,
    /// Required on an `fs` service, refused on any other: the export host's
    /// case behaviour, `sensitive` or `insensitive-preserving`.  The relay
    /// reports it and never guesses it (M6-C57).
    #[serde(default)]
    pub fs_case_sensitivity: Option<String>,
    /// Optional features the operator has enabled in the exit's filesystem
    /// export. Provisioning accepts only `atomicRename`; the exit still has
    /// to enable it locally, where the native provider enforces it against the
    /// host filesystem. Missing records stay featureless.
    #[serde(default)]
    pub fs_features: Option<Vec<String>>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantSection {
    pub operations: Vec<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// The catalog seed built from a records document, with the facts an operator
/// needs to see printed.
#[derive(Clone, Debug)]
pub struct ProvisioningPlan {
    pub records: CatalogFixture,
    pub tenant_id: Uuid,
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub credential_id: Uuid,
    pub service_id: Uuid,
    pub spki_fingerprint: String,
    pub credential_not_before: DateTime<Utc>,
    pub credential_expires_at: DateTime<Utc>,
    pub operations: BTreeSet<String>,
}

impl ProvisioningPlan {
    /// The provisioned service's type and the capability the relay selects
    /// it by, as `service_type=... [http_forward_profile=...|exit_node_group_id=...|forward_authorization=true|http_body_zstd=true|http_body_zstd=false|fs_case_sensitivity=...]`.
    fn service_summary(&self) -> String {
        let Some(service) = self.records.services.first() else {
            return String::new();
        };
        let mut summary = format!("service_type={}", service.service_type);
        for capability in [
            crate::HTTP_FORWARD_PROFILE_CAPABILITY,
            EXIT_NODE_GROUP_ID_CAPABILITY,
            FORWARD_AUTHORIZATION_CAPABILITY,
            crate::FS_CASE_SENSITIVITY_CAPABILITY,
        ] {
            if let Some(value) = service
                .capabilities
                .get(capability)
                .and_then(serde_json::Value::as_str)
            {
                summary.push_str(&format!(" {capability}={value}"));
            } else if opted_in(&service.capabilities, capability) {
                summary.push_str(&format!(" {capability}=true"));
            }
        }
        summary.push_str(&body_zstd_summary(&service.capabilities));
        summary.push_str(&fs_features_summary(&service.capabilities));
        summary.push_str(&proxy_options_summary(&service.capabilities));
        summary
    }

    fn summary(&self) -> String {
        format!(
            "tenant={} user={} device={} credential={} service={} {} spki_sha256={} \
             credential_valid={}..{} grant_operations={}",
            self.tenant_id,
            self.user_id,
            self.device_id,
            self.credential_id,
            self.service_id,
            self.service_summary(),
            self.spki_fingerprint,
            self.credential_not_before.to_rfc3339(),
            self.credential_expires_at.to_rfc3339(),
            self.operations
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(","),
        )
    }
}

pub(crate) fn read_bounded(path: &Path, what: &str) -> Result<Vec<u8>, String> {
    let file = fs::File::open(path).map_err(|error| format!("could not read {what}: {error}"))?;
    let mut bytes = Vec::new();
    file.take(MAX_PROVISIONING_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("could not read {what}: {error}"))?;
    if bytes.len() as u64 > MAX_PROVISIONING_FILE_BYTES {
        return Err(format!(
            "{what} exceeds the {MAX_PROVISIONING_FILE_BYTES}-byte bound"
        ));
    }
    Ok(bytes)
}

pub(crate) fn operation_set(
    field: &str,
    operations: &[String],
) -> Result<BTreeSet<String>, ProvisioningError> {
    let mut set = BTreeSet::new();
    for operation in operations {
        let trimmed = operation.trim();
        if trimmed.is_empty() || trimmed != operation || operation.chars().any(char::is_control) {
            return Err(ProvisioningError::Records(format!(
                "{field} entries must be non-empty names without surrounding whitespace"
            )));
        }
        // M6-C36: a grant is checked by exact name (`PermissionSet::allows`)
        // and the catalog stores names opaquely, so `*` would be kept as a
        // literal operation that nothing ever asks for: a grant that looks
        // like "everything" and authorizes nothing.  No adapter defines a
        // name containing `*`, so refusing it rejects no real operation.
        if operation.contains('*') {
            return Err(ProvisioningError::Records(format!(
                "{field} entry {operation:?} contains '*': wildcards are not supported; \
                 list each operation by its exact name, such as echo:invoke"
            )));
        }
        if !set.insert(operation.clone()) {
            return Err(ProvisioningError::Records(format!(
                "{field} lists an operation twice"
            )));
        }
    }
    if set.is_empty() {
        return Err(ProvisioningError::Records(format!(
            "{field} must name at least one operation"
        )));
    }
    Ok(set)
}

/// The service types `provision-catalog` can create, as the dry run names
/// them in a refusal.
pub const PROVISIONABLE_SERVICE_TYPES: &str =
    "echo, http-forward (selected by http_forward_profile) and fs";

/// The operations each provisionable service type defines.  A name outside
/// its type's list is refused: the relay checks grants by exact name, so such
/// an operation could never be asked for.
const ECHO_OPERATIONS: &[&str] = &[crate::ECHO_OPERATION];
const HTTP_FORWARD_OPERATIONS: &[&str] =
    &[crate::HTTP_FORWARD_OPERATION, crate::HTTP_CONNECT_OPERATION];
const FS_OPERATIONS: &[&str] = &[
    crate::FS_SESSION_OPERATION,
    crate::FS_READ_OPERATION,
    crate::FS_WRITE_OPERATION,
    crate::FS_LIST_OPERATION,
    crate::FS_DELETE_OPERATION,
];
/// The filesystem case behaviours the relay's descriptor can report.
const FS_CASE_SENSITIVITIES: &[&str] = &["sensitive", "insensitive-preserving"];
/// The only optional filesystem provider feature certified for provisioning.
const FS_FEATURES: &[&str] = &["atomicRename"];

/// ` proxy_options={...}` for a dry run's summary, or nothing.
pub(crate) fn proxy_options_summary(capabilities: &serde_json::Value) -> String {
    capabilities
        .get(PROXY_OPTIONS_CAPABILITY)
        .map(|options| format!(" {PROXY_OPTIONS_CAPABILITY}={options}"))
        .unwrap_or_default()
}

/// ` http_body_zstd=...` for a record that names it, otherwise nothing.
pub(crate) fn body_zstd_summary(capabilities: &serde_json::Value) -> String {
    capabilities
        .get(HTTP_BODY_ZSTD_CAPABILITY)
        .map(|value| format!(" {HTTP_BODY_ZSTD_CAPABILITY}={value}"))
        .unwrap_or_default()
}

/// ` fs_features=...` for a filesystem service that explicitly opts in.
pub(crate) fn fs_features_summary(capabilities: &serde_json::Value) -> String {
    let Some(features) = capabilities
        .get(crate::FS_FEATURES_CAPABILITY)
        .and_then(serde_json::Value::as_array)
    else {
        return String::new();
    };
    let names = features
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect::<Vec<_>>();
    if names.is_empty() {
        String::new()
    } else {
        format!(" {}={}", crate::FS_FEATURES_CAPABILITY, names.join(","))
    }
}

fn refuse_field(service_type: &str, field: &str) -> ProvisioningError {
    ProvisioningError::Records(format!(
        "service.{field} does not apply to a service of type {service_type:?}"
    ))
}

fn require_known_operations(
    service_type: &str,
    known: &[&str],
    operations: &BTreeSet<String>,
) -> Result<(), ProvisioningError> {
    if let Some(unknown) = operations
        .iter()
        .find(|operation| !known.contains(&operation.as_str()))
    {
        return Err(ProvisioningError::Records(format!(
            "service.operations entry {unknown:?} is not an operation of a {service_type:?} \
             service, which defines {}",
            known.join(", ")
        )));
    }
    Ok(())
}

fn validated_exit_node_group_id(profile: &str, value: &str) -> Result<String, ProvisioningError> {
    if profile != tunnel_http_forward::proxy::PROFILE_ID {
        return Err(ProvisioningError::Records(
            "service.exit_node_group_id applies only when service.http_forward_profile is \"http-proxy-v1\""
                .into(),
        ));
    }
    let id = Uuid::parse_str(value).map_err(|_| {
        ProvisioningError::Records(
            "service.exit_node_group_id must be a non-nil canonical lowercase hyphenated UUID"
                .into(),
        )
    })?;
    if id.is_nil() || id.hyphenated().to_string() != value {
        return Err(ProvisioningError::Records(
            "service.exit_node_group_id must be a non-nil canonical lowercase hyphenated UUID"
                .into(),
        ));
    }
    Ok(value.to_owned())
}

/// The catalog capabilities of the one provisioned service: everything the
/// relay reads from the service record to serve its type (task row M6-C57).
///
/// Before M6-C57 every service was written as `{"operations": [...]}`, which
/// is all an echo service needs, so an `http-forward` service had no
/// `http_forward_profile` and was answered 404 `NOT_FOUND`, and an `fs`
/// service had no `fs_case_sensitivity` and was answered 404
/// `EXPORT_NOT_FOUND` -- after a dry run and a write that both succeeded.
/// Now the rules the relay applies when it serves each type are applied here,
/// so the dry run refuses what the write could not serve.
///
/// `served_profiles` is the relay configuration's `[http_forward] profiles`,
/// which `ServeFile::parse` has already restricted to pinned profiles.
pub(crate) fn service_capabilities(
    service: &ServiceSection,
    service_operations: &BTreeSet<String>,
    served_profiles: &[String],
) -> Result<serde_json::Value, ProvisioningError> {
    let service_type = service.service_type.as_str();
    let mut capabilities = serde_json::json!({ "operations": service_operations });
    match service_type {
        crate::ECHO_SERVICE_TYPE => {
            if service.http_forward_profile.is_some() {
                return Err(refuse_field(service_type, "http_forward_profile"));
            }
            if service.exit_node_group_id.is_some() {
                return Err(refuse_field(service_type, "exit_node_group_id"));
            }
            if service.forward_authorization {
                return Err(refuse_field(service_type, "forward_authorization"));
            }
            if service.proxy_options.is_some() {
                return Err(refuse_field(service_type, PROXY_OPTIONS_CAPABILITY));
            }
            if service.http_body_zstd == Some(true) {
                return Err(refuse_field(service_type, "http_body_zstd"));
            }
            if service.fs_case_sensitivity.is_some() {
                return Err(refuse_field(service_type, "fs_case_sensitivity"));
            }
            if service.fs_features.is_some() {
                return Err(refuse_field(service_type, "fs_features"));
            }
            require_known_operations(service_type, ECHO_OPERATIONS, service_operations)?;
        }
        crate::HTTP_FORWARD_SERVICE_TYPE => {
            if service.fs_case_sensitivity.is_some() {
                return Err(refuse_field(service_type, "fs_case_sensitivity"));
            }
            if service.fs_features.is_some() {
                return Err(refuse_field(service_type, "fs_features"));
            }
            require_known_operations(service_type, HTTP_FORWARD_OPERATIONS, service_operations)?;
            let Some(profile) = service.http_forward_profile.as_deref() else {
                return Err(ProvisioningError::Records(
                    "an http-forward service requires service.http_forward_profile: \
                     mcp-2025-11-25 or mcp-2026-07-28 for an MCP server, acp-http-v1 for \
                     an ACP agent, computer-v1 for a CUA backend or http-proxy-v1 for HTTP proxying"
                        .into(),
                ));
            };
            let pinned = tunnel_mcp::McpProfile::parse_id(profile).is_some()
                || tunnel_acp::AcpProfile::parse_id(profile).is_some()
                || tunnel_cua::CuaProfile::parse_id(profile).is_some()
                || profile == tunnel_http_forward::proxy::PROFILE_ID;
            if !pinned {
                return Err(ProvisioningError::Records(format!(
                    "service.http_forward_profile {profile:?} is not a pinned profile; \
                     the relay serves mcp-2025-11-25, mcp-2026-07-28, acp-http-v1, computer-v1 or http-proxy-v1"
                )));
            }
            let exit_node_group_id = service
                .exit_node_group_id
                .as_deref()
                .map(|value| validated_exit_node_group_id(profile, value))
                .transpose()?;
            if service.forward_authorization && profile != tunnel_http_forward::proxy::PROFILE_ID {
                return Err(ProvisioningError::Records(
                    "service.forward_authorization applies only when service.http_forward_profile is \"http-proxy-v1\""
                        .into(),
                ));
            }
            let proxy_options = service.proxy_options.as_ref();
            if proxy_options.is_some() && profile != tunnel_http_forward::proxy::PROFILE_ID {
                return Err(ProvisioningError::Records(
                    "service.proxy_options applies only when service.http_forward_profile is \"http-proxy-v1\""
                        .into(),
                ));
            }
            if let Some(options) = proxy_options {
                options.validate().map_err(|problem| {
                    ProvisioningError::Records(format!("service.proxy_options: {problem}"))
                })?;
            }
            // Neither says a thing without the other, so a record that has
            // one of them is a mistake.
            let connects = proxy_options.is_some_and(|options| options.connect);
            if connects != service_operations.contains(crate::HTTP_CONNECT_OPERATION) {
                return Err(ProvisioningError::Records(
                    "a service opens connections with both the operation \"http:connect\" and \
                     service.proxy_options.connect = true"
                        .into(),
                ));
            }
            if service.http_body_zstd == Some(true)
                && profile != tunnel_http_forward::proxy::PROFILE_ID
            {
                return Err(ProvisioningError::Records(
                    "service.http_body_zstd applies only when service.http_forward_profile is \"http-proxy-v1\""
                        .into(),
                ));
            }
            if !served_profiles.iter().any(|served| served == profile) {
                return Err(ProvisioningError::Records(format!(
                    "service.http_forward_profile {profile:?} is not served by this relay: \
                     add it to the [http_forward] profiles of the relay configuration \
                     given with --config"
                )));
            }
            capabilities[crate::HTTP_FORWARD_PROFILE_CAPABILITY] =
                serde_json::Value::String(profile.to_owned());
            if let Some(exit_node_group_id) = exit_node_group_id {
                capabilities[EXIT_NODE_GROUP_ID_CAPABILITY] =
                    serde_json::Value::String(exit_node_group_id);
            }
            if service.forward_authorization {
                capabilities[FORWARD_AUTHORIZATION_CAPABILITY] = serde_json::Value::Bool(true);
            }
            if let Some(options) = proxy_options.filter(|options| !options.is_default()) {
                capabilities[PROXY_OPTIONS_CAPABILITY] = serde_json::to_value(options)
                    .map_err(|error| ProvisioningError::Records(error.to_string()))?;
            }
            // Other profiles never compress, so a false there has nothing to say.
            if let Some(allowed) = service
                .http_body_zstd
                .filter(|_| profile == tunnel_http_forward::proxy::PROFILE_ID)
            {
                capabilities[HTTP_BODY_ZSTD_CAPABILITY] = serde_json::Value::Bool(allowed);
            }
        }
        crate::FS_SERVICE_TYPE => {
            if service.http_forward_profile.is_some() {
                return Err(refuse_field(service_type, "http_forward_profile"));
            }
            if service.exit_node_group_id.is_some() {
                return Err(refuse_field(service_type, "exit_node_group_id"));
            }
            if service.forward_authorization {
                return Err(refuse_field(service_type, "forward_authorization"));
            }
            if service.proxy_options.is_some() {
                return Err(refuse_field(service_type, PROXY_OPTIONS_CAPABILITY));
            }
            if service.http_body_zstd == Some(true) {
                return Err(refuse_field(service_type, "http_body_zstd"));
            }
            require_known_operations(service_type, FS_OPERATIONS, service_operations)?;
            let Some(case) = service.fs_case_sensitivity.as_deref() else {
                return Err(ProvisioningError::Records(
                    "an fs service requires service.fs_case_sensitivity: sensitive or \
                     insensitive-preserving, as the export's host behaves; without it \
                     the relay answers every request 404"
                        .into(),
                ));
            };
            if !FS_CASE_SENSITIVITIES.contains(&case) {
                return Err(ProvisioningError::Records(format!(
                    "service.fs_case_sensitivity {case:?} must be sensitive or \
                     insensitive-preserving"
                )));
            }
            capabilities[crate::FS_CASE_SENSITIVITY_CAPABILITY] =
                serde_json::Value::String(case.to_owned());
            if let Some(features) = service.fs_features.as_ref() {
                let mut seen = BTreeSet::new();
                for feature in features {
                    if !FS_FEATURES.contains(&feature.as_str()) {
                        return Err(ProvisioningError::Records(format!(
                            "service.fs_features entry {feature:?} is not supported; the only provisionable filesystem feature is \"atomicRename\""
                        )));
                    }
                    if !seen.insert(feature) {
                        return Err(ProvisioningError::Records(format!(
                            "service.fs_features entry {feature:?} is duplicated"
                        )));
                    }
                }
                if !features.is_empty() {
                    capabilities[crate::FS_FEATURES_CAPABILITY] = serde_json::json!(features);
                }
            }
        }
        other => {
            return Err(ProvisioningError::Records(format!(
                "service.type {other:?} is not a type provision-catalog can create; \
                 it creates {PROVISIONABLE_SERVICE_TYPES}"
            )));
        }
    }
    Ok(capabilities)
}

/// The rules a grant must meet to authorize anything on its service: its
/// operations are a subset of the service's, and a filesystem grant names the
/// session operation and at least one capability.  Shared by
/// `provision-catalog` and `set-grant` (task row M6-C31); `set-grant` applies
/// it to the service record it reads from the catalog.
pub(crate) fn check_grant(
    service_type: &str,
    service_operations: &BTreeSet<String>,
    grant_operations: &BTreeSet<String>,
) -> Result<(), ProvisioningError> {
    if !grant_operations.is_subset(service_operations) {
        return Err(ProvisioningError::Records(
            "grant.operations must be a subset of service.operations".into(),
        ));
    }
    if service_type == crate::FS_SERVICE_TYPE {
        // The relay admits a filesystem session only for a grant naming the
        // session operation and at least one capability; a grant without
        // both is refused 403 on every request.
        if !grant_operations.contains(crate::FS_SESSION_OPERATION) {
            return Err(ProvisioningError::Records(format!(
                "an fs grant must include {}, which admits a filesystem session",
                crate::FS_SESSION_OPERATION
            )));
        }
        if grant_operations.len() < 2 {
            return Err(ProvisioningError::Records(format!(
                "an fs grant must also name at least one of {}, {}, {} or {}; a grant \
                 naming no capability admits no session",
                crate::FS_READ_OPERATION,
                crate::FS_WRITE_OPERATION,
                crate::FS_LIST_OPERATION,
                crate::FS_DELETE_OPERATION
            )));
        }
    }
    Ok(())
}

/// Refuse a grant expiry that has already passed.
pub(crate) fn check_grant_expiry(
    expires_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<(), ProvisioningError> {
    if expires_at.is_some_and(|expires_at| expires_at <= now) {
        return Err(ProvisioningError::Records(
            "grant.expires_at is already in the past".into(),
        ));
    }
    Ok(())
}

/// A device credential as the device listener will see it, derived from the
/// device's issued certificate.
#[derive(Clone, Debug)]
pub struct DeviceCredential {
    pub spki_fingerprint: String,
    pub serial: String,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Read a device certificate (PEM, leaf first) and derive its credential,
/// refusing one the relay would not register for `device_id`.  Shared by
/// `provision-catalog` and `add-device` (M6-C31).
pub(crate) fn device_credential(
    certificate_path: &Path,
    device_id: Uuid,
    now: DateTime<Utc>,
) -> Result<DeviceCredential, ProvisioningError> {
    let pem = read_bounded(certificate_path, "device.certificate")
        .map_err(ProvisioningError::Certificate)?;
    let mut pem_bytes = pem.as_slice();
    let leaf = tunnel_transport::pem::certs(&mut pem_bytes)
        .next()
        .ok_or_else(|| ProvisioningError::Certificate("no PEM certificate found".into()))?
        .map_err(|_| ProvisioningError::Certificate("malformed PEM certificate".into()))?;
    let identity = leaf_identity_from_der(leaf.as_ref())
        .map_err(|error| ProvisioningError::Certificate(error.to_string()))?;
    device_credential_from_identity(&identity, device_id, now)
}

/// Derive a catalog credential from a certificate identity after the
/// certificate has crossed the relevant trust boundary.  This is kept
/// separate from [`device_credential`] because the day-2 renewal path must
/// verify the complete chain and client-auth purpose before deriving the same
/// catalog fields.
fn device_credential_from_identity(
    identity: &TlsIdentity,
    device_id: Uuid,
    now: DateTime<Utc>,
) -> Result<DeviceCredential, ProvisioningError> {
    // The device listener parses this SAN into the device identifier and
    // registration refuses a credential whose catalog device differs, so a
    // mismatch here is a device that could never connect.
    let named = match identity.role() {
        CertificateRole::Device { id } => id.parse::<Uuid>().ok(),
        CertificateRole::Peer { .. } => {
            return Err(ProvisioningError::Certificate(
                "certificate carries a relay peer role, not a device role".into(),
            ));
        }
    };
    if named != Some(device_id) {
        return Err(ProvisioningError::Certificate(format!(
            "its urn:agent-tunnel:device: SAN must name device.id {device_id}"
        )));
    }
    let not_before = timestamp(identity.certificate_not_before(), "notBefore")?;
    let expires_at = timestamp(identity.certificate_expires_at(), "notAfter")?;
    if expires_at <= now {
        return Err(ProvisioningError::Certificate(
            "certificate has already expired".into(),
        ));
    }
    Ok(DeviceCredential {
        spki_fingerprint: identity.spki_sha256().to_hex(),
        serial: identity.certificate_serial().to_owned(),
        not_before,
        expires_at,
    })
}

/// Largest total DER size accepted for a renewal certificate chain.  This is
/// the embedded enrollment bound; applying it to the file-backed command as
/// well keeps the CLI and embedded paths equivalent and prevents an operator
/// document from making the verifier retain an unexpectedly large chain.
pub const MAX_RENEWAL_CHAIN_DER_BYTES: usize = 16 * 1024;

/// Verify and derive a renewal credential from certificate and CA PEM bytes.
///
/// The transport verifier is the single trust boundary here: it requires a
/// chain rooted in the configured device CA, a currently valid client-auth
/// certificate, and the device role.  This function then binds the leaf's
/// role identifier to the trusted device ID and derives only public metadata;
/// no certificate or key bytes enter the returned plan.  The total DER bound
/// is checked before verification so the embedded API cannot bypass it.
pub fn verified_device_credential_from_pem(
    certificate_pem: &[u8],
    ca_pem: &[u8],
    device_id: Uuid,
    now: DateTime<Utc>,
) -> Result<DeviceCredential, ProvisioningError> {
    if certificate_pem.is_empty() || certificate_pem.len() > MAX_PROVISIONING_FILE_BYTES as usize {
        return Err(ProvisioningError::Certificate(
            "certificate chain PEM must be non-empty and within the provisioning size bound".into(),
        ));
    }
    if ca_pem.is_empty() || ca_pem.len() > MAX_PROVISIONING_FILE_BYTES as usize {
        return Err(ProvisioningError::Certificate(
            "device CA PEM must be non-empty and within the provisioning size bound".into(),
        ));
    }

    let mut chain_bytes = certificate_pem;
    let chain = tunnel_transport::pem::certs(&mut chain_bytes);
    let mut total_der = 0usize;
    let mut certificate_count = 0usize;
    for certificate in chain {
        let certificate = certificate
            .map_err(|_| ProvisioningError::Certificate("malformed PEM certificate".into()))?;
        certificate_count = certificate_count.saturating_add(1);
        total_der = total_der
            .checked_add(certificate.as_ref().len())
            .ok_or_else(|| {
                ProvisioningError::Certificate("certificate chain is too large".into())
            })?;
        if total_der > MAX_RENEWAL_CHAIN_DER_BYTES {
            return Err(ProvisioningError::Certificate(format!(
                "certificate chain DER exceeds the {MAX_RENEWAL_CHAIN_DER_BYTES}-byte bound"
            )));
        }
    }
    if certificate_count == 0 {
        return Err(ProvisioningError::Certificate(
            "no PEM certificate found".into(),
        ));
    }

    let identity = verify_device_certificate_chain_pem(certificate_pem, ca_pem)
        .map_err(|error| ProvisioningError::Certificate(error.to_string()))?;
    device_credential_from_identity(&identity, device_id, now)
}

/// File-backed form of [`verified_device_credential_from_pem`] for operator
/// commands whose certificate path is relative to a records document.
pub(crate) fn verified_device_credential(
    certificate_path: &Path,
    ca_pem: &[u8],
    device_id: Uuid,
    now: DateTime<Utc>,
) -> Result<DeviceCredential, ProvisioningError> {
    let certificate_pem = read_bounded(certificate_path, "device certificate")
        .map_err(ProvisioningError::Certificate)?;
    verified_device_credential_from_pem(&certificate_pem, ca_pem, device_id, now)
}

fn timestamp(seconds: i64, field: &str) -> Result<DateTime<Utc>, ProvisioningError> {
    Utc.timestamp_opt(seconds, 0).single().ok_or_else(|| {
        ProvisioningError::Certificate(format!("{field} is outside the supported range"))
    })
}

/// Build the catalog seed for one records document without contacting Redis.
///
/// This compatibility planner parses the certificate identity but does not
/// have a trust bundle.  The shipped operator command uses
/// [`plan_provisioning_for_config`], which crosses the configured device-CA
/// boundary before deriving the credential.  Keeping this pure planner lets
/// fixture callers construct synthetic plans without opening credential files.
pub fn plan_provisioning(
    records_path: &Path,
    issuer: &str,
    served_profiles: &[String],
    now: DateTime<Utc>,
) -> Result<ProvisioningPlan, ProvisioningError> {
    plan_provisioning_inner(records_path, issuer, served_profiles, None, None, now)
}

/// Build a catalog seed after verifying the device certificate chain against
/// the configured device client CA for an OIDC identity.
pub fn plan_provisioning_with_ca(
    records_path: &Path,
    issuer: &str,
    served_profiles: &[String],
    device_ca_pem: &[u8],
    now: DateTime<Utc>,
) -> Result<ProvisioningPlan, ProvisioningError> {
    plan_provisioning_inner(
        records_path,
        issuer,
        served_profiles,
        Some(device_ca_pem),
        None,
        now,
    )
}

/// The same offline planner as `provision-catalog --dry-run`. Select the
/// identity namespace, enabled profiles and device trust from one deployment.
/// The device certificate is read relative to the records document.
pub fn plan_provisioning_for_config(
    records_path: &Path,
    config: &ServeConfig,
    device_ca_pem: &[u8],
    now: DateTime<Utc>,
) -> Result<ProvisioningPlan, ProvisioningError> {
    config
        .validate()
        .map_err(|e| ProvisioningError::Records(e.to_string()))?;
    let served_profiles = config
        .http_forward
        .as_ref()
        .map_or(&[][..], |http_forward| http_forward.profiles.as_slice());
    plan_provisioning_inner(
        records_path,
        &config.oidc_issuer,
        served_profiles,
        Some(device_ca_pem),
        config.caller_verification.as_ref(),
        now,
    )
}

fn plan_provisioning_inner(
    records_path: &Path,
    issuer: &str,
    served_profiles: &[String],
    device_ca_pem: Option<&[u8]>,
    verifier: Option<&crate::caller_verification::VerifierConfig>,
    now: DateTime<Utc>,
) -> Result<ProvisioningPlan, ProvisioningError> {
    let text =
        read_bounded(records_path, "the records document").map_err(ProvisioningError::Records)?;
    let text = String::from_utf8(text)
        .map_err(|_| ProvisioningError::Records("the records document is not UTF-8".into()))?;
    let document: ProvisioningRecords = toml::from_str(&text).map_err(|error| {
        ProvisioningError::Records(crate::config::toml_error_summary(&error, &text).to_string())
    })?;

    let identity = principal_identity(
        document.user.id,
        issuer,
        document.user.oidc_subject,
        document.user.external_identity,
        verifier,
    )?;
    let service_operations = operation_set("service.operations", &document.service.operations)?;
    let grant_operations = operation_set("grant.operations", &document.grant.operations)?;
    if !grant_operations.is_subset(&service_operations) {
        return Err(ProvisioningError::Records(
            "grant.operations must be a subset of service.operations".into(),
        ));
    }
    let capabilities =
        service_capabilities(&document.service, &service_operations, served_profiles)?;
    check_grant(
        &document.service.service_type,
        &service_operations,
        &grant_operations,
    )?;
    check_grant_expiry(document.grant.expires_at, now)?;

    let certificate_path = records_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(&document.device.certificate);
    let DeviceCredential {
        spki_fingerprint,
        serial,
        not_before,
        expires_at,
    } = match device_ca_pem {
        Some(device_ca_pem) => {
            let certificate_pem = read_bounded(&certificate_path, "device.certificate")
                .map_err(ProvisioningError::Certificate)?;
            verified_device_credential_from_pem(
                &certificate_pem,
                device_ca_pem,
                document.device.id,
                now,
            )?
        }
        None => device_credential(&certificate_path, document.device.id, now)?,
    };

    let tenant_id = document.tenant.id;
    let user_id = document.user.id;
    let device_id = document.device.id;
    let service_id = document.service.id;
    let credential_id = document.device.credential_id.unwrap_or_else(Uuid::new_v4);
    let records = CatalogFixture {
        tenants: vec![TenantRecord {
            tenant_id,
            display_name: document.tenant.display_name,
            active: true,
        }],
        users: vec![UserRecord {
            user_id,
            display_name: document.user.display_name,
        }],
        identities: vec![identity],
        memberships: vec![MembershipRecord {
            tenant_id,
            user_id,
            role: match document.user.role {
                UserRole::Member => MembershipRole::Member,
                UserRole::Admin => MembershipRole::Admin,
            },
            active: true,
        }],
        devices: vec![FixtureDevice {
            tenant_id,
            device_id,
            owner_user_id: user_id,
            display_name: document.device.display_name,
            active: true,
            last_seen_at: None,
        }],
        credentials: vec![CredentialRecord {
            tenant_id,
            device_id,
            credential_id,
            spki_fingerprint: spki_fingerprint.clone(),
            serial: Some(serial),
            not_before,
            expires_at,
            revoked_at: None,
            active: true,
        }],
        services: vec![ServiceSpec {
            tenant_id,
            device_id,
            service_id,
            service_type: document.service.service_type,
            display_name: document.service.display_name,
            capabilities,
            version: 1,
            active: true,
        }],
        grants: vec![GrantSpec {
            tenant_id,
            principal_id: user_id,
            device_id,
            service_id,
            permissions: PermissionSet {
                operations: grant_operations.clone(),
            },
            constraints: serde_json::json!({}),
            expires_at: document.grant.expires_at,
            active: true,
        }],
    };
    records.validate()?;
    Ok(ProvisioningPlan {
        records,
        tenant_id,
        user_id,
        device_id,
        credential_id,
        service_id,
        spki_fingerprint,
        credential_not_before: not_before,
        credential_expires_at: expires_at,
        operations: grant_operations,
    })
}

pub(crate) fn load_config(path: &Path) -> Result<ServeConfig, Box<dyn Error>> {
    Ok(crate::ServeFile::parse(&fs::read_to_string(path)?)?.config)
}

pub(crate) fn tls_material(config: &ServeConfig) -> RedisTlsMaterialPaths {
    RedisTlsMaterialPaths {
        root_ca_path: config.redis_tls_root_ca_path.clone(),
        client_cert_path: config.redis_tls_client_cert_path.clone(),
        client_key_path: config.redis_tls_client_key_path.clone(),
    }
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

/// `tunnel-relay activate-first-incarnation --config PATH`.  Returns the line
/// to print.
pub async fn activate_first_incarnation(config_path: &Path) -> Result<String, Box<dyn Error>> {
    let config = load_config(config_path)?;
    let catalog: RedisCatalog = redis_connection::connect_for_first_activation_profile(
        &config.redis_endpoint().map_err(ProvisioningError::from)?,
        &config.redis_namespace,
        &config.deployment_incarnation,
        &tls_material(&config),
        config.redis_cluster.as_ref(),
    )
    .await
    .map_err(ProvisioningError::from)?;
    catalog
        .activate_first_deployment_incarnation()
        .await
        .map_err(ProvisioningError::from)?;
    crate::startup::end_restart_witness(&config);
    Ok(format!(
        "Activated deployment incarnation {} as the first incarnation of {}.",
        config.deployment_incarnation,
        catalog_scope(&config)
    ))
}

/// The declaration `rebind-redis-run` requires (M6-C65).
pub const REDIS_RESTARTED_IN_PLACE_FLAG: &str = "--redis-restarted-in-place";

/// `tunnel-relay rebind-redis-run --config RELAY.toml
/// --redis-restarted-in-place` (task row M6-C65): after an orderly Redis
/// restart that kept its data, move the namespace's run binding to the new
/// Redis run so `serve` accepts the same namespace again, with nothing
/// reprovisioned.
///
/// The catalog refuses a namespace without its incarnation or run binding
/// (Redis came back empty) and one whose incarnation is not this relay's.  It
/// cannot distinguish a restart that kept every acknowledged write from a
/// restore of an older consistent backup, so the operator must declare, with
/// the flag, that Redis restarted from its own persistence and was not
/// restored or replaced.  A single relay only: a `[cluster]` deployment's
/// Redis recovery is the approved `recover` workflow (M6-C22).
pub async fn rebind_redis_run(args: &[OsString]) -> Result<String, Box<dyn Error>> {
    const USAGE: &str = "rebind-redis-run requires --config PATH --redis-restarted-in-place";
    let mut config_path = None;
    let mut declared = false;
    let mut index = 0;
    while index < args.len() {
        let argument = args[index]
            .to_str()
            .ok_or(ProvisioningError::Usage(USAGE))?;
        match argument {
            "--config" if config_path.is_none() => {
                index += 1;
                let value = args
                    .get(index)
                    .filter(|value| !value.is_empty())
                    .ok_or(ProvisioningError::Usage(USAGE))?;
                config_path = Some(PathBuf::from(value));
            }
            REDIS_RESTARTED_IN_PLACE_FLAG if !declared => declared = true,
            _ => return Err(ProvisioningError::Usage(USAGE).into()),
        }
        index += 1;
    }
    let config_path = config_path.ok_or(ProvisioningError::Usage(USAGE))?;
    if !declared {
        return Err(ProvisioningError::Usage(
            "rebind-redis-run requires --redis-restarted-in-place: declare that Redis restarted from its own persistence and was not restored from a backup, replaced or emptied",
        )
        .into());
    }
    let config = load_config(&config_path)?;
    if config.cluster.is_some() {
        return Err(ProvisioningError::Usage(
            "rebind-redis-run is for a single relay; a [cluster] deployment recovers Redis with the recovery workflow",
        )
        .into());
    }
    if config.redis_cluster.is_some() {
        return Err(ProvisioningError::Usage(
            "rebind-redis-run is unavailable with [redis_cluster]; use the explicit recovery workflow",
        )
        .into());
    }
    let catalog: RedisCatalog = redis_connection::connect_for_first_activation(
        &config.redis_endpoint().map_err(ProvisioningError::from)?,
        &config.redis_namespace,
        &config.deployment_incarnation,
        &tls_material(&config),
    )
    .await
    .map_err(ProvisioningError::from)?;
    let outcome = catalog
        .rebind_restarted_redis_run()
        .await
        .map_err(|error| {
            let class = tunnel_catalog::CatalogConnectionFailure::classify(&error).as_str();
            format!("Redis run re-binding refused: {error}; stage=authority_identity class={class}")
        })?;
    Ok(match outcome {
        tunnel_catalog::RedisRunRebind::AlreadyCurrent { run_id } => format!(
            "Namespace {} is already bound to Redis run {run_id}; nothing changed.",
            config.redis_namespace
        ),
        tunnel_catalog::RedisRunRebind::Rebound {
            previous_run_id,
            run_id,
        } => format!(
            "Re-bound namespace {} (deployment incarnation {}) from Redis run {previous_run_id} to {run_id}, on the operator's declaration that Redis restarted in place; not verified.",
            config.redis_namespace, config.deployment_incarnation
        ),
    })
}

struct ProvisionArguments {
    config: PathBuf,
    records: PathBuf,
    dry_run: bool,
}

fn parse_provision_arguments(args: &[OsString]) -> Result<ProvisionArguments, ProvisioningError> {
    const USAGE: &str = "provision-catalog requires --config PATH --records PATH [--dry-run]";
    let mut config = None;
    let mut records = None;
    let mut dry_run = false;
    let mut index = 0;
    while index < args.len() {
        let argument = args[index]
            .to_str()
            .ok_or(ProvisioningError::Usage(USAGE))?;
        match argument {
            "--config" | "--records" => {
                index += 1;
                let value = args
                    .get(index)
                    .filter(|value| !value.is_empty())
                    .ok_or(ProvisioningError::Usage(USAGE))?;
                let slot = if argument == "--config" {
                    &mut config
                } else {
                    &mut records
                };
                if slot.replace(PathBuf::from(value)).is_some() {
                    return Err(ProvisioningError::Usage(
                        "provision-catalog: duplicate argument",
                    ));
                }
            }
            "--dry-run" if !dry_run => dry_run = true,
            _ => return Err(ProvisioningError::Usage(USAGE)),
        }
        index += 1;
    }
    Ok(ProvisionArguments {
        config: config.ok_or(ProvisioningError::Usage(USAGE))?,
        records: records.ok_or(ProvisioningError::Usage(USAGE))?,
        dry_run,
    })
}

/// `tunnel-relay provision-catalog --config PATH --records PATH [--dry-run]`.
/// Returns the line to print.
pub async fn provision_catalog(args: &[OsString]) -> Result<String, Box<dyn Error>> {
    let arguments = parse_provision_arguments(args)?;
    let config = load_config(&arguments.config)?;
    let device_ca_pem = read_bounded(&config.device_tls_client_ca, "configured device CA")
        .map_err(ProvisioningError::Certificate)?;
    let plan =
        plan_provisioning_for_config(&arguments.records, &config, &device_ca_pem, Utc::now())?;
    if arguments.dry_run {
        return Ok(format!(
            "Provisioning records are valid for {}: {}. \
             This dry run contacted no Redis authority and wrote nothing.",
            catalog_scope(&config),
            plan.summary()
        ));
    }
    // The same connection `serve` makes, including its active-incarnation
    // and Redis-run fence: records are only written where a relay can start.
    let endpoint = config.redis_endpoint().map_err(ProvisioningError::from)?;
    let catalog = if let Some(cluster) = &config.redis_cluster {
        redis_connection::connect_cluster_profile_staged(
            &endpoint,
            &config.redis_namespace,
            &config.deployment_incarnation,
            &tls_material(&config),
            cluster,
        )
        .await
        .map_err(ProvisioningError::from)?
    } else {
        redis_connection::connect(
            &endpoint,
            &config.redis_namespace,
            &config.deployment_incarnation,
            &tls_material(&config),
        )
        .await
        .map_err(ProvisioningError::from)?
    };
    catalog
        .provision_initial_catalog(&plan.records)
        .await
        .map_err(ProvisioningError::from)?;
    crate::startup::end_restart_witness(&config);
    Ok(format!(
        "Provisioned {} for deployment incarnation {}: {}.",
        catalog_scope(&config),
        config.deployment_incarnation,
        plan.summary()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn provision_arguments_require_both_paths_and_refuse_repeats() {
        let parsed = parse_provision_arguments(&args(&[
            "--config",
            "relay.toml",
            "--records",
            "r.toml",
            "--dry-run",
        ]))
        .expect("complete arguments parse");
        assert!(parsed.dry_run);
        assert_eq!(parsed.config, PathBuf::from("relay.toml"));
        assert_eq!(parsed.records, PathBuf::from("r.toml"));
        for bad in [
            &["--config", "relay.toml"][..],
            &["--records", "r.toml"][..],
            &["--config", "a", "--config", "b", "--records", "r"][..],
            &["--config", "a", "--records", "r", "--dry-run", "--dry-run"][..],
            &["--config", "a", "--records", "r", "--force"][..],
            &["--config", "", "--records", "r"][..],
            &["--config"][..],
        ] {
            assert!(
                parse_provision_arguments(&args(bad)).is_err(),
                "{bad:?} must be refused"
            );
        }
    }

    const ISSUER: &str = "https://issuer.provisioning.invalid/";
    const TENANT: &str = "6f1d7a3e-0b0c-4c1e-9f55-1a2b3c4d5e01";
    const USER: &str = "6f1d7a3e-0b0c-4c1e-9f55-1a2b3c4d5e02";
    const DEVICE: &str = "6f1d7a3e-0b0c-4c1e-9f55-1a2b3c4d5e03";
    const SERVICE: &str = "6f1d7a3e-0b0c-4c1e-9f55-1a2b3c4d5e04";

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn scratch() -> Scratch {
        let dir = std::env::temp_dir().join(format!("m6c21-plan-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create scratch directory");
        Scratch(dir)
    }

    /// A synthetic device certificate; `san` is the whole URI, or none.
    fn certificate(san: Option<&str>) -> (String, Vec<u8>) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("generate key");
        let mut params = rcgen::CertificateParams::default();
        if let Some(uri) = san {
            params.subject_alt_names.push(rcgen::SanType::URI(
                uri.to_owned().try_into().expect("URI SAN"),
            ));
        }
        let certificate = params.self_signed(&key).expect("self-sign");
        (certificate.pem(), certificate.der().to_vec())
    }

    fn records(grant_operations: &str) -> String {
        records_for(
            "type = \"echo\"\noperations = [\"echo:invoke\"]",
            grant_operations,
        )
    }

    /// A records document whose `[service]` table carries `service_fields`
    /// after its id and display name.
    fn records_for(service_fields: &str, grant_operations: &str) -> String {
        format!(
            "[tenant]\nid = \"{TENANT}\"\ndisplay_name = \"t\"\n\n\
             [user]\nid = \"{USER}\"\ndisplay_name = \"u\"\noidc_subject = \"subject-1\"\n\n\
             [device]\nid = \"{DEVICE}\"\ndisplay_name = \"d\"\ncertificate = \"device.pem\"\n\n\
             [service]\nid = \"{SERVICE}\"\ndisplay_name = \"s\"\n{service_fields}\n\n\
             [grant]\noperations = {grant_operations}\n"
        )
    }

    /// Every pinned `http-forward` profile known to the records parser.
    fn served() -> Vec<String> {
        [
            "mcp-2025-11-25",
            "mcp-2026-07-28",
            "acp-http-v1",
            "computer-v1",
            "http-proxy-v1",
        ]
        .map(str::to_owned)
        .to_vec()
    }

    fn plan_with(
        dir: &Path,
        san: Option<&str>,
        document: &str,
    ) -> (Result<ProvisioningPlan, ProvisioningError>, Vec<u8>) {
        plan_serving(dir, san, document, &served())
    }

    fn plan_serving(
        dir: &Path,
        san: Option<&str>,
        document: &str,
        served_profiles: &[String],
    ) -> (Result<ProvisioningPlan, ProvisioningError>, Vec<u8>) {
        let (pem, der) = certificate(san);
        fs::write(dir.join("device.pem"), pem).expect("write certificate");
        let path = dir.join("records.toml");
        fs::write(&path, document).expect("write records");
        (
            plan_provisioning(&path, ISSUER, served_profiles, Utc::now()),
            der,
        )
    }

    fn trusted_device_certificate(device_id: Uuid) -> (String, String) {
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
            KeyUsagePurpose, SanType,
        };
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("device CA key");
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = ca_params.self_signed(&ca_key).expect("device CA");
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("device key");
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
            .expect("device certificate");
        (leaf.pem(), ca.pem())
    }

    #[test]
    #[cfg(unix)]
    fn caller_examples_seed_and_add_only_configured_identities() {
        use crate::catalog_changes::{plan_add_user, plan_add_user_for_config};
        let config =
            ServeConfig::parse(include_str!("../../../examples/caller-relay.toml")).unwrap();
        let dir = scratch();
        let (leaf, ca) = trusted_device_certificate(
            Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap(),
        );
        fs::write(dir.0.join("device-cert.pem"), leaf).unwrap();
        let path = dir.0.join("records.toml");
        fs::write(&path, include_str!("../../../examples/caller-catalog.toml")).unwrap();
        let seed = plan_provisioning_for_config(&path, &config, ca.as_bytes(), Utc::now()).unwrap();
        assert_eq!(seed.records.identities.len(), 1);
        let principal = &seed.records.identities[0];
        assert_eq!(
            principal.issuer,
            "urn:agentuplink:caller:v1:service:asap:workload.example"
        );
        assert_eq!(principal.subject, "workload.example");
        assert!(!seed.summary().contains("workload.example"));
        assert!(plan_provisioning_with_ca(&path, ISSUER, &[], ca.as_bytes(), Utc::now()).is_err());
        assert!(plan_provisioning_for_config(&path, &config, b"invalid", Utc::now()).is_err());

        let header =
            format!("[user]\ntenant = '{TENANT}'\nid = '{USER}'\ndisplay_name = 'New user'\n");
        for (issuer, subject, expected) in [
            (
                "workload.example",
                "workload.example",
                "service:asap:workload.example",
            ),
            ("people.example", "user-1", "user:asap:people.example"),
            ("staff.example", "user-1", "staff:staff:staff.example"),
        ] {
            let body = format!(
                "{header}external_identity = {{ issuer = '{issuer}', subject = '{subject}' }}"
            );
            fs::write(&path, body).unwrap();
            let plan = plan_add_user_for_config(&path, &config).unwrap();
            assert_eq!(
                plan.identity.issuer,
                format!("urn:agentuplink:caller:v1:{expected}")
            );
            assert_eq!(plan.identity.subject, subject);
            assert_eq!(plan.membership.tenant_id.to_string(), TENANT);
            assert!(plan_add_user(&path, ISSUER).is_err());
        }
        for body in [
            "",
            "oidc_subject = 'secret-value'",
            "external_identity = { issuer = 'workload.example', subject = 'secret-value' }",
            "external_identity = { issuer = 'other', subject = 'secret-value' }",
            "external_identity = { issuer = 'people.example', subject = 'secret-value' }\noidc_subject = 'subject'",
            "external_identity = { issuer = 'people.example', subject = 'secret-value', token = 'secret-value' }",
        ] {
            fs::write(&path, format!("{header}{body}")).unwrap();
            let error = plan_add_user_for_config(&path, &config).unwrap_err();
            assert!(!error.to_string().contains("secret-value"));
        }
    }

    #[test]
    fn ca_bound_provisioning_rejects_untrusted_device_certificates() {
        let dir = scratch();
        let device_id = Uuid::parse_str(DEVICE).expect("device id");
        let document = records("[\"echo:invoke\"]");
        let records_path = dir.0.join("records.toml");
        fs::write(&records_path, document).expect("write records");
        let (certificate, ca) = trusted_device_certificate(device_id);
        fs::write(dir.0.join("device.pem"), certificate).expect("write device certificate");
        let plan =
            plan_provisioning_with_ca(&records_path, ISSUER, &served(), ca.as_bytes(), Utc::now())
                .expect("trusted device certificate");
        assert_eq!(plan.device_id, device_id);

        let (_, other_ca) = trusted_device_certificate(Uuid::new_v4());
        let refused = plan_provisioning_with_ca(
            &records_path,
            ISSUER,
            &served(),
            other_ca.as_bytes(),
            Utc::now(),
        )
        .expect_err("certificate from another CA");
        assert!(refused.to_string().contains("certificate"), "{refused}");
    }

    /// M6-C57: each service type the alpha serves is written with the
    /// capability the relay selects it by.  Before M6-C57 the records schema
    /// had no field for either capability (`deny_unknown_fields` refused the
    /// document) and the writer stored `{"operations": [...]}` alone, so the
    /// relay answered 404 for every MCP, ACP and filesystem request.
    #[test]
    fn plan_writes_the_capability_each_service_type_is_served_by() {
        let dir = scratch();
        let san = format!("urn:agent-tunnel:device:{DEVICE}");
        for (fields, grant, key, value) in [
            (
                "type = \"http-forward\"\noperations = [\"http:invoke\"]\n\
                 http_forward_profile = \"mcp-2025-11-25\"",
                "[\"http:invoke\"]",
                "http_forward_profile",
                "mcp-2025-11-25",
            ),
            (
                "type = \"http-forward\"\noperations = [\"http:invoke\"]\n\
                 http_forward_profile = \"mcp-2026-07-28\"",
                "[\"http:invoke\"]",
                "http_forward_profile",
                "mcp-2026-07-28",
            ),
            (
                "type = \"http-forward\"\noperations = [\"http:invoke\"]\n\
                 http_forward_profile = \"acp-http-v1\"",
                "[\"http:invoke\"]",
                "http_forward_profile",
                "acp-http-v1",
            ),
            (
                "type = \"http-forward\"\noperations = [\"http:invoke\"]\n\
                 http_forward_profile = \"computer-v1\"",
                "[\"http:invoke\"]",
                "http_forward_profile",
                "computer-v1",
            ),
            (
                "type = \"http-forward\"\noperations = [\"http:invoke\"]\n\
                 http_forward_profile = \"http-proxy-v1\"",
                "[\"http:invoke\"]",
                "http_forward_profile",
                "http-proxy-v1",
            ),
            (
                "type = \"fs\"\noperations = [\"fs:connect\", \"fs:read\", \"fs:list\"]\n\
                 fs_case_sensitivity = \"insensitive-preserving\"",
                "[\"fs:connect\", \"fs:read\"]",
                "fs_case_sensitivity",
                "insensitive-preserving",
            ),
        ] {
            let (plan, _) = plan_with(&dir.0, Some(&san), &records_for(fields, grant));
            let plan = plan.unwrap_or_else(|error| panic!("{value}: {error}"));
            let capabilities = &plan.records.services[0].capabilities;
            assert_eq!(
                capabilities[key].as_str(),
                Some(value),
                "{value}: the service record must carry {key}: {capabilities}"
            );
            assert!(
                plan.summary().contains(&format!("{key}={value}")),
                "{value}: the printed summary must name what was provisioned"
            );
        }
        // The echo record is unchanged: operations only.
        let (plan, _) = plan_with(&dir.0, Some(&san), &records("[\"echo:invoke\"]"));
        let capabilities = plan.expect("echo plans").records.services[0]
            .capabilities
            .clone();
        assert_eq!(
            capabilities,
            serde_json::json!({"operations": ["echo:invoke"]})
        );
    }

    #[test]
    fn filesystem_native_rename_is_explicit_and_defaults_off() {
        let dir = scratch();
        let san = format!("urn:agent-tunnel:device:{DEVICE}");
        let base = "type = \"fs\"\noperations = [\"fs:connect\", \"fs:write\", \"fs:delete\"]\n\
                     fs_case_sensitivity = \"sensitive\"";
        let filesystem_operations = r#"["fs:connect", "fs:write", "fs:delete"]"#;

        let (legacy, _) = plan_with(
            &dir.0,
            Some(&san),
            &records_for(base, filesystem_operations),
        );
        let legacy = legacy.expect("old filesystem records remain valid");
        assert!(
            legacy.records.services[0]
                .capabilities
                .get(crate::FS_FEATURES_CAPABILITY)
                .is_none()
        );
        assert!(!legacy.summary().contains("fs_features="));

        let explicit = format!("{base}\nfs_features = [\"atomicRename\"]");
        let (plan, _) = plan_with(
            &dir.0,
            Some(&san),
            &records_for(&explicit, filesystem_operations),
        );
        let plan = plan.expect("explicit native rename feature");
        assert_eq!(
            plan.records.services[0].capabilities[crate::FS_FEATURES_CAPABILITY],
            serde_json::json!(["atomicRename"])
        );
        assert!(plan.summary().contains("fs_features=atomicRename"));

        for (fields, grant_operations, expected) in [
            (
                format!("{base}\nfs_features = [\"atomic-rename\"]"),
                filesystem_operations,
                "is not supported",
            ),
            (
                format!("{base}\nfs_features = [\"atomicRename\", \"atomicRename\"]"),
                filesystem_operations,
                "is duplicated",
            ),
            (
                "type = \"echo\"\noperations = [\"echo:invoke\"]\n\
                 fs_features = [\"atomicRename\"]"
                    .to_owned(),
                r#"["echo:invoke"]"#,
                "does not apply",
            ),
        ] {
            let (result, _) =
                plan_with(&dir.0, Some(&san), &records_for(&fields, grant_operations));
            let error = result.expect_err("invalid feature declaration").to_string();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn proxy_group_capability_requires_a_canonical_non_nil_uuid() {
        let dir = scratch();
        let group = "6f1d7a3e-0b0c-4c1e-9f55-1a2b3c4d5e05";
        let fields = format!(
            "type = \"http-forward\"\noperations = [\"http:invoke\"]\n\
             http_forward_profile = \"http-proxy-v1\"\nexit_node_group_id = \"{group}\""
        );
        let (plan, _) = plan_with(
            &dir.0,
            Some(&format!("urn:agent-tunnel:device:{DEVICE}")),
            &records_for(&fields, "[\"http:invoke\"]"),
        );
        let plan = plan.expect("proxy group plans");
        assert_eq!(
            plan.records.services[0].capabilities[EXIT_NODE_GROUP_ID_CAPABILITY],
            serde_json::Value::String(group.into())
        );
        assert!(
            plan.summary()
                .contains(&format!("{EXIT_NODE_GROUP_ID_CAPABILITY}={group}"))
        );

        for invalid in [
            "00000000-0000-0000-0000-000000000000".to_owned(),
            group.to_ascii_uppercase(),
            group.replace('-', ""),
        ] {
            let fields = format!(
                "type = \"http-forward\"\noperations = [\"http:invoke\"]\n\
                 http_forward_profile = \"http-proxy-v1\"\nexit_node_group_id = \"{invalid}\""
            );
            let (plan, _) = plan_with(
                &dir.0,
                Some(&format!("urn:agent-tunnel:device:{DEVICE}")),
                &records_for(&fields, "[\"http:invoke\"]"),
            );
            let error = plan.expect_err("invalid proxy group");
            assert!(
                error
                    .to_string()
                    .contains("canonical lowercase hyphenated UUID"),
                "{invalid}: {error}"
            );
        }

        let fields = format!(
            "type = \"http-forward\"\noperations = [\"http:invoke\"]\n\
             http_forward_profile = \"mcp-2025-11-25\"\nexit_node_group_id = \"{group}\""
        );
        let (plan, _) = plan_with(
            &dir.0,
            Some(&format!("urn:agent-tunnel:device:{DEVICE}")),
            &records_for(&fields, "[\"http:invoke\"]"),
        );
        let error = plan.expect_err("group on non-proxy profile");
        assert!(error.to_string().contains("applies only"), "{error}");

        let fields = format!(
            "type = \"echo\"\noperations = [\"echo:invoke\"]\nexit_node_group_id = \"{group}\""
        );
        let (plan, _) = plan_with(
            &dir.0,
            Some(&format!("urn:agent-tunnel:device:{DEVICE}")),
            &records_for(&fields, "[\"echo:invoke\"]"),
        );
        let error = plan.expect_err("group on echo");
        assert!(error.to_string().contains("does not apply"), "{error}");
    }

    #[test]
    fn an_http_proxy_record_keeps_its_body_compression_setting() {
        let dir = scratch();
        let san = format!("urn:agent-tunnel:device:{DEVICE}");
        let plan = |fields: &str, operation: &str| {
            let operations = format!("[\"{operation}\"]");
            let fields = format!("{fields}\noperations = {operations}\n");
            plan_with(&dir.0, Some(&san), &records_for(&fields, &operations)).0
        };
        let proxy = "type = \"http-forward\"\nhttp_forward_profile = \"http-proxy-v1\"";
        for (field, expected) in [
            ("", None),
            ("http_body_zstd = false", Some(false)),
            ("http_body_zstd = true", Some(true)),
        ] {
            let plan = plan(&format!("{proxy}\n{field}"), "http:invoke").expect(field);
            assert_eq!(
                plan.records.services[0]
                    .capabilities
                    .get(HTTP_BODY_ZSTD_CAPABILITY),
                expected.map(serde_json::Value::Bool).as_ref(),
                "{field:?}"
            );
            assert_eq!(
                crate::service_capabilities::allows_body_zstd(
                    &plan.records.services[0].capabilities
                ),
                expected != Some(false),
                "{field:?}"
            );
            for value in [true, false] {
                assert_eq!(
                    plan.summary().contains(&format!(" http_body_zstd={value}")),
                    expected == Some(value),
                    "{field:?}"
                );
            }
        }
        for (fields, operation, reason) in [
            (
                "type = \"http-forward\"\nhttp_forward_profile = \"mcp-2025-11-25\"",
                "http:invoke",
                "applies only",
            ),
            ("type = \"echo\"", "echo:invoke", "does not apply"),
            ("type = \"fs\"", "fs:read", "does not apply"),
        ] {
            let error = plan(&format!("{fields}\nhttp_body_zstd = true"), operation)
                .expect_err(fields)
                .to_string();
            assert!(error.contains("http_body_zstd"), "{error}");
            assert!(error.contains(reason), "{error}");
        }
    }

    #[test]
    fn forward_authorization_is_an_explicit_http_proxy_opt_in() {
        let dir = scratch();
        let san = format!("urn:agent-tunnel:device:{DEVICE}");
        let proxy = |field: &str| {
            format!(
                "type = \"http-forward\"\noperations = [\"http:invoke\"]\n\
                 http_forward_profile = \"http-proxy-v1\"\n{field}"
            )
        };
        let (plan, _) = plan_with(
            &dir.0,
            Some(&san),
            &records_for(
                &proxy("forward_authorization = true\n"),
                "[\"http:invoke\"]",
            ),
        );
        let plan = plan.expect("authorization forwarding opt-in");
        assert_eq!(
            plan.records.services[0].capabilities[FORWARD_AUTHORIZATION_CAPABILITY],
            serde_json::Value::Bool(true)
        );
        assert!(plan.summary().contains("forward_authorization=true"));

        for field in ["", "forward_authorization = false\n"] {
            let (plan, _) = plan_with(
                &dir.0,
                Some(&san),
                &records_for(&proxy(field), "[\"http:invoke\"]"),
            );
            let plan = plan.expect("proxy without authorization forwarding");
            assert!(
                plan.records.services[0]
                    .capabilities
                    .get(FORWARD_AUTHORIZATION_CAPABILITY)
                    .is_none()
            );
        }

        let mcp = records_for(
            "type = \"http-forward\"\noperations = [\"http:invoke\"]\n\
             http_forward_profile = \"mcp-2025-11-25\"\nforward_authorization = true\n",
            "[\"http:invoke\"]",
        );
        let (plan, _) = plan_with(&dir.0, Some(&san), &mcp);
        assert!(
            plan.expect_err("authorization forwarding on MCP")
                .to_string()
                .contains("applies only")
        );

        let echo = records_for(
            "type = \"echo\"\noperations = [\"echo:invoke\"]\nforward_authorization = true\n",
            "[\"echo:invoke\"]",
        );
        let (plan, _) = plan_with(&dir.0, Some(&san), &echo);
        assert!(
            plan.expect_err("authorization forwarding on echo")
                .to_string()
                .contains("does not apply")
        );

        let typed = records_for(
            &proxy("forward_authorization = \"true\"\n"),
            "[\"http:invoke\"]",
        );
        let (plan, _) = plan_with(&dir.0, Some(&san), &typed);
        assert!(plan.is_err(), "the opt-in must be a TOML boolean");
    }

    #[test]
    fn proxy_options_are_checked_and_recorded_only_when_they_are_set() {
        let dir = scratch();
        let san = format!("urn:agent-tunnel:device:{DEVICE}");
        let plan = |service: &str, options: &str| {
            let service = format!("{service}\n\n[service.proxy_options]\n{options}");
            plan_with(
                &dir.0,
                Some(&san),
                &records_for(&service, "[\"http:invoke\"]"),
            )
            .0
        };
        let proxy = "type = \"http-forward\"\noperations = [\"http:invoke\"]\n\
                     http_forward_profile = \"http-proxy-v1\"";
        let set = plan(
            proxy,
            "websockets = true\nrequest_headers = [\"x-app-build\"]\ntimeout_seconds = 900\n",
        )
        .expect("proxy options");
        assert_eq!(
            set.records.services[0].capabilities[PROXY_OPTIONS_CAPABILITY],
            serde_json::json!({
                "websockets": true,
                "request_headers": ["x-app-build"],
                "timeout_seconds": 900,
            })
        );
        assert!(set.summary().contains("proxy_options={"));
        let defaults = plan(proxy, "cookies = false\n").expect("the defaults");
        let recorded = &defaults.records.services[0].capabilities;
        assert!(recorded.get(PROXY_OPTIONS_CAPABILITY).is_none());

        let mcp = proxy.replace("http-proxy-v1", "mcp-2025-11-25");
        for (service, options, why) in [
            (proxy, "timeout_seconds = 0\n", "timeout_seconds must be"),
            (
                proxy,
                "request_headers = [\"cookie\"]\n",
                "request_headers names",
            ),
            (proxy, "web_sockets = true\n", "web_sockets"),
            (mcp.as_str(), "websockets = true\n", "applies only"),
        ] {
            let refusal = plan(service, options).expect_err(why).to_string();
            assert!(refusal.contains(why), "{options}: {refusal}");
        }
    }

    /// M6-C57: the dry run refuses every service the relay could not serve,
    /// naming the field, instead of accepting a record that is answered 404
    /// forever.  Before M6-C57 the three cases naming neither new field
    /// planned clean, and the rest were refused only because the old schema
    /// did not know the field -- a refusal for the wrong reason.
    #[test]
    fn plan_refuses_a_service_the_relay_could_not_serve() {
        let dir = scratch();
        let san = format!("urn:agent-tunnel:device:{DEVICE}");
        let http = "type = \"http-forward\"\noperations = [\"http:invoke\"]";
        let fs_service = "type = \"fs\"\noperations = [\"fs:connect\", \"fs:read\"]";
        let cases = [
            (
                "unknown type",
                "type = \"files\"\noperations = [\"files:read\"]".to_owned(),
                "[\"files:read\"]",
                served(),
                "is not a type provision-catalog can create",
            ),
            (
                "http-forward without a profile",
                http.to_owned(),
                "[\"http:invoke\"]",
                served(),
                "requires service.http_forward_profile",
            ),
            (
                "unpinned profile",
                format!("{http}\nhttp_forward_profile = \"mcp-2024-11-05\""),
                "[\"http:invoke\"]",
                served(),
                "is not a pinned profile",
            ),
            (
                "profile the relay does not serve",
                format!("{http}\nhttp_forward_profile = \"acp-http-v1\""),
                "[\"http:invoke\"]",
                vec!["mcp-2025-11-25".to_owned()],
                "is not served by this relay",
            ),
            (
                "relay without [http_forward]",
                format!("{http}\nhttp_forward_profile = \"mcp-2025-11-25\""),
                "[\"http:invoke\"]",
                Vec::new(),
                "is not served by this relay",
            ),
            (
                "http-forward with an echo operation",
                "type = \"http-forward\"\noperations = [\"echo:invoke\"]\n\
                 http_forward_profile = \"mcp-2025-11-25\""
                    .to_owned(),
                "[\"echo:invoke\"]",
                served(),
                "is not an operation of a \"http-forward\" service",
            ),
            (
                "fs without a case behaviour",
                fs_service.to_owned(),
                "[\"fs:connect\", \"fs:read\"]",
                served(),
                "requires service.fs_case_sensitivity",
            ),
            (
                "fs with an unknown case behaviour",
                format!("{fs_service}\nfs_case_sensitivity = \"insensitive\""),
                "[\"fs:connect\", \"fs:read\"]",
                served(),
                "must be sensitive or insensitive-preserving",
            ),
            (
                "fs grant without the session operation",
                format!("{fs_service}\nfs_case_sensitivity = \"sensitive\""),
                "[\"fs:read\"]",
                served(),
                "must include fs:connect",
            ),
            (
                "fs grant naming no capability",
                format!("{fs_service}\nfs_case_sensitivity = \"sensitive\""),
                "[\"fs:connect\"]",
                served(),
                "admits no session",
            ),
            (
                "fs with an http operation",
                "type = \"fs\"\noperations = [\"fs:connect\", \"http:invoke\"]\n\
                 fs_case_sensitivity = \"sensitive\""
                    .to_owned(),
                "[\"fs:connect\"]",
                served(),
                "is not an operation of a \"fs\" service",
            ),
            (
                "echo with a profile",
                "type = \"echo\"\noperations = [\"echo:invoke\"]\n\
                 http_forward_profile = \"mcp-2025-11-25\""
                    .to_owned(),
                "[\"echo:invoke\"]",
                served(),
                "does not apply to a service of type \"echo\"",
            ),
            (
                "echo with a case behaviour",
                "type = \"echo\"\noperations = [\"echo:invoke\"]\n\
                 fs_case_sensitivity = \"sensitive\""
                    .to_owned(),
                "[\"echo:invoke\"]",
                served(),
                "does not apply to a service of type \"echo\"",
            ),
        ];
        let total = cases.len();
        // Every case is tried, and every miss is reported with its reason,
        // so a regression names each rule it broke rather than the first.
        let mut misses = Vec::new();
        for (case, fields, grant, served_profiles, expected) in cases {
            let (plan, _) = plan_serving(
                &dir.0,
                Some(&san),
                &records_for(&fields, grant),
                &served_profiles,
            );
            match plan {
                Ok(plan) => misses.push(format!(
                    "{case}: planned a service the relay cannot serve: {}",
                    plan.summary()
                )),
                Err(error) if !error.to_string().contains(expected) => {
                    misses.push(format!("{case}: refused for another reason: {error}"));
                }
                Err(_) => {}
            }
        }
        assert!(
            misses.is_empty(),
            "{} of {total} unservable services were not refused for their own reason:\n{}",
            misses.len(),
            misses.join("\n")
        );
    }

    #[test]
    fn plan_derives_the_credential_the_device_listener_will_see() {
        let dir = scratch();
        let san = format!("urn:agent-tunnel:device:{DEVICE}");
        let (plan, der) = plan_with(&dir.0, Some(&san), &records("[\"echo:invoke\"]"));
        let plan = plan.expect("a matching certificate plans");
        let expected = tunnel_transport::spki_sha256_from_der(&der)
            .expect("pin")
            .to_hex();
        assert_eq!(plan.spki_fingerprint, expected);
        assert_eq!(plan.records.credentials[0].spki_fingerprint, expected);
        assert_eq!(plan.records.identities[0].issuer, ISSUER);
        assert_eq!(plan.records.identities[0].subject, "subject-1");
        assert_eq!(plan.device_id.to_string(), DEVICE);
        assert_eq!(plan.records.grants.len(), 1);
        assert!(plan.records.grants[0].permissions.allows("echo:invoke"));
        assert!(plan.records.validate().is_ok());
    }

    #[test]
    fn plan_refuses_a_certificate_the_relay_would_not_register() {
        let dir = scratch();
        let document = records("[\"echo:invoke\"]");
        // No role SAN at all: the listener's parser refuses it.
        let (plan, _) = plan_with(&dir.0, None, &document);
        let error = plan.expect_err("no device SAN").to_string();
        assert!(error.contains("urn:agent-tunnel:device:"), "{error}");
        // A device SAN for another device: registration's comparison.
        let other = format!("urn:agent-tunnel:device:{}", Uuid::new_v4());
        let (plan, _) = plan_with(&dir.0, Some(&other), &document);
        let error = plan.expect_err("another device").to_string();
        assert!(error.contains("must name device.id"), "{error}");
        // A relay peer identity is not a device credential.
        let (plan, _) = plan_with(&dir.0, Some("urn:agent-tunnel:peer:relay-a"), &document);
        let error = plan.expect_err("peer role").to_string();
        assert!(error.contains("peer role"), "{error}");
    }

    #[test]
    fn plan_refuses_records_the_relay_cannot_honour() {
        let dir = scratch();
        let san = format!("urn:agent-tunnel:device:{DEVICE}");
        let (plan, _) = plan_with(
            &dir.0,
            Some(&san),
            &records("[\"echo:invoke\", \"fs:read\"]"),
        );
        let error = plan.expect_err("grant wider than service").to_string();
        assert!(error.contains("subset"), "{error}");
        let (plan, _) = plan_with(
            &dir.0,
            Some(&san),
            &format!("{}\n[extra]\nx = 1\n", records("[\"echo:invoke\"]")),
        );
        assert!(
            plan.expect_err("unknown table")
                .to_string()
                .contains("extra"),
            "an unknown table must be named"
        );
    }

    #[test]
    fn operation_sets_refuse_empty_duplicate_and_padded_names() {
        assert!(operation_set("f", &[]).is_err());
        assert!(operation_set("f", &["".into()]).is_err());
        assert!(operation_set("f", &[" echo:invoke".into()]).is_err());
        assert!(operation_set("f", &["a".into(), "a".into()]).is_err());
        // M6-C36: wildcards, whole or partial, are refused by name.
        for wildcard in ["*", "echo:*", "*:invoke"] {
            let error = operation_set("f", &[wildcard.into()]).expect_err(wildcard);
            assert!(
                error.to_string().contains("wildcards are not supported"),
                "{wildcard}: {error}"
            );
        }
        assert_eq!(
            operation_set("f", &["echo:invoke".into()])
                .expect("one name")
                .len(),
            1
        );
    }
}
