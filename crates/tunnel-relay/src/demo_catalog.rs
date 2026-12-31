//! Narrow catalog enrollment helpers for the disposable HTTP proxy demo.
//!
//! This module is deliberately not a route or a general enrollment API.  The
//! binary's operator command supplies the already-authorized scope and calls
//! each catalog mutation once.  A lost reply is surfaced as an unknown write
//! outcome so the command can reconcile its durable pre-registration record
//! before attempting anything again.

use std::{
    collections::BTreeSet,
    fs::File,
    io::{self, Read},
    path::Path,
};

use chrono::{DateTime, TimeZone, Utc};
use tunnel_catalog::{
    AuthenticatedConsumer, Catalog, CatalogError, CredentialRecord, DeviceListFilter,
    FixtureDevice, GrantSpec, PermissionSet, ServiceRecord, ServiceSpec,
};
use tunnel_relay::{
    HTTP_FORWARD_OPERATION, HTTP_FORWARD_SERVICE_TYPE, ServeConfig,
    provisioning::{self, MAX_PROVISIONING_FILE_BYTES},
    redis_connection::{self, RedisTlsMaterialPaths},
    startup::ChangingCatalog,
};
use uuid::Uuid;

const CONFIG_ERROR: &str = "demo catalog configuration invalid";
const CERTIFICATE_ERROR: &str = "demo device certificate is invalid";
const WITNESS_ERROR: &str = "the Redis restart witness could not be removed";
const AUTHORITY_ERROR: &str = "demo catalog authority unavailable";
const REFUSED: &str = "demo catalog operation refused";
const WRITE_UNKNOWN: &str = "demo catalog write outcome unknown; reconcile before retry";

const HTTP_FORWARD_PROFILE_CAPABILITY: &str = "http_forward_profile";
const OPERATIONS_CAPABILITY: &str = "operations";
const EXIT_NODE_GROUP_ID_CAPABILITY: &str = "exit_node_group_id";

/// Maximum bytes read from an operator configuration or certificate input.
const MAX_INPUT_BYTES: u64 = MAX_PROVISIONING_FILE_BYTES;

/// The operator-assigned tenant/device/service scope of one demo enrollment.
///
/// The group is operator-assigned for the demo scope.  The command's
/// `grouped` flag decides whether the service record carries it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Scope {
    pub tenant: Uuid,
    pub owner: Uuid,
    pub service: Uuid,
    pub group: Uuid,
}

/// Register one already-issued demo device and its single HTTP proxy export.
///
/// The certificate is verified against the relay's configured device CA before
/// Redis is contacted.  Each catalog mutation is intentionally a one-shot
/// operation: callers must reconcile a `WRITE_UNKNOWN` result instead of
/// replaying it.
pub(super) async fn register(
    config_path: &Path,
    scope: &Scope,
    device: Uuid,
    grouped: bool,
    chain: &str,
    expires_at: i64,
) -> Result<(), &'static str> {
    let config = load_config(config_path)?;
    if !serves_http_proxy(&config) {
        return Err(CONFIG_ERROR);
    }
    if grouped && scope.group.is_nil() {
        return Err(CONFIG_ERROR);
    }
    let certificate_pem = inline_pem(chain).ok_or(CERTIFICATE_ERROR)?;
    let ca_pem = read_bounded(&config.device_tls_client_ca).map_err(|_| CERTIFICATE_ERROR)?;
    let now = Utc::now();
    let credential =
        provisioning::verified_device_credential_from_pem(&certificate_pem, &ca_pem, device, now)
            .map_err(|_| CERTIFICATE_ERROR)?;
    let grant_expires_at = timestamp(expires_at).ok_or(CERTIFICATE_ERROR)?;
    if grant_expires_at <= now || grant_expires_at > credential.expires_at {
        return Err(CERTIFICATE_ERROR);
    }

    let catalog = connect_catalog(&config).await?;
    let device_record = FixtureDevice {
        tenant_id: scope.tenant,
        device_id: device,
        owner_user_id: scope.owner,
        display_name: "Agent Uplink demo device".to_owned(),
        active: true,
        last_seen_at: None,
    };
    let credential_record = CredentialRecord {
        tenant_id: scope.tenant,
        device_id: device,
        credential_id: Uuid::new_v4(),
        spki_fingerprint: credential.spki_fingerprint,
        serial: Some(credential.serial),
        not_before: credential.not_before,
        expires_at: credential.expires_at,
        revoked_at: None,
        active: true,
    };
    catalog
        .add_device(&device_record, &credential_record)
        .await
        .map_err(map_catalog_error)?;

    let service_record = ServiceSpec {
        tenant_id: scope.tenant,
        device_id: device,
        service_id: scope.service,
        service_type: HTTP_FORWARD_SERVICE_TYPE.to_owned(),
        display_name: "Agent Uplink demo HTTP proxy".to_owned(),
        capabilities: service_capabilities(scope, grouped),
        version: 1,
        active: true,
    };
    catalog
        .add_service(&service_record)
        .await
        .map_err(map_catalog_error)?;

    let grant = GrantSpec {
        tenant_id: scope.tenant,
        principal_id: scope.owner,
        device_id: device,
        service_id: scope.service,
        permissions: PermissionSet {
            operations: BTreeSet::from([HTTP_FORWARD_OPERATION.to_owned()]),
        },
        constraints: serde_json::json!({}),
        expires_at: Some(grant_expires_at),
        active: true,
    };
    catalog
        .upsert_grant(&grant)
        .await
        .map_err(map_catalog_error)?;

    Ok(())
}

/// Revoke only a currently active device that still presents the exact demo
/// service under the supplied tenant/owner/service/group scope.
pub(super) async fn revoke(
    config_path: &Path,
    scope: &Scope,
    device: Uuid,
) -> Result<(), &'static str> {
    let config = load_config(config_path)?;
    let catalog = connect_catalog(&config).await?;
    let principal = AuthenticatedConsumer {
        tenant_id: scope.tenant,
        principal_id: scope.owner,
    };
    let filter = DeviceListFilter {
        service_id: Some(scope.service),
        owner_user_id: Some(scope.owner),
        include_inactive: true,
    };
    let devices = catalog
        .list_devices_filtered(&principal, &filter, Utc::now())
        .await
        .map_err(map_catalog_error)?;
    let Some(summary) = devices.iter().find(|summary| {
        summary.tenant_id == scope.tenant
            && summary.device_id == device
            && summary.owner_user_id == scope.owner
            && summary.active
    }) else {
        return Err(REFUSED);
    };
    let Some(service) = summary.services.iter().find(|service| {
        service.tenant_id == scope.tenant
            && service.device_id == device
            && service.service_id == scope.service
    }) else {
        return Err(REFUSED);
    };
    if !is_demo_service(service, scope, device) {
        return Err(REFUSED);
    }

    catalog
        .revoke_device(scope.tenant, device, Utc::now())
        .await
        .map_err(map_catalog_error)?;
    Ok(())
}

/// Derive the exception boundary from the same validated relay configuration
/// used at registration. An issuance setting alone cannot enable classical
/// certificates on a direct listener.
pub(super) fn uses_cloudfront(path: &Path) -> Result<bool, &'static str> {
    let config = load_config(path)?;
    Ok(config.cloudfront.is_some() && serves_http_proxy(&config))
}

fn load_config(path: &Path) -> Result<ServeConfig, &'static str> {
    let bytes = read_bounded(path).map_err(|_| CONFIG_ERROR)?;
    let input = std::str::from_utf8(&bytes).map_err(|_| CONFIG_ERROR)?;
    tunnel_relay::ServeFile::parse(input)
        .map(|file| file.config)
        .map_err(|_| CONFIG_ERROR)
}

fn read_bounded(path: &Path) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_INPUT_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_INPUT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "input exceeds the bounded size",
        ));
    }
    Ok(bytes)
}

fn inline_pem(value: &str) -> Option<Vec<u8>> {
    if value.is_empty() || value.len() as u64 > MAX_INPUT_BYTES {
        return None;
    }
    Some(value.as_bytes().to_vec())
}

fn serves_http_proxy(config: &ServeConfig) -> bool {
    config.http_forward.as_ref().is_some_and(|forward| {
        forward
            .profiles
            .iter()
            .any(|profile| profile == tunnel_http_forward::proxy::PROFILE_ID)
    })
}

fn service_capabilities(scope: &Scope, grouped: bool) -> serde_json::Value {
    let mut capabilities = serde_json::json!({
        "operations": [HTTP_FORWARD_OPERATION],
        "http_forward_profile": tunnel_http_forward::proxy::PROFILE_ID,
    });
    if grouped {
        capabilities[EXIT_NODE_GROUP_ID_CAPABILITY] =
            serde_json::Value::String(scope.group.to_string());
    }
    capabilities
}

fn is_demo_service(service: &ServiceRecord, scope: &Scope, device: Uuid) -> bool {
    if !service.active
        || service.tenant_id != scope.tenant
        || service.device_id != device
        || service.service_id != scope.service
        || service.service_type != HTTP_FORWARD_SERVICE_TYPE
    {
        return false;
    }
    let Some(capabilities) = service.capabilities.as_object() else {
        return false;
    };
    let Some(operations) = capabilities
        .get(OPERATIONS_CAPABILITY)
        .and_then(serde_json::Value::as_array)
    else {
        return false;
    };
    if operations.len() != 1
        || operations[0].as_str() != Some(HTTP_FORWARD_OPERATION)
        || capabilities
            .get(HTTP_FORWARD_PROFILE_CAPABILITY)
            .and_then(serde_json::Value::as_str)
            != Some(tunnel_http_forward::proxy::PROFILE_ID)
    {
        return false;
    }

    match capabilities.get(EXIT_NODE_GROUP_ID_CAPABILITY) {
        Some(serde_json::Value::String(group)) => {
            !scope.group.is_nil() && group == &scope.group.to_string() && capabilities.len() == 3
        }
        None => capabilities.len() == 2,
        Some(_) => false,
    }
}

fn timestamp(seconds: i64) -> Option<DateTime<Utc>> {
    Utc.timestamp_opt(seconds, 0).single()
}

async fn connect_catalog(config: &ServeConfig) -> Result<ChangingCatalog, &'static str> {
    let material = RedisTlsMaterialPaths {
        root_ca_path: config.redis_tls_root_ca_path.clone(),
        client_cert_path: config.redis_tls_client_cert_path.clone(),
        client_key_path: config.redis_tls_client_key_path.clone(),
    };
    let catalog = redis_connection::connect_profile(
        &config.redis_endpoint().map_err(|_| AUTHORITY_ERROR)?,
        &config.redis_namespace,
        &config.deployment_incarnation,
        &material,
        config.redis_cluster.as_ref(),
    )
    .await
    .map_err(|_| AUTHORITY_ERROR)?;
    if config.redis_cluster.is_some() {
        catalog
            .ensure_provisioned()
            .await
            .map_err(|_| AUTHORITY_ERROR)?;
    }
    ChangingCatalog::new(catalog, config).map_err(|_| WITNESS_ERROR)
}

fn map_catalog_error(error: CatalogError) -> &'static str {
    match error {
        CatalogError::WriteOutcomeUnknown(_) => WRITE_UNKNOWN,
        CatalogError::Database(_) => AUTHORITY_ERROR,
        _ => REFUSED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: Uuid = Uuid::from_u128(1);
    const OWNER: Uuid = Uuid::from_u128(2);
    const SERVICE: Uuid = Uuid::from_u128(3);
    const GROUP: Uuid = Uuid::from_u128(4);
    const DEVICE: Uuid = Uuid::from_u128(5);

    fn scope(group: Uuid) -> Scope {
        Scope {
            tenant: TENANT,
            owner: OWNER,
            service: SERVICE,
            group,
        }
    }

    fn service(scope: &Scope, grouped: bool) -> ServiceRecord {
        ServiceRecord {
            tenant_id: scope.tenant,
            device_id: DEVICE,
            service_id: scope.service,
            service_type: HTTP_FORWARD_SERVICE_TYPE.to_owned(),
            display_name: "demo".to_owned(),
            capabilities: service_capabilities(scope, grouped),
            version: 1,
            active: true,
        }
    }

    #[test]
    fn capabilities_are_exact_for_standalone_and_grouped_profiles() {
        let standalone = service_capabilities(&scope(GROUP), false);
        assert_eq!(
            standalone[OPERATIONS_CAPABILITY],
            serde_json::json!([HTTP_FORWARD_OPERATION])
        );
        assert_eq!(
            standalone[HTTP_FORWARD_PROFILE_CAPABILITY],
            tunnel_http_forward::proxy::PROFILE_ID
        );
        assert!(standalone.get(EXIT_NODE_GROUP_ID_CAPABILITY).is_none());

        let grouped = service_capabilities(&scope(GROUP), true);
        assert_eq!(grouped[EXIT_NODE_GROUP_ID_CAPABILITY], GROUP.to_string());
    }

    #[test]
    fn scoped_service_check_rejects_wrong_owner_scope_and_extra_capability() {
        let standalone_scope = scope(GROUP);
        let standalone = service(&standalone_scope, false);
        assert!(is_demo_service(&standalone, &standalone_scope, DEVICE));
        assert!(is_demo_service(
            &standalone,
            &scope(Uuid::from_u128(6)),
            DEVICE
        ));

        let mut extra = standalone.clone();
        extra.capabilities["unexpected"] = serde_json::Value::Bool(true);
        assert!(!is_demo_service(&extra, &standalone_scope, DEVICE));

        let mut wrong_type = standalone;
        wrong_type.service_type = "echo".to_owned();
        assert!(!is_demo_service(&wrong_type, &standalone_scope, DEVICE));
    }

    #[test]
    fn grouped_service_check_requires_exact_group() {
        let grouped_scope = scope(GROUP);
        let grouped = service(&grouped_scope, true);
        assert!(is_demo_service(&grouped, &grouped_scope, DEVICE));
        assert!(!is_demo_service(
            &grouped,
            &scope(Uuid::from_u128(6)),
            DEVICE
        ));
    }

    #[test]
    fn catalog_errors_preserve_unknown_write_outcomes() {
        assert_eq!(
            map_catalog_error(CatalogError::WriteOutcomeUnknown(
                tunnel_catalog::UnknownWriteCause::ReplyTimeout,
            )),
            WRITE_UNKNOWN
        );
        assert_eq!(map_catalog_error(CatalogError::Unauthorized), REFUSED);
    }

    #[test]
    fn timestamp_rejects_out_of_range_values() {
        assert!(timestamp(i64::MAX).is_none());
        assert!(timestamp(4_000_000_000).is_some());
    }
}
