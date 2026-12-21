use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};

use super::{WorkerFailure, routes::RoutePlan};
use chrono::{DateTime, Utc};
use futures_util::stream::{self, StreamExt, TryStreamExt};
use tunnel_catalog::{
    CredentialRecord, FixtureDevice, GrantSpec, MembershipRecord, MembershipRole, PermissionSet,
    PrincipalIdentity, RedisCatalog, ServiceSpec, UserRecord,
};
use tunnel_relay::{HTTP_FORWARD_OPERATION, HTTP_FORWARD_SERVICE_TYPE};
use tunnel_test_harness::FixturePki;
use uuid::Uuid;

const DEVICES_PER_OWNER: usize = 16;
pub(super) const HTTP_FORWARD_PROFILE: &str = "http-proxy-v1";
const SYNTHETIC_ISSUER: &str = "urn:agent-uplink:http-fleet";

const CONFIGURATION_ERROR: &str = "invalid HTTP fleet configuration";
const DIRECTORY_ERROR: &str = "unable to prepare HTTP fleet credential directory";
const CERTIFICATE_ERROR: &str = "unable to generate synthetic HTTP fleet certificate";
const TASK_ERROR: &str = "HTTP fleet provisioning task failed";
const PAGE_ERROR: &str = "unable to add synthetic HTTP fleet page";
const FLEET_IDLE_HOST: &str = "fleet-idle.invalid";

struct CertificateOutput {
    fingerprint: String,
    not_before: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    certificate: Option<PathBuf>,
    key: Option<PathBuf>,
}

pub(super) struct Provisioned {
    pub(super) profiles: Vec<super::Profile>,
    pub(super) pages: usize,
    pub(super) routes: Option<RoutePlan>,
}

/// Prepare one small page in parallel, in registration order. Keep private
/// key material on the worker and send only public records to the catalog.
pub(super) async fn provision(
    catalog: Arc<RedisCatalog>,
    pki: Arc<FixturePki>,
    config: &super::Config,
    directory: &Path,
) -> Result<Provisioned, WorkerFailure> {
    if config.connected > config.registered {
        return Err(CONFIGURATION_ERROR.into());
    }

    let directory = directory.to_owned();
    tokio::task::spawn_blocking({
        let directory = directory.clone();
        move || prepare_private_directory(&directory)
    })
    .await
    .map_err(|_| DIRECTORY_ERROR)??;

    let device_ids = registration_device_ids(config.registered, &config.probe_ids);
    let groups = registration_groups(config.registered, config.group_id, config.probe_group);
    let tenant_id = config.tenant_id;
    let caller_id = config.user_id;
    let service_id = config.service_id;
    let port = config.port;
    let ca = config.ca.clone();

    let mut profiles = Vec::with_capacity(config.connected);
    let mut pages = 0;
    for page_start in (0..config.registered).step_by(DEVICES_PER_OWNER) {
        let page_end = (page_start + DEVICES_PER_OWNER).min(config.registered);
        let owner_id = Uuid::new_v4();
        let user = UserRecord {
            user_id: owner_id,
            display_name: format!("HTTP fleet owner {}", page_start / DEVICES_PER_OWNER + 1),
        };
        let identity = PrincipalIdentity {
            issuer: SYNTHETIC_ISSUER.to_owned(),
            subject: format!("http-fleet-owner-{owner_id}"),
            user_id: owner_id,
        };
        let membership = MembershipRecord {
            tenant_id,
            user_id: owner_id,
            role: MembershipRole::Member,
            active: true,
        };

        let page = stream::iter(page_start..page_end)
            .map(|index| {
                let pki = Arc::clone(&pki);
                let directory = directory.clone();
                let device_id = device_ids[index];
                let group_id = groups[index];
                let connected = index < config.connected;
                let ca = ca.clone();

                async move {
                    let material = tokio::task::spawn_blocking(move || {
                        issue_and_write_certificate(
                            &pki, tenant_id, device_id, connected, &directory,
                        )
                    })
                    .await
                    .map_err(|_| TASK_ERROR)??;

                    let device = FixtureDevice {
                        tenant_id,
                        device_id,
                        owner_user_id: owner_id,
                        display_name: format!("HTTP fleet exit {index}"),
                        active: true,
                        last_seen_at: None,
                    };
                    let credential = CredentialRecord {
                        tenant_id,
                        device_id,
                        credential_id: Uuid::new_v4(),
                        spki_fingerprint: material.fingerprint,
                        serial: None,
                        not_before: material.not_before,
                        expires_at: material.expires_at,
                        revoked_at: None,
                        active: true,
                    };
                    let mut capabilities = serde_json::json!({
                        "operations": [HTTP_FORWARD_OPERATION],
                        "http_forward_profile": HTTP_FORWARD_PROFILE,
                    });
                    if let Some(group_id) = group_id {
                        capabilities["exit_node_group_id"] =
                            serde_json::Value::String(group_id.to_string());
                    }
                    let service = ServiceSpec {
                        tenant_id,
                        device_id,
                        service_id,
                        service_type: HTTP_FORWARD_SERVICE_TYPE.to_owned(),
                        display_name: format!("HTTP fleet exit {index} proxy"),
                        capabilities,
                        version: 1,
                        active: true,
                    };
                    let grant = GrantSpec {
                        tenant_id,
                        principal_id: caller_id,
                        device_id,
                        service_id,
                        permissions: PermissionSet {
                            operations: BTreeSet::from([HTTP_FORWARD_OPERATION.to_owned()]),
                        },
                        constraints: serde_json::json!({}),
                        expires_at: None,
                        active: true,
                    };
                    let profile = match (material.certificate, material.key) {
                        (Some(certificate), Some(key)) => Some(super::Profile {
                            device_id,
                            tenant_id,
                            service_id,
                            origin_port: config.origin_port,
                            certificate,
                            key,
                            ca,
                            port,
                            host_header: host_header_for_index(index),
                        }),
                        (None, None) => None,
                        _ => return Err(CERTIFICATE_ERROR.into()),
                    };
                    Ok::<_, WorkerFailure>(((device, credential, service, grant), profile))
                }
            })
            .buffered(DEVICES_PER_OWNER)
            .try_collect::<Vec<_>>()
            .await?;
        let (rows, page_profiles): (Vec<_>, Vec<_>) = page.into_iter().unzip();
        catalog
            .add_fleet_fixture_page(&user, &identity, &membership, &rows)
            .await
            .map_err(|error| WorkerFailure::catalog(PAGE_ERROR, &error))?;

        pages += 1;
        profiles.extend(page_profiles.into_iter().flatten());
        if page_end / 1_000 > page_start / 1_000 {
            super::progress("registered", page_end / 1_000 * 1_000)?;
        }
    }

    let routes = config
        .route_pair
        .map(|pair| RoutePlan::new(pair, config.group_id, &device_ids, &groups))
        .transpose()?;
    Ok(Provisioned {
        profiles,
        pages,
        routes,
    })
}

fn registration_device_ids(registered: usize, probe_ids: &[Uuid; 4]) -> Vec<Uuid> {
    let mut used = probe_ids.iter().copied().collect::<BTreeSet<_>>();
    let mut device_ids = Vec::with_capacity(registered);
    for index in 0..registered {
        let device_id = if index < probe_ids.len() {
            probe_ids[index]
        } else {
            loop {
                let candidate = Uuid::new_v4();
                if used.insert(candidate) {
                    break candidate;
                }
            }
        };
        device_ids.push(device_id);
    }
    device_ids
}

fn registration_groups(
    registered: usize,
    primary_group: Uuid,
    probe_group: Uuid,
) -> Vec<Option<Uuid>> {
    let mut groups = vec![None; registered];
    let mut used = BTreeSet::from([primary_group, probe_group]);
    for block_start in (0..registered).step_by(4) {
        let first = block_start.saturating_add(1);
        let second = first.saturating_add(1);
        if second >= registered {
            continue;
        }
        let group = if block_start == 0 {
            probe_group
        } else {
            loop {
                let candidate = Uuid::new_v4();
                if used.insert(candidate) {
                    break candidate;
                }
            }
        };
        groups[first] = Some(group);
        groups[second] = Some(group);
    }
    groups
}

fn host_header_for_index(index: usize) -> &'static str {
    match index {
        0 => "fleet-0.invalid",
        1 => "fleet-1.invalid",
        2 => "fleet-2.invalid",
        3 => "fleet-3.invalid",
        _ => FLEET_IDLE_HOST,
    }
}

fn issue_and_write_certificate(
    pki: &FixturePki,
    tenant_id: Uuid,
    device_id: Uuid,
    connected: bool,
    directory: &Path,
) -> Result<CertificateOutput, &'static str> {
    let material = pki
        .issue(tunnel_test_harness::CertificateProfile {
            validity: tunnel_test_harness::Validity::one_hour(),
            ..tunnel_test_harness::CertificateProfile::device(tenant_id, device_id)
        })
        .map_err(|_| CERTIFICATE_ERROR)?;
    let fingerprint = material
        .spki_fingerprint_sha256()
        .map_err(|_| CERTIFICATE_ERROR)?;
    let not_before = chrono_timestamp(material.not_before).ok_or(CERTIFICATE_ERROR)?;
    let expires_at = chrono_timestamp(material.not_after).ok_or(CERTIFICATE_ERROR)?;

    let (certificate, key) = if connected {
        let shard = directory.join(format!("{:02x}", device_id.as_bytes()[0]));
        fs::create_dir_all(&shard).map_err(|_| DIRECTORY_ERROR)?;
        set_mode(&shard, 0o700).map_err(|_| DIRECTORY_ERROR)?;

        let stem = device_id.to_string();
        let certificate = shard.join(format!("{stem}.cert.pem"));
        let key = shard.join(format!("{stem}.key.pem"));
        write_private_file(
            &certificate,
            &[
                material.certificate_pem.as_bytes(),
                pki.device_ca.certificate_pem.as_bytes(),
            ],
        )
        .map_err(|_| DIRECTORY_ERROR)?;
        write_private_file(&key, &[material.private_key_pem.as_bytes()])
            .map_err(|_| DIRECTORY_ERROR)?;
        (Some(certificate), Some(key))
    } else {
        (None, None)
    };

    Ok(CertificateOutput {
        fingerprint,
        not_before,
        expires_at,
        certificate,
        key,
    })
}

fn chrono_timestamp(value: time::OffsetDateTime) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(value.unix_timestamp(), value.nanosecond())
}

fn prepare_private_directory(directory: &Path) -> Result<(), &'static str> {
    fs::create_dir_all(directory).map_err(|_| DIRECTORY_ERROR)?;
    set_mode(directory, 0o700).map_err(|_| DIRECTORY_ERROR)
}

fn write_private_file(path: &Path, parts: &[&[u8]]) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    for part in parts {
        file.write_all(part)?;
    }
    set_mode(path, 0o600)?;
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_groups_make_independent_pair_pattern() {
        let primary = Uuid::new_v4();
        let probe_group = Uuid::new_v4();
        let groups = registration_groups(12, primary, probe_group);

        assert_eq!(groups[0], None);
        assert_eq!(groups[1], Some(probe_group));
        assert_eq!(groups[2], Some(probe_group));
        assert_eq!(groups[3], None);
        assert_eq!(groups[4], None);
        assert_eq!(groups[5], groups[6]);
        assert!(groups[5].is_some_and(|group| group != primary && group != probe_group));
        assert_eq!(groups[7], None);
        assert_eq!(groups[8], None);
        assert_eq!(groups[9], groups[10]);
        assert_ne!(groups[5], groups[9]);
        assert_eq!(groups[11], None);
    }

    #[test]
    fn registration_ids_reserve_the_four_probe_ids() {
        let probes = std::array::from_fn(|_| Uuid::new_v4());
        let ids = registration_device_ids(32, &probes);

        assert_eq!(&ids[..4], &probes);
        assert_eq!(ids.len(), 32);
        assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), ids.len());
    }

    #[test]
    fn host_headers_are_probe_specific_then_idle() {
        assert_eq!(host_header_for_index(0), "fleet-0.invalid");
        assert_eq!(host_header_for_index(3), "fleet-3.invalid");
        assert_eq!(host_header_for_index(4), FLEET_IDLE_HOST);
    }
}
