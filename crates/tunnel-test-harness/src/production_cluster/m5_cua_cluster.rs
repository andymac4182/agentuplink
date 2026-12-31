//! Opt-in M5 CUA fixture over the production M7 relay actors.
//!
//! The device certificate is supplied by the disposable guest after it has
//! generated its private key there. This runner only receives the public leaf
//! certificate, registers its SPKI pin in the synthetic Redis catalog, and
//! starts the real relay cluster with the guest's disposable device CA.

use super::{
    Harness, HarnessError, HarnessOptions, ProductionCluster, Result, RunningHarness,
    STARTUP_TIMEOUT,
};
use chrono::{Duration as ChronoDuration, Utc};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::{sleep, timeout};
use tunnel_catalog::{
    Catalog, CredentialRecord, FixtureDevice, GrantSpec, MembershipRecord, MembershipRole,
    PermissionSet, PrincipalIdentity, ServiceSpec, UserRecord,
};
use tunnel_core::RotationConfig;
use tunnel_relay::{HttpForwardExports, HttpForwardServeConfig, RelaySnapshot};
use uuid::Uuid;

mod lost_answer;
mod owner_loss;

const RUN_TIMEOUT: Duration = Duration::from_secs(600);
const CERTIFICATE_WAIT: Duration = Duration::from_secs(240);
const LEASE_REVOCATION_SIGNAL_TIMEOUT: Duration = Duration::from_secs(5);
const M5_CUA_ROTATION: RotationConfig = RotationConfig {
    // Keep enough time for the first real screenshot/input fixture to finish
    // before asking the same live session to rotate; the second fixture run
    // starts only after the committed replacement is observed.
    interval_seconds: 60,
    handshake_timeout_seconds: 1,
    overlap_seconds: 2,
};
const DEVICE_SERVICE_PROFILE: &str = "computer-v1";

#[derive(Clone)]
struct FixturePaths {
    run_id: String,
    output_dir: PathBuf,
    setup_path: PathBuf,
    ready_path: PathBuf,
    rotation_path: PathBuf,
    final_path: PathBuf,
    lease_revocation_request_path: Option<PathBuf>,
    lease_revocation_signal_path: Option<PathBuf>,
    lost_answer_paths: Option<lost_answer::Paths>,
    owner_loss_paths: Option<owner_loss::Paths>,
    stop_path: PathBuf,
    device_ca_path: PathBuf,
    device_cert_path: PathBuf,
    server_ca_path: PathBuf,
}

/// Run one externally driven, disposable CUA fixture over real production
/// relays. The shell runner controls only a fresh guest and stops this process
/// by creating the configured stop file.
pub async fn run_m5_cua_cluster_fixture() -> Result<()> {
    let paths = FixturePaths::from_env()?;
    paths.validate_empty_outputs()?;
    fs::create_dir_all(&paths.output_dir).map_err(HarnessError::Io)?;

    let mut harness = timeout(
        STARTUP_TIMEOUT,
        Harness::start(HarnessOptions::from_env()?.rotation(M5_CUA_ROTATION)),
    )
    .await
    .map_err(|_| HarnessError::Timeout("M5 cluster harness startup timed out".into()))??;

    let result = run_fixture(&mut harness, &paths).await;
    let shutdown = timeout(STARTUP_TIMEOUT, harness.shutdown())
        .await
        .map_err(|_| HarnessError::Timeout("M5 cluster harness cleanup timed out".into()))?;
    match (result, shutdown) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Err(error)) => Err(HarnessError::Process(format!(
            "M5 cluster fixture passed but harness cleanup failed: {error}"
        ))),
        (Err(error), Err(cleanup)) => Err(HarnessError::Process(format!(
            "{error}; M5 cluster harness cleanup failed: {cleanup}"
        ))),
    }
}

impl FixturePaths {
    fn from_env() -> Result<Self> {
        let get = |name: &'static str| {
            std::env::var(name).map_err(|_| {
                HarnessError::InvalidInput(format!("missing required environment variable {name}"))
            })
        };
        let lease_revocation_enabled = match std::env::var("M5_CUA_CLUSTER_LEASE_REVOCATION")
            .unwrap_or_else(|_| "0".into())
            .as_str()
        {
            "0" => false,
            "1" => true,
            _ => {
                return Err(HarnessError::InvalidInput(
                    "M5_CUA_CLUSTER_LEASE_REVOCATION must be 0 or 1".into(),
                ));
            }
        };
        let lost_answer_enabled = match std::env::var("M5_CUA_CLUSTER_LOST_ANSWER")
            .unwrap_or_else(|_| "0".into())
            .as_str()
        {
            "0" => false,
            "1" => true,
            _ => {
                return Err(HarnessError::InvalidInput(
                    "M5_CUA_CLUSTER_LOST_ANSWER must be 0 or 1".into(),
                ));
            }
        };
        let owner_loss_enabled = match std::env::var("M5_CUA_CLUSTER_OWNER_LOSS").as_deref() {
            Ok("1") => true,
            Ok("0") | Err(std::env::VarError::NotPresent) => false,
            _ => {
                return Err(HarnessError::InvalidInput(
                    "M5_CUA_CLUSTER_OWNER_LOSS must be 0 or 1".into(),
                ));
            }
        };
        if owner_loss_enabled && (lease_revocation_enabled || lost_answer_enabled) {
            return Err(HarnessError::InvalidInput(
                "M5 CUA owner loss requires its own cluster run".into(),
            ));
        }
        if lease_revocation_enabled && lost_answer_enabled {
            return Err(HarnessError::InvalidInput(
                "M5_CUA_CLUSTER_LOST_ANSWER cannot be combined with M5_CUA_CLUSTER_LEASE_REVOCATION"
                    .into(),
            ));
        }
        let run_id = get("M5_CUA_CLUSTER_RUN_ID")?;
        if run_id.len() != 12 || !run_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(HarnessError::InvalidInput(
                "M5_CUA_CLUSTER_RUN_ID must be 12 hexadecimal characters".into(),
            ));
        }
        let output_dir = PathBuf::from(get("M5_CUA_CLUSTER_DIR")?);
        Ok(Self {
            run_id,
            output_dir: output_dir.clone(),
            setup_path: PathBuf::from(get("M5_CUA_CLUSTER_SETUP_PATH")?),
            ready_path: PathBuf::from(get("M5_CUA_CLUSTER_READY_PATH")?),
            rotation_path: PathBuf::from(get("M5_CUA_CLUSTER_ROTATION_PATH")?),
            final_path: PathBuf::from(get("M5_CUA_CLUSTER_FINAL_PATH")?),
            lease_revocation_request_path: lease_revocation_enabled
                .then(|| get("M5_CUA_CLUSTER_LEASE_REVOCATION_REQUEST_PATH"))
                .transpose()?
                .map(PathBuf::from),
            lease_revocation_signal_path: lease_revocation_enabled
                .then(|| get("M5_CUA_CLUSTER_LEASE_REVOCATION_SIGNAL_PATH"))
                .transpose()?
                .map(PathBuf::from),
            lost_answer_paths: lost_answer_enabled
                .then(|| lost_answer::Paths::in_output_dir(&output_dir)),
            owner_loss_paths: owner_loss_enabled.then(|| owner_loss::Paths::new(&output_dir)),
            stop_path: PathBuf::from(get("M5_CUA_CLUSTER_STOP_PATH")?),
            device_ca_path: PathBuf::from(get("M5_CUA_CLUSTER_DEVICE_CA_PATH")?),
            device_cert_path: PathBuf::from(get("M5_CUA_CLUSTER_DEVICE_CERT_PATH")?),
            server_ca_path: PathBuf::from(get("M5_CUA_CLUSTER_SERVER_CA_PATH")?),
        })
    }

    fn validate_empty_outputs(&self) -> Result<()> {
        let mut paths = vec![
            &self.setup_path,
            &self.ready_path,
            &self.rotation_path,
            &self.final_path,
            &self.stop_path,
            &self.server_ca_path,
        ];
        paths.extend(self.lease_revocation_request_path.iter());
        paths.extend(self.lease_revocation_signal_path.iter());
        if let Some(lost_answer_paths) = &self.lost_answer_paths {
            paths.extend(lost_answer_paths.coordination_paths());
        }
        if let Some(owner_loss_paths) = &self.owner_loss_paths {
            paths.extend([
                &owner_loss_paths.before,
                &owner_loss_paths.ready,
                &owner_loss_paths.request,
                &owner_loss_paths.stopped,
            ]);
        }
        for path in paths {
            if path.exists() {
                return Err(HarnessError::InvalidInput(format!(
                    "refusing to reuse an existing M5 cluster fixture path: {}",
                    path.display()
                )));
            }
        }
        Ok(())
    }
}

async fn run_fixture(harness: &mut RunningHarness, paths: &FixturePaths) -> Result<()> {
    let device_ca = fs::read_to_string(&paths.device_ca_path).map_err(HarnessError::Io)?;
    if !device_ca.starts_with("-----BEGIN CERTIFICATE-----") {
        return Err(HarnessError::InvalidInput(
            "M5 cluster device CA file is not a PEM certificate".into(),
        ));
    }
    // This fixture starts with the guest's short-lived CA at the real device
    // mTLS listeners. Existing topology devices are unused by this opt-in
    // fixture; the guest creates and registers a fresh device below.
    harness.pki.device_ca.certificate_pem = device_ca;

    let tenant_id = harness.topology.tenant_a.id;
    let owner_id = harness.topology.owner_a.id;
    let device_id = Uuid::new_v4();
    let service_id = Uuid::new_v4();
    let primary = &harness.topology.consumers_a[0];
    let competitor = &harness.topology.consumers_a[1];
    let ungranted_id = Uuid::new_v4();
    let ungranted_subject = "m5-cua-ungranted";
    let revocation_holder_id = paths
        .lease_revocation_request_path
        .as_ref()
        .map(|_| Uuid::new_v4());
    let revocation_holder_subject = "m5-cua-revocation-holder";
    let catalog = harness.production_catalog()?;
    catalog
        .add_user(
            &UserRecord {
                user_id: ungranted_id,
                display_name: ungranted_subject.into(),
            },
            &PrincipalIdentity {
                issuer: harness.oidc.issuer.clone(),
                subject: ungranted_subject.into(),
                user_id: ungranted_id,
            },
            &MembershipRecord {
                tenant_id,
                user_id: ungranted_id,
                role: MembershipRole::Member,
                active: true,
            },
        )
        .await
        .map_err(|error| {
            HarnessError::Redis(format!("adding ungranted CUA fixture user: {error}"))
        })?;
    if let Some(revocation_holder_id) = revocation_holder_id {
        catalog
            .add_user(
                &UserRecord {
                    user_id: revocation_holder_id,
                    display_name: revocation_holder_subject.into(),
                },
                &PrincipalIdentity {
                    issuer: harness.oidc.issuer.clone(),
                    subject: revocation_holder_subject.into(),
                    user_id: revocation_holder_id,
                },
                &MembershipRecord {
                    tenant_id,
                    user_id: revocation_holder_id,
                    role: MembershipRole::Member,
                    active: true,
                },
            )
            .await
            .map_err(|error| {
                HarnessError::Redis(format!("adding fresh CUA revocation holder: {error}"))
            })?;
    }
    let token_options = |tenant_id| crate::OidcTokenOptions {
        expires_in: Duration::from_secs(900),
        tenant_id: Some(tenant_id),
        ..crate::OidcTokenOptions::http_forward()
    };
    let mut token_paths = [
        ("primary_token_file", primary.name.as_str()),
        ("competitor_token_file", competitor.name.as_str()),
        ("ungranted_token_file", ungranted_subject),
    ]
    .into_iter()
    .map(|(key, subject)| {
        let path = paths.output_dir.join(format!("{subject}.token"));
        let token = harness.oidc.issue_with(subject, token_options(tenant_id))?;
        write_private_new(&path, token.as_bytes())?;
        Ok((key, path))
    })
    .collect::<Result<Vec<_>>>()?;
    if revocation_holder_id.is_some() {
        let path = paths.output_dir.join("m5-cua-revocation-holder.token");
        let token = harness
            .oidc
            .issue_with(revocation_holder_subject, token_options(tenant_id))?;
        write_private_new(&path, token.as_bytes())?;
        token_paths.push(("revocation_holder_token_file", path));
    }

    write_json_new(
        &paths.setup_path,
        &json!({
            "schema": "agentuplink.m5-cua-cluster-setup.v1",
            "run_id": paths.run_id,
            "tenant_id": tenant_id,
            "device_id": device_id,
            "service_id": service_id,
            "owner_user_id": owner_id,
            "primary_subject": primary.name,
            "competitor_subject": competitor.name,
            "ungranted_subject": ungranted_subject,
            "revocation_holder_subject": revocation_holder_id.map(|_| revocation_holder_subject),
            "token_files": token_paths.into_iter().collect::<std::collections::BTreeMap<_, _>>(),
        }),
    )?;
    write_private_new(
        &paths.server_ca_path,
        harness.pki.server_ca.certificate_pem.as_bytes(),
    )?;

    wait_for_guest_certificate(paths).await?;
    let revocation_grant = register_guest_device(
        harness,
        paths,
        tenant_id,
        owner_id,
        device_id,
        service_id,
        revocation_holder_id,
    )
    .await?;
    harness.http_forward = Some(computer_exports()?);

    let mut cluster = ProductionCluster::start(harness).await?;
    let result =
        run_live_cluster(&mut cluster, paths, tenant_id, device_id, revocation_grant).await;
    let cleanup_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let cleanup = cluster.shutdown_until(cleanup_deadline).await;
    match (result, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Err(error)) => Err(HarnessError::Process(format!(
            "M5 cluster evidence collected but relay cleanup failed: {error}"
        ))),
        (Err(error), Err(cleanup)) => Err(HarnessError::Process(format!(
            "{error}; M5 cluster relay cleanup failed: {cleanup}"
        ))),
    }
}

async fn wait_for_guest_certificate(paths: &FixturePaths) -> Result<()> {
    let deadline = tokio::time::Instant::now() + CERTIFICATE_WAIT;
    let mut previous_length = 0;
    let mut stable_samples = 0;
    loop {
        if paths.stop_path.exists() {
            return Err(HarnessError::Process(
                "M5 cluster fixture stopped before guest certificate registration".into(),
            ));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(HarnessError::Timeout(
                "timed out waiting for the disposable guest certificate".into(),
            ));
        }
        if let Ok(metadata) = fs::metadata(&paths.device_cert_path)
            && metadata.len() > 0
        {
            if metadata.len() == previous_length {
                stable_samples += 1;
            } else {
                previous_length = metadata.len();
                stable_samples = 0;
            }
            if stable_samples >= 2 {
                return Ok(());
            }
        }
        sleep(Duration::from_millis(100)).await;
    }
}

/// The exact authority created for this drill. The holder and revision
/// travel together from the catalog write to the one revocation.
struct RevocationGrant {
    tenant_id: Uuid,
    principal_id: Uuid,
    device_id: Uuid,
    service_id: Uuid,
    initial_grant_revision: u64,
}

async fn register_guest_device(
    harness: &RunningHarness,
    paths: &FixturePaths,
    tenant_id: Uuid,
    owner_id: Uuid,
    device_id: Uuid,
    service_id: Uuid,
    revocation_holder_id: Option<Uuid>,
) -> Result<Option<RevocationGrant>> {
    let certificate_pem = fs::read_to_string(&paths.device_cert_path).map_err(HarnessError::Io)?;
    let certificate = pem::parse(certificate_pem)
        .map_err(|error| HarnessError::Pki(format!("parsing guest device certificate: {error}")))?;
    if certificate.tag() != "CERTIFICATE" {
        return Err(HarnessError::Pki(
            "guest device certificate file contains a non-certificate PEM block".into(),
        ));
    }
    let fingerprint = tunnel_transport::spki_sha256_from_der(certificate.contents())
        .map_err(|error| HarnessError::Pki(format!("reading guest device SPKI: {error}")))?
        .to_hex();
    let catalog = harness.production_catalog()?;
    let now = Utc::now();
    catalog
        .add_device(
            &FixtureDevice {
                tenant_id,
                device_id,
                owner_user_id: owner_id,
                display_name: "m5-cua-cluster-disposable".into(),
                active: true,
                last_seen_at: None,
            },
            &CredentialRecord {
                tenant_id,
                device_id,
                credential_id: Uuid::new_v4(),
                spki_fingerprint: fingerprint,
                serial: None,
                not_before: now - ChronoDuration::minutes(5),
                expires_at: now + ChronoDuration::hours(12),
                revoked_at: None,
                active: true,
            },
        )
        .await
        .map_err(|error| HarnessError::Redis(format!("registering guest CUA device: {error}")))?;
    catalog
        .add_service(&ServiceSpec {
            tenant_id,
            device_id,
            service_id,
            service_type: tunnel_relay::HTTP_FORWARD_SERVICE_TYPE.into(),
            display_name: "M5 computer-v1 fixture".into(),
            capabilities: json!({
                "operations": [tunnel_relay::HTTP_FORWARD_OPERATION],
                (tunnel_relay::HTTP_FORWARD_PROFILE_CAPABILITY): DEVICE_SERVICE_PROFILE,
            }),
            version: 1,
            active: true,
        })
        .await
        .map_err(|error| HarnessError::Redis(format!("registering guest CUA service: {error}")))?;

    let mut principal_ids = vec![
        harness.topology.consumers_a[0].id,
        harness.topology.consumers_a[1].id,
    ];
    principal_ids.extend(revocation_holder_id);
    let mut revocation_grant = None;
    for principal_id in principal_ids {
        let grant = catalog
            .upsert_grant(&GrantSpec {
                tenant_id,
                principal_id,
                device_id,
                service_id,
                permissions: PermissionSet {
                    operations: [tunnel_relay::HTTP_FORWARD_OPERATION.to_owned()]
                        .into_iter()
                        .collect(),
                },
                constraints: json!({}),
                expires_at: None,
                active: true,
            })
            .await
            .map_err(|error| HarnessError::Redis(format!("granting guest CUA service: {error}")))?;
        if Some(principal_id) == revocation_holder_id {
            revocation_grant = Some(RevocationGrant {
                tenant_id,
                principal_id,
                device_id,
                service_id,
                initial_grant_revision: grant.revision,
            });
        }
    }
    Ok(revocation_grant)
}

fn computer_exports() -> Result<HttpForwardExports> {
    // Use the shipped relay's routes, header policy and limits. A local copy
    // would let the cluster test succeed under a different HTTP contract.
    HttpForwardServeConfig {
        profiles: vec![DEVICE_SERVICE_PROFILE.to_owned()],
        request_body_bytes: None,
        response_body_bytes: None,
        deadline_seconds: None,
        public_url: None,
        mounts: Vec::new(),
    }
    .exports()
    .map_err(|error| HarnessError::InvalidInput(format!("building computer-v1 exports: {error}")))
}

async fn run_live_cluster(
    cluster: &mut ProductionCluster,
    paths: &FixturePaths,
    tenant_id: Uuid,
    device_id: Uuid,
    revocation_grant: Option<RevocationGrant>,
) -> Result<()> {
    // The first scheduled rotation is 60 seconds after attachment. The
    // bootstrap records expire 60 seconds after signing, before that dial.
    // Keep publishing the same identities at newer membership versions,
    // just as the other long-running production cluster fixtures do.
    cluster.start_membership_resigning().await?;
    let owner_device_addr = cluster
        .relay("relay-a")?
        .running
        .as_ref()
        .ok_or_else(|| HarnessError::Process("relay-a is not running".into()))?
        .device_addr;
    let ingress_consumer_addr = cluster.relay("relay-b")?.consumer_addr()?;
    require_loopback("relay-a device listener", owner_device_addr)?;
    require_loopback("relay-b consumer listener", ingress_consumer_addr)?;

    write_json_new(
        &paths.ready_path,
        &json!({
            "schema": "agentuplink.m5-cua-cluster-ready.v1",
            "run_id": paths.run_id,
            "owner_node": "relay-a",
            "ingress_node": "relay-b",
            "owner_device_addr": owner_device_addr,
            "ingress_consumer_addr": ingress_consumer_addr,
            "server_ca_file": paths.server_ca_path,
        }),
    )?;

    let deadline = tokio::time::Instant::now() + RUN_TIMEOUT;
    let mut owner_identity: Option<(String, u64)> = None;
    let mut generation_before_rotation = None;
    let mut rotation_proof: Option<RotationProof> = None;
    let mut lease_revocation_signal: Option<Value> = None;
    let mut lost_answer = lost_answer::Protocol::default();
    let mut owner_loss_baseline = None;
    let mut pre_rotation_request_ids = BTreeSet::new();
    let mut last_progress = None;
    loop {
        if let Some(failure) = cluster.membership_resign_failure() {
            return Err(HarnessError::Process(format!(
                "M5 CUA cluster membership refresh failed: {failure}"
            )));
        }
        if paths.stop_path.exists() {
            break;
        }
        // Order the consumer's checkpoint before BOTH snapshots. A poll
        // that started earlier cannot certify its own stale baseline.
        let checkpoint = paths
            .lost_answer_paths
            .as_ref()
            .map(|paths_for_run| paths_for_run.requested(&paths.run_id))
            .transpose()?
            .flatten();
        let owner_loss_requested = paths
            .owner_loss_paths
            .as_ref()
            .map(|files| lost_answer::marker(&files.request, &paths.run_id))
            .transpose()?
            .unwrap_or(false);
        if (checkpoint.is_some() || owner_loss_requested) && rotation_proof.is_none() {
            return Err(HarnessError::Process(
                "M5 checkpoint preceded the committed rotation".into(),
            ));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(HarnessError::Timeout(
                "M5 CUA cluster fixture exceeded its 10 minute bound".into(),
            ));
        }

        let owner = cluster
            .catalog
            .current_owner(tenant_id, device_id, Utc::now())
            .await
            .map_err(|error| HarnessError::Redis(format!("reading M5 device owner: {error}")))?;
        let Some(owner) = owner else {
            sleep(Duration::from_millis(100)).await;
            continue;
        };
        if owner.token.node_id != "relay-a" {
            return Err(HarnessError::Process(format!(
                "guest device owner is {}, expected loopback relay-a",
                owner.token.node_id
            )));
        }
        let current_identity = (owner.token.session_id.clone(), owner.token.epoch);
        if let Some(expected_identity) = &owner_identity {
            if expected_identity != &current_identity {
                return Err(HarnessError::Process(
                    "M5 CUA device session or owner epoch changed during the fixture".into(),
                ));
            }
        } else {
            owner_identity = Some(current_identity);
        }

        let owner_snapshot = relay_snapshot(cluster, "relay-a").await?;
        let ingress_snapshot = relay_snapshot(cluster, "relay-b").await?;
        let session = matching_session(
            &owner_snapshot,
            tenant_id,
            device_id,
            &owner.token.session_id,
        )
        .ok_or_else(|| {
            HarnessError::Process(
                "Redis owner token has no matching live owner session snapshot".into(),
            )
        })?;
        if session.epoch != owner.token.epoch {
            return Err(HarnessError::Process(
                "Redis owner epoch differs from the live relay-a session".into(),
            ));
        }

        let correlated = correlated_remote_request_ids(&ingress_snapshot, &owner_snapshot);
        // Changes only. Never copy user data, bearer tokens, request IDs or
        // session IDs to the progress trace.
        let progress = (
            session.active_generation,
            session.rotations_completed,
            session.rotation_started_at_ms.is_some(),
            session.scheduled_rotation_deferred_ms.is_some(),
            ingress_snapshot.http_forward.exchanges.len(),
            owner_snapshot.http_forward.exchanges.len(),
            correlated.len(),
        );
        if last_progress != Some(progress) {
            last_progress = Some(progress);
            let (generation, rotations, rotating, deferred, ingress, owner, matched) = progress;
            eprintln!(
                "m5-cluster-progress generation={generation} rotations={rotations} rotating={rotating} deferred={deferred} ingress={ingress} owner={owner} matched={matched}"
            );
        }
        if rotation_proof.is_none() {
            if session.rotations_completed == 0 {
                generation_before_rotation.get_or_insert(session.active_generation);
                if generation_before_rotation != Some(session.active_generation) {
                    return Err(HarnessError::Process(
                        "owner generation changed before its first committed rotation".into(),
                    ));
                }
                pre_rotation_request_ids.extend(correlated);
            } else if let Some(generation_before_rotation) = generation_before_rotation
                && !pre_rotation_request_ids.is_empty()
                && session.active_generation > generation_before_rotation
            {
                let proof = RotationProof {
                    session_id: owner.token.session_id.clone(),
                    epoch: owner.token.epoch,
                    generation_before_rotation,
                    generation_after_rotation: session.active_generation,
                    rotations_completed: session.rotations_completed,
                };
                write_json_new(
                    &paths.rotation_path,
                    &proof.json(&paths.run_id, &pre_rotation_request_ids),
                )?;
                rotation_proof = Some(proof);
            }
        }
        if lease_revocation_signal.is_none()
            && let (Some(request_path), Some(signal_path), Some(grant), Some(rotation)) = (
                paths.lease_revocation_request_path.as_ref(),
                paths.lease_revocation_signal_path.as_ref(),
                revocation_grant.as_ref(),
                rotation_proof.as_ref(),
            )
            && request_path.exists()
        {
            let signal =
                revoke_cua_lease_grant(cluster, paths, request_path, grant, rotation).await?;
            write_json_new(signal_path, &signal)?;
            lease_revocation_signal = Some(signal);
        }
        if let (Some(files), Some(phase), Some(rotation)) =
            (&paths.lost_answer_paths, checkpoint, &rotation_proof)
        {
            if !rotation.covers(
                &owner.token.session_id,
                owner.token.epoch,
                session.active_generation,
                session.rotations_completed,
            ) {
                return Err(HarnessError::Process(
                    "M5 lost-answer rotation regressed".into(),
                ));
            }
            let pair = lost_answer::Pair::read(&ingress_snapshot, &owner_snapshot)?;
            if let Some(ready) = lost_answer.step(phase, &pre_rotation_request_ids, pair)? {
                files.acknowledge(ready, &paths.run_id)?;
            }
        }
        if let Some(files) = &paths.owner_loss_paths {
            if owner_loss_baseline.is_none()
                && rotation_proof.is_some()
                && lost_answer::marker(&files.before, &paths.run_id)?
                && let Some(baseline) = owner_loss::baseline(&ingress_snapshot, &owner_snapshot)?
            {
                write_json_new(&files.ready, &json!({ "run_id": paths.run_id }))?;
                owner_loss_baseline = Some(baseline);
            }
            if owner_loss_requested {
                let baseline = owner_loss_baseline.as_ref().ok_or_else(|| {
                    HarnessError::Process("M5 owner-loss request preceded the baseline".into())
                })?;
                if let Some(request_id) =
                    owner_loss::held_request(&ingress_snapshot, &owner_snapshot)?
                {
                    return owner_loss::stop_and_observe(
                        cluster,
                        paths,
                        files,
                        owner.token,
                        request_id,
                        baseline,
                    )
                    .await;
                }
            }
        }
        sleep(Duration::from_millis(100)).await;
    }

    if paths.owner_loss_paths.is_some() {
        return Err(HarnessError::Process(
            "M5 cluster stopped before witnessing owner loss".into(),
        ));
    }
    let Some(rotation_proof) = rotation_proof else {
        return Err(HarnessError::Process(if owner_identity.is_some() {
            "M5 fixture stopped without forwarded requests and a committed rotation".into()
        } else {
            "M5 cluster fixture stopped without an authoritative device owner".into()
        }));
    };
    if paths.lease_revocation_request_path.is_some() && lease_revocation_signal.is_none() {
        return Err(HarnessError::Process(
            "M5-C05 fixture stopped before the live lease revocation signal completed".into(),
        ));
    }
    let final_owner = cluster
        .catalog
        .current_owner(tenant_id, device_id, Utc::now())
        .await
        .map_err(|error| HarnessError::Redis(format!("rechecking M5 device owner: {error}")))?
        .ok_or_else(|| HarnessError::Process("M5 device owner disappeared before proof".into()))?;
    let owner_snapshot = relay_snapshot(cluster, "relay-a").await?;
    let ingress_snapshot = relay_snapshot(cluster, "relay-b").await?;
    let session = matching_session(
        &owner_snapshot,
        tenant_id,
        device_id,
        &final_owner.token.session_id,
    )
    .ok_or_else(|| {
        HarnessError::Process("final Redis owner has no owner session snapshot".into())
    })?;
    if final_owner.token.node_id != "relay-a"
        || session.epoch != final_owner.token.epoch
        || !rotation_proof.covers(
            &final_owner.token.session_id,
            final_owner.token.epoch,
            session.active_generation,
            session.rotations_completed,
        )
        || session.candidate_generation.is_some()
    {
        return Err(HarnessError::Process(
            "final authoritative owner or committed rotation proof no longer matches".into(),
        ));
    }
    let correlated = correlated_remote_request_ids(&ingress_snapshot, &owner_snapshot);
    let post_rotation_request_ids = correlated
        .difference(&pre_rotation_request_ids)
        .cloned()
        .collect::<Vec<_>>();
    if post_rotation_request_ids.is_empty() {
        return Err(HarnessError::Process(
            "no post-rotation CUA request has matching ingress and owner evidence".into(),
        ));
    }
    let mut final_proof = json!({
        "schema": "agentuplink.m5-cua-cluster-proof.v1",
        "run_id": paths.run_id,
        "observed_at_ms": unix_time_ms(),
        "owner_node": final_owner.token.node_id,
        "ingress_node": "relay-b",
        "owner_session_id": final_owner.token.session_id,
        "owner_epoch": final_owner.token.epoch,
        "rotations_completed": session.rotations_completed,
        "active_generation": session.active_generation,
        "candidate_generation": session.candidate_generation,
        "generation_before_rotation": rotation_proof.generation_before_rotation,
        "generation_after_rotation": rotation_proof.generation_after_rotation,
        "pre_rotation_request_ids": pre_rotation_request_ids,
        "post_rotation_request_ids": post_rotation_request_ids,
        "matched_request_ids": correlated,
    });
    if paths.lost_answer_paths.is_some() {
        let pair = lost_answer::Pair::read(&ingress_snapshot, &owner_snapshot)?;
        let request_id = lost_answer.finish(pair)?;
        if !post_rotation_request_ids.iter().any(|id| id == request_id)
            || !correlated.contains(request_id)
        {
            return Err(HarnessError::Process(
                "lost-answer request ID is missing from the final correlated post-rotation set"
                    .into(),
            ));
        }
        final_proof["lost_answer_request_id"] = json!(request_id);
    }
    write_json_new(&paths.final_path, &final_proof)?;
    Ok(())
}

async fn revoke_cua_lease_grant(
    cluster: &ProductionCluster,
    paths: &FixturePaths,
    request_path: &Path,
    grant: &RevocationGrant,
    rotation_proof: &RotationProof,
) -> Result<Value> {
    let RevocationGrant {
        tenant_id,
        principal_id,
        device_id,
        service_id,
        initial_grant_revision,
    } = *grant;
    let request: Value = serde_json::from_slice(&fs::read(request_path).map_err(HarnessError::Io)?)
        .map_err(|error| {
            HarnessError::InvalidInput(format!("reading M5-C05 lease request proof: {error}"))
        })?;
    let holder_lease_sha256 = request
        .get("holder_lease_sha256")
        .and_then(Value::as_str)
        .filter(|value| is_sha256(value))
        .ok_or_else(|| HarnessError::InvalidInput("M5-C05 lease hash is invalid".into()))?;
    let target_sha256 = request
        .get("target_sha256")
        .and_then(Value::as_str)
        .filter(|value| is_sha256(value))
        .ok_or_else(|| HarnessError::InvalidInput("M5-C05 target hash is invalid".into()))?;
    if request.get("schema").and_then(Value::as_str)
        != Some("agentuplink.m5-cua-cluster-lease-revocation-request.v1")
        || request.get("run_id").and_then(Value::as_str) != Some(paths.run_id.as_str())
        || request.get("holder_acquired").and_then(Value::as_bool) != Some(true)
        || request
            .get("competitor_refused_before_revoke")
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err(HarnessError::InvalidInput(
            "M5-C05 request does not prove a held lease and authorized competitor refusal".into(),
        ));
    }

    let expected_session_id = rotation_proof.session_id.as_str();
    let expected_epoch = rotation_proof.epoch;
    let owner_before = cluster
        .catalog
        .current_owner(tenant_id, device_id, Utc::now())
        .await
        .map_err(|error| {
            HarnessError::Redis(format!("reading owner before CUA revocation: {error}"))
        })?
        .ok_or_else(|| {
            HarnessError::Process("device owner disappeared before CUA revocation".into())
        })?;
    if owner_before.token.node_id != "relay-a"
        || owner_before.token.session_id != expected_session_id
        || owner_before.token.epoch != expected_epoch
    {
        return Err(HarnessError::Process(
            "device owner changed before CUA lease revocation".into(),
        ));
    }
    let owner_snapshot_before = relay_snapshot(cluster, "relay-a").await?;
    let session_before = matching_session(
        &owner_snapshot_before,
        tenant_id,
        device_id,
        expected_session_id,
    )
    .ok_or_else(|| HarnessError::Process("owner session vanished before CUA revocation".into()))?;
    if !rotation_proof.covers(
        &session_before.session_id,
        session_before.epoch,
        session_before.active_generation,
        session_before.rotations_completed,
    ) {
        return Err(HarnessError::Process(
            "owner or committed data generation is behind the rotation proof before CUA revocation"
                .into(),
        ));
    }
    let generation_before_revocation = session_before.active_generation;
    let sent_before = owner_snapshot_before
        .http_forward
        .principal_sessions_end_sent;
    let failed_before = owner_snapshot_before
        .http_forward
        .principal_sessions_end_failed;
    let unsupported_before = owner_snapshot_before
        .http_forward
        .principal_sessions_end_unsupported;

    let started = tokio::time::Instant::now();
    let grant_revision = cluster
        .catalog
        .revoke_grant(tenant_id, principal_id, device_id, service_id, Utc::now())
        .await
        .map_err(|error| {
            HarnessError::Redis(format!("revoking the fresh CUA holder grant: {error}"))
        })?;
    let expected_grant_revision = initial_grant_revision
        .checked_add(1)
        .ok_or_else(|| HarnessError::InvalidInput("M5-C05 grant revision overflow".into()))?;
    if grant_revision != expected_grant_revision {
        return Err(HarnessError::Process(
            "M5-C05 grant revocation did not advance the fixture grant revision exactly once"
                .into(),
        ));
    }
    let deadline = started + LEASE_REVOCATION_SIGNAL_TIMEOUT;
    let (owner_snapshot_after, owner_session_id_after, owner_epoch_after) = loop {
        if paths.stop_path.exists() {
            return Err(HarnessError::Process(
                "M5 fixture stopped while waiting for PRINCIPAL_SESSIONS_END".into(),
            ));
        }
        let owner_after = cluster
            .catalog
            .current_owner(tenant_id, device_id, Utc::now())
            .await
            .map_err(|error| {
                HarnessError::Redis(format!("rechecking owner during CUA revocation: {error}"))
            })?
            .ok_or_else(|| {
                HarnessError::Process("device owner disappeared during CUA revocation".into())
            })?;
        if owner_after.token.node_id != "relay-a"
            || owner_after.token.session_id != expected_session_id
            || owner_after.token.epoch != expected_epoch
        {
            return Err(HarnessError::Process(
                "device owner changed while waiting for CUA principal end".into(),
            ));
        }
        let snapshot = relay_snapshot(cluster, "relay-a").await?;
        let session = matching_session(&snapshot, tenant_id, device_id, expected_session_id)
            .ok_or_else(|| {
                HarnessError::Process("owner session disappeared during CUA revocation".into())
            })?;
        if session.epoch != expected_epoch
            || session.active_generation < generation_before_revocation
        {
            return Err(HarnessError::Process(
                "owner or committed data generation moved backwards while waiting for CUA principal end".into(),
            ));
        }
        if snapshot.http_forward.principal_sessions_end_failed != failed_before
            || snapshot.http_forward.principal_sessions_end_unsupported != unsupported_before
        {
            return Err(HarnessError::Process(
                "CUA principal end was refused or unsupported by the device control path".into(),
            ));
        }
        let sent_after = snapshot.http_forward.principal_sessions_end_sent;
        if sent_after == sent_before.saturating_add(1) {
            if tokio::time::Instant::now() > deadline {
                return Err(HarnessError::Timeout(
                    "PRINCIPAL_SESSIONS_END missed its five-second revocation bound".into(),
                ));
            }
            break (
                snapshot,
                owner_after.token.session_id.clone(),
                owner_after.token.epoch,
            );
        }
        if sent_after != sent_before {
            return Err(HarnessError::Process(
                "more than one principal-end control was sent for the CUA revocation".into(),
            ));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(HarnessError::Timeout(
                "PRINCIPAL_SESSIONS_END was not sent within five seconds of CUA grant revocation"
                    .into(),
            ));
        }
        sleep(Duration::from_millis(25)).await;
    };
    let session_after = matching_session(
        &owner_snapshot_after,
        tenant_id,
        device_id,
        expected_session_id,
    )
    .ok_or_else(|| {
        HarnessError::Process("owner session disappeared after CUA revocation".into())
    })?;
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(json!({
        "schema": "agentuplink.m5-cua-cluster-lease-revocation-signal.v1",
        "run_id": paths.run_id,
        "observed_at_ms": unix_time_ms(),
        "catalog_operation": "tenant_scoped_revoke_grant",
        "tenant_id": tenant_id,
        "principal_id": principal_id,
        "device_id": device_id,
        "service_id": service_id,
        "grant_revision_before": initial_grant_revision,
        "grant_revision": grant_revision,
        "control_message": "PRINCIPAL_SESSIONS_END",
        "control_reason": "AUTHORIZATION_REVOKED",
        "control_owner_node": "relay-a",
        "owner_session_id": expected_session_id,
        "owner_session_id_before": expected_session_id,
        "owner_session_id_after": owner_session_id_after,
        "owner_epoch": expected_epoch,
        "owner_epoch_before": expected_epoch,
        "owner_epoch_after": owner_epoch_after,
        "active_generation_before": generation_before_revocation,
        "active_generation_after": session_after.active_generation,
        "control_sent_before": sent_before,
        "control_sent_after": owner_snapshot_after.http_forward.principal_sessions_end_sent,
        "control_sent_delta": owner_snapshot_after.http_forward.principal_sessions_end_sent.saturating_sub(sent_before),
        "control_failed_delta": owner_snapshot_after.http_forward.principal_sessions_end_failed.saturating_sub(failed_before),
        "control_unsupported_delta": owner_snapshot_after.http_forward.principal_sessions_end_unsupported.saturating_sub(unsupported_before),
        "elapsed_ms": elapsed_ms,
        "holder_lease_sha256": holder_lease_sha256,
        "target_sha256": target_sha256,
        "holder_acquired": true,
        "competitor_refused_before_revoke": true,
    }))
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Keep the observed session and generation typed while the fixture is
/// running. Only the external controller needs the JSON representation.
struct RotationProof {
    session_id: String,
    epoch: u64,
    generation_before_rotation: u64,
    generation_after_rotation: u64,
    rotations_completed: u64,
}

impl RotationProof {
    fn covers(&self, session_id: &str, epoch: u64, generation: u64, rotations: u64) -> bool {
        self.session_id == session_id
            && self.epoch == epoch
            && generation >= self.generation_after_rotation
            && rotations >= self.rotations_completed
    }

    fn json(&self, run_id: &str, request_ids: &BTreeSet<String>) -> Value {
        json!({
            "schema": "agentuplink.m5-cua-cluster-rotation.v1",
            "run_id": run_id,
            "observed_at_ms": unix_time_ms(),
            "owner_node": "relay-a",
            "ingress_node": "relay-b",
            "owner_session_id": self.session_id,
            "owner_epoch": self.epoch,
            "generation_before_rotation": self.generation_before_rotation,
            "generation_after_rotation": self.generation_after_rotation,
            "rotations_completed": self.rotations_completed,
            "matched_request_ids": request_ids,
        })
    }
}

async fn relay_snapshot(cluster: &ProductionCluster, node_id: &str) -> Result<RelaySnapshot> {
    cluster
        .relay(node_id)?
        .running
        .as_ref()
        .ok_or_else(|| HarnessError::Process(format!("{node_id} is not running")))?
        .snapshot()
        .await
        .map_err(|error| HarnessError::Process(format!("sampling {node_id} snapshot: {error}")))
}

fn matching_session<'a>(
    snapshot: &'a RelaySnapshot,
    tenant_id: Uuid,
    device_id: Uuid,
    session_id: &str,
) -> Option<&'a tunnel_relay::RelaySessionSnapshot> {
    snapshot.sessions.iter().find(|session| {
        session.tenant_id == tenant_id.to_string()
            && session.device_id == device_id.to_string()
            && session.session_id == session_id
    })
}

fn correlated_remote_request_ids(
    ingress: &RelaySnapshot,
    owner: &RelaySnapshot,
) -> BTreeSet<String> {
    let ingress_ids = ingress
        .http_forward
        .exchanges
        .iter()
        .filter(|record| {
            record.role == "ingress_remote"
                && record.request_outcome == "complete"
                && record.response_outcome == "complete"
        })
        .filter_map(|record| record.request_id.clone())
        .collect::<BTreeSet<_>>();
    owner
        .http_forward
        .exchanges
        .iter()
        .filter(|record| {
            record.role == "owner_peer"
                && record.request_outcome == "complete"
                && record.response_outcome == "complete"
        })
        .filter_map(|record| record.request_id.clone())
        .filter(|request_id| ingress_ids.contains(request_id))
        .collect()
}

fn require_loopback(label: &str, address: SocketAddr) -> Result<()> {
    if !address.ip().is_loopback() {
        return Err(HarnessError::Process(format!(
            "{label} bound non-loopback address {address}"
        )));
    }
    Ok(())
}

fn write_json_new(path: &Path, value: &Value) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|error| HarnessError::InvalidInput(format!("serializing M5 proof: {error}")))?;
    write_private_new(path, &bytes)
}

fn write_private_new(path: &Path, bytes: &[u8]) -> Result<()> {
    if path.exists() {
        return Err(HarnessError::InvalidInput(format!(
            "refusing to overwrite M5 fixture output: {}",
            path.display()
        )));
    }
    let file_name = path.file_name().ok_or_else(|| {
        HarnessError::InvalidInput("M5 fixture output path has no file name".into())
    })?;
    let temporary_path = path.with_file_name(format!(
        ".{}.{}.tmp",
        file_name.to_string_lossy(),
        Uuid::new_v4()
    ));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temporary_path)
        .map_err(HarnessError::Io)?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&temporary_path);
        return Err(HarnessError::Io(error));
    }
    drop(file);
    if let Err(error) = fs::hard_link(&temporary_path, path) {
        let _ = fs::remove_file(&temporary_path);
        return Err(HarnessError::Io(error));
    }
    fs::remove_file(&temporary_path).map_err(HarnessError::Io)?;
    Ok(())
}

fn unix_time_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_proof_rejects_owner_changes_and_regression_even_after_another_rotation() {
        let proof = RotationProof {
            session_id: "fixture-session".into(),
            epoch: 7,
            generation_before_rotation: 1,
            generation_after_rotation: 4,
            rotations_completed: 2,
        };
        assert!(proof.covers("fixture-session", 7, 4, 2));
        assert!(proof.covers("fixture-session", 7, 5, 3));
        assert!(!proof.covers("other", 7, 4, 2));
        assert!(!proof.covers("fixture-session", 8, 4, 2));
        assert!(!proof.covers("fixture-session", 7, 3, 2));
        assert!(!proof.covers("fixture-session", 7, 4, 1));
        let report = proof.json("trial", &BTreeSet::from(["request".to_owned()]));
        assert_eq!(report["owner_session_id"], "fixture-session");
        assert_eq!(report["owner_epoch"], 7);
        assert_eq!(report["generation_before_rotation"], 1);
        assert_eq!(report["generation_after_rotation"], 4);
        assert_eq!(report["rotations_completed"], 2);
        assert_eq!(report["matched_request_ids"], json!(["request"]));
    }
}
