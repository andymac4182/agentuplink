//! Real M4-80 filesystem admission races over a private HTTP/3 peer hop.
//!
//! The fixture deliberately holds a remote 9P request after the owner has
//! accepted the private admission and before the public WebSocket receives
//! `101`.  While that request is held, it replaces the owner once and moves
//! the grant revision once.  A successful run therefore proves the two
//! decisions are made at the final public boundary, rather than trusting the
//! route or grant snapshot captured by the first admission.
//!
//! All bytes served by the connector are synthetic.  Evidence contains only
//! statuses, closed error codes, and bounded counters; it never carries file
//! names, paths, credentials or payloads.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use tempfile::TempDir;
use tokio::time::{Instant, sleep, timeout};
use tunnel_exit_node::{
    ConnectOptions, FsExportSettings, LocalExport, LocalExportKind, http_forward::HttpHandlers,
};
use tunnel_fs_ninep::{Message, flags::O_RDONLY};
use tunnel_relay::{ConsumerUpgradeBarrier, PeerAdmissionBarrier, PeerAdmissionScope};
use uuid::Uuid;

use super::fs_wire as wire;
use super::{ProductionCluster, RunningHarness, STARTUP_TIMEOUT};
use crate::acceptance::helpers::{DeviceProfile, write_device_profile};
use crate::oidc::OidcTokenOptions;
use crate::{Harness, HarnessError, HarnessOptions, Result};
use wire::{NinepClient, Target, UpgradeFailure, unexpected};

const INGRESS_NODE: &str = "relay-c";
const INITIAL_OWNER_NODE: &str = "relay-a";
const SUCCESSOR_OWNER_NODE: &str = "relay-b";
const SUBPROTOCOL: &str = tunnel_fs_core::TRANSPORT_SUBPROTOCOL;
const OFFERED_MSIZE: u32 = tunnel_fs_ninep::MAX_MESSAGE_BYTES;
const READ_COUNT: u32 = OFFERED_MSIZE - tunnel_fs_ninep::COUNTED_REPLY_OVERHEAD;
const PHASE_TIMEOUT: Duration = Duration::from_secs(45);
const SCENARIO_TIMEOUT: Duration = Duration::from_secs(240);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(30);
const PROBE_NAME: &str = "probe.bin";
const PROBE_BYTES: usize = 4096;

const BACKEND_UNAVAILABLE: &str = "BACKEND_UNAVAILABLE";
const CAPABILITIES_CHANGED: &str = "CAPABILITIES_CHANGED";
const ACCESS_DENIED: &str = "ACCESS_DENIED";
const EXPORT_NOT_FOUND: &str = "EXPORT_NOT_FOUND";

/// Payload-free evidence for the M4-80 private-peer admission race.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FsPeerAdmissionEvidence {
    pub relay_count: usize,
    pub owner_node: String,
    pub successor_owner_node: String,
    pub peer_admission_hit: bool,
    pub peer_scope_matches: bool,
    pub upgrade_barrier_hit: bool,
    pub owner_superseded: bool,
    pub pressure_refused: bool,
    pub other_tenant_read_during_pressure: bool,
    pub other_tenant_read_after_handoff: bool,
    pub active_session_close: Option<u16>,
    pub owner_refusal_status: u16,
    pub owner_refusal_code: String,
    pub owner_refusal_no_101: bool,
    pub owner_refusal_dispatch_delta: u64,
    pub fresh_owner_recovered: bool,
    pub owner_recovery_read_matches: bool,
    pub grant_changed: bool,
    pub grant_refusal_status: u16,
    pub grant_refusal_code: String,
    pub grant_refusal_no_101: bool,
    pub grant_refusal_dispatch_delta: u64,
    pub grant_recovery_read_matches: bool,
    pub blocked_reader_refused: bool,
    pub blocked_reader_status: u16,
    pub blocked_reader_code: String,
    pub cleanup_joined: bool,
}

/// Validate the closed contract produced by [`verify`].
pub fn validate_fs_peer_admission_evidence(evidence: &FsPeerAdmissionEvidence) -> Result<()> {
    let required = [
        ("three relays", evidence.relay_count == 3),
        ("peer admission barrier hit", evidence.peer_admission_hit),
        ("peer admission scope matched", evidence.peer_scope_matches),
        ("upgrade barrier hit", evidence.upgrade_barrier_hit),
        ("owner was superseded", evidence.owner_superseded),
        ("admission pressure refused", evidence.pressure_refused),
        (
            "independent tenant read while ingress was full",
            evidence.other_tenant_read_during_pressure,
        ),
        (
            "independent tenant read after owner and grant changes",
            evidence.other_tenant_read_after_handoff,
        ),
        (
            // The connector stopped cleanly. DEVICE_OFFLINE must survive
            // the peer hop instead of becoming a generic transport failure.
            "connector stop closed the active session with DEVICE_OFFLINE",
            evidence.active_session_close == Some(1012),
        ),
        (
            "owner refusal did not upgrade",
            evidence.owner_refusal_no_101,
        ),
        ("fresh owner recovered", evidence.fresh_owner_recovered),
        (
            "owner recovery served a read",
            evidence.owner_recovery_read_matches,
        ),
        ("grant revision changed", evidence.grant_changed),
        (
            "grant refusal did not upgrade",
            evidence.grant_refusal_no_101,
        ),
        (
            "grant recovery served a read",
            evidence.grant_recovery_read_matches,
        ),
        ("blocked reader refused", evidence.blocked_reader_refused),
        ("cleanup joined", evidence.cleanup_joined),
    ];
    if let Some((label, false)) = required.into_iter().find(|(_, passed)| !passed) {
        return Err(HarnessError::Process(format!(
            "M4-80 filesystem peer-admission gate was false: {label}"
        )));
    }
    if evidence.owner_refusal_status != 503 || evidence.owner_refusal_code != BACKEND_UNAVAILABLE {
        return Err(HarnessError::Process(format!(
            "M4-80 superseded-owner refusal was {} {}",
            evidence.owner_refusal_status, evidence.owner_refusal_code
        )));
    }
    if evidence.grant_refusal_status != 409 || evidence.grant_refusal_code != CAPABILITIES_CHANGED {
        return Err(HarnessError::Process(format!(
            "M4-80 changed-grant refusal was {} {}",
            evidence.grant_refusal_status, evidence.grant_refusal_code
        )));
    }
    if evidence.owner_refusal_dispatch_delta != 0 {
        return Err(HarnessError::Process(format!(
            "M4-80 superseded-owner request dispatched {} application records",
            evidence.owner_refusal_dispatch_delta
        )));
    }
    if evidence.grant_refusal_dispatch_delta != 0 {
        return Err(HarnessError::Process(format!(
            "M4-80 changed-grant request dispatched {} application records",
            evidence.grant_refusal_dispatch_delta
        )));
    }
    if ![403, 404].contains(&evidence.blocked_reader_status)
        || ![ACCESS_DENIED, EXPORT_NOT_FOUND].contains(&evidence.blocked_reader_code.as_str())
    {
        return Err(HarnessError::Process(format!(
            "M4-80 blocked reader escaped with {} {}",
            evidence.blocked_reader_status, evidence.blocked_reader_code
        )));
    }
    Ok(())
}

/// Run the bounded, real-relay admission race.
pub async fn verify() -> Result<FsPeerAdmissionEvidence> {
    let options = HarnessOptions::from_env()?.fs_services(true);
    let mut harness = timeout(STARTUP_TIMEOUT, Harness::start(options))
        .await
        .map_err(|_| {
            HarnessError::Timeout("M4-80 filesystem harness startup timed out".into())
        })??;

    let peer_barrier = Arc::new(PeerAdmissionBarrier::default());
    let upgrade_barriers: BTreeMap<String, Arc<ConsumerUpgradeBarrier>> =
        ["relay-a", "relay-b", "relay-c"]
            .into_iter()
            .map(|node| (node.to_owned(), Arc::new(ConsumerUpgradeBarrier::default())))
            .collect();
    let run_upgrade_barriers = upgrade_barriers
        .iter()
        .map(|(node, barrier)| (node.clone(), Arc::clone(barrier)))
        .collect();

    let mut cluster = match ProductionCluster::start_with_peer_and_upgrade_barriers(
        &mut harness,
        SUCCESSOR_OWNER_NODE,
        Arc::clone(&peer_barrier),
        upgrade_barriers,
        2,
    )
    .await
    {
        Ok(cluster) => cluster,
        Err(error) => {
            let _ = harness.shutdown().await;
            return Err(error);
        }
    };

    let scenario = timeout(
        SCENARIO_TIMEOUT,
        run(&mut cluster, &harness, &peer_barrier, &run_upgrade_barriers),
    )
    .await
    .map_err(|_| HarnessError::Timeout("M4-80 filesystem peer-admission race timed out".into()));

    let cluster_cleanup = cluster.shutdown().await;
    let harness_cleanup = harness.shutdown().await;
    let mut evidence = match scenario {
        Ok(Ok(evidence)) => evidence,
        Ok(Err(error)) => return Err(with_cleanup(error, cluster_cleanup, harness_cleanup)),
        Err(error) => return Err(with_cleanup(error, cluster_cleanup, harness_cleanup)),
    };
    if let Err(error) = cluster_cleanup {
        return Err(with_cleanup(error, Ok(()), harness_cleanup));
    }
    if let Err(error) = harness_cleanup {
        return Err(with_cleanup(error, Ok(()), Ok(())));
    }
    evidence.cleanup_joined = true;
    validate_fs_peer_admission_evidence(&evidence)?;
    Ok(evidence)
}

fn with_cleanup(primary: HarnessError, cluster: Result<()>, harness: Result<()>) -> HarnessError {
    let mut text = primary.to_string();
    if let Err(error) = cluster {
        text.push_str(&format!("; relay cleanup: {error}"));
    }
    if let Err(error) = harness {
        text.push_str(&format!("; catalog cleanup: {error}"));
    }
    HarnessError::Process(text)
}

struct Connector {
    handle: tunnel_exit_node::ConnectionHandle,
    _profile: DeviceProfile,
    _profile_dir: TempDir,
}

impl Connector {
    async fn stop(self) -> Result<()> {
        timeout(CLEANUP_TIMEOUT, self.handle.stop())
            .await
            .map_err(|_| HarnessError::Timeout("M4-80 connector stop timed out".into()))?
            .map_err(|error| HarnessError::Process(format!("M4-80 connector stop: {error}")))
    }
}

struct ReleaseBarriers {
    peer: Option<Arc<PeerAdmissionBarrier>>,
    upgrade: Option<Arc<ConsumerUpgradeBarrier>>,
}

impl Drop for ReleaseBarriers {
    fn drop(&mut self) {
        if let Some(barrier) = self.peer.as_ref() {
            barrier.release();
        }
        if let Some(barrier) = self.upgrade.as_ref() {
            barrier.release();
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn run(
    cluster: &mut ProductionCluster,
    harness: &RunningHarness,
    peer_barrier: &Arc<PeerAdmissionBarrier>,
    upgrade_barriers: &BTreeMap<String, Arc<ConsumerUpgradeBarrier>>,
) -> Result<FsPeerAdmissionEvidence> {
    cluster.wait_for_peer_readiness(STARTUP_TIMEOUT).await?;
    let device =
        harness.topology.devices_a.first().ok_or_else(|| {
            HarnessError::InvalidInput("M4-80 filesystem device is missing".into())
        })?;
    let echo_service = *harness
        .topology
        .service_ids
        .get(&device.id)
        .ok_or_else(|| HarnessError::InvalidInput("M4-80 echo service is missing".into()))?;
    let fs_service = harness
        .fs_service("read-list")
        .ok_or_else(|| HarnessError::InvalidInput("M4-80 read-list export is missing".into()))?;
    let root = tempfile::tempdir().map_err(HarnessError::Io)?;
    let bytes = synthetic_bytes(PROBE_BYTES);
    crate::c11_capture::record_payload_sentinel(&bytes)?;
    std::fs::write(root.path().join(PROBE_NAME), &bytes).map_err(HarnessError::Io)?;

    let initial_addr = device_addr(cluster, INITIAL_OWNER_NODE)?;
    let first = start_connector(
        harness,
        device,
        echo_service,
        fs_service.service_id,
        fs_service.operations,
        root.path(),
        initial_addr,
    )
    .await?;
    wait_for_owner(cluster, device.tenant_id, device.id, INITIAL_OWNER_NODE).await?;

    let token = harness.oidc.issue_with(
        &harness.topology.consumers_a[0].name,
        OidcTokenOptions {
            scope: Some("echo:invoke fs:connect".to_owned()),
            ..OidcTokenOptions::default()
        },
    )?;
    let ca = harness.pki.server_ca.certificate_der.clone();
    let ingress_c = cluster.relay(INGRESS_NODE)?.consumer_addr()?;
    let ingress_a = cluster.relay("relay-a")?.consumer_addr()?;
    let target_c = Target {
        consumer_addr: ingress_c,
        device_id: device.id,
        service: fs_service.service_id.to_string(),
    };
    // Keep a live session on a second ingress across the handoff.
    let target_b = Target {
        consumer_addr: cluster.relay(SUCCESSOR_OWNER_NODE)?.consumer_addr()?,
        device_id: device.id,
        service: fs_service.service_id.to_string(),
    };
    let owner = wait_for_owner(cluster, device.tenant_id, device.id, INITIAL_OWNER_NODE).await?;
    let expected_scope = PeerAdmissionScope::for_owner(&owner.token, fs_service.service_id);
    if !peer_barrier.arm(expected_scope.clone()) {
        return Err(HarnessError::Process(
            "M4-80 peer admission barrier could not arm".into(),
        ));
    }
    // The scope barrier deliberately rejects a second hit even after its
    // release. Observe the original live stream on B and leave C available
    // for a real follow-up admission after the upgrade race.
    let _release_peer = ReleaseBarriers {
        peer: Some(Arc::clone(peer_barrier)),
        upgrade: None,
    };
    let mut baseline_read = Box::pin(read_probe(&target_b, &ca, &token, "initial"));
    tokio::select! {
        _ = &mut baseline_read => return Err(HarnessError::Process("M4-80 read completed before peer admission".into())),
        reached = timeout(PHASE_TIMEOUT, peer_barrier.wait_reached()) => {
            reached.map_err(|_| HarnessError::Timeout("M4-80 peer admission barrier was not reached".into()))?;
        }
    }
    let peer_admission_hit = peer_barrier.hit_count() == 1;
    let peer_scope_matches = peer_barrier.observed_scope() == Some(expected_scope);
    peer_barrier.release();
    let (mut active, baseline) = baseline_read.await?;
    if baseline != bytes {
        return Err(HarnessError::Process(
            "M4-80 baseline remote 9P read differed from synthetic fixture".into(),
        ));
    }

    // Give tenant B the same service UUID on its own device, with distinct
    // contents. Keep its session on the same ingress/owner pair as the held
    // upgrade. The two streams together consume every global admission slot.
    let other_device = harness
        .topology
        .devices_b
        .iter()
        .find(|other| other.id != device.id)
        .ok_or_else(|| HarnessError::InvalidInput("M4-80 missing independent device".into()))?;
    let other_principal = &harness.topology.consumers_b[0];
    let other_token = harness.oidc.issue_with(
        &other_principal.name,
        OidcTokenOptions {
            scope: Some("echo:invoke fs:connect".to_owned()),
            ..OidcTokenOptions::default()
        },
    )?;
    let catalog = harness.production_catalog()?;
    let mut service = catalog
        .read_service(device.tenant_id, device.id, fs_service.service_id)
        .await
        .map_err(|error| HarnessError::Redis(format!("M4-80 service lookup: {error}")))?
        .ok_or_else(|| HarnessError::Process("M4-80 missing filesystem service".into()))?;
    service.tenant_id = other_device.tenant_id;
    service.device_id = other_device.id;
    catalog
        .add_service(&service)
        .await
        .map_err(|error| HarnessError::Redis(format!("M4-80 independent service: {error}")))?;
    cluster
        .catalog
        .upsert_grant(&tunnel_catalog::GrantSpec {
            tenant_id: other_principal.tenant_id,
            principal_id: other_principal.id,
            device_id: other_device.id,
            service_id: fs_service.service_id,
            permissions: tunnel_catalog::PermissionSet {
                operations: fs_service
                    .operations
                    .iter()
                    .map(|op| (*op).to_owned())
                    .collect(),
            },
            constraints: serde_json::json!({}),
            expires_at: None,
            active: true,
        })
        .await
        .map_err(|error| HarnessError::Redis(format!("M4-80 independent grant: {error}")))?;
    let other_root = tempfile::tempdir().map_err(HarnessError::Io)?;
    let other_bytes: Vec<u8> = bytes.iter().map(|byte| !byte).collect();
    crate::c11_capture::record_payload_sentinel(&other_bytes)?;
    std::fs::write(other_root.path().join(PROBE_NAME), &other_bytes).map_err(HarnessError::Io)?;
    let other = start_connector(
        harness,
        other_device,
        harness.topology.service_ids[&other_device.id],
        fs_service.service_id,
        fs_service.operations,
        other_root.path(),
        initial_addr,
    )
    .await?;
    wait_for_owner(
        cluster,
        other_device.tenant_id,
        other_device.id,
        INITIAL_OWNER_NODE,
    )
    .await?;
    let other_target = Target {
        consumer_addr: ingress_c,
        device_id: other_device.id,
        service: fs_service.service_id.to_string(),
    };
    let (mut other_live, independent) =
        read_probe(&other_target, &ca, &other_token, "other tenant").await?;
    if independent != other_bytes {
        return Err(HarnessError::Process(
            "M4-80 incorrect independent tenant content".into(),
        ));
    }

    let upgrade_c = upgrade_barriers
        .get(INGRESS_NODE)
        .ok_or_else(|| HarnessError::Process("M4-80 relay-c upgrade barrier missing".into()))?;
    if !upgrade_c.arm() {
        return Err(HarnessError::Process(
            "M4-80 relay-c upgrade barrier could not arm".into(),
        ));
    }
    let _release = ReleaseBarriers {
        peer: None,
        upgrade: Some(Arc::clone(upgrade_c)),
    };
    let mut held = Box::pin(NinepClient::connect(
        &target_c,
        &ca,
        &token,
        Some(SUBPROTOCOL),
    ));
    tokio::select! {
        result = &mut held => return Err(early_upgrade("private admission", result).await),
        reached = timeout(PHASE_TIMEOUT, upgrade_c.wait_reached()) => {
            reached.map_err(|_| HarnessError::Timeout("M4-80 relay-c upgrade barrier was not reached".into()))?;
        }
    }
    let upgrade_barrier_hit = upgrade_c.hit_count() == 1 && upgrade_c.is_held();
    if !upgrade_barrier_hit {
        return Err(HarnessError::Process(
            "M4-80 public upgrade barrier did not hold after private admission".into(),
        ));
    }

    let pressure_refused =
        match NinepClient::connect(&target_c, &ca, &token, Some(SUBPROTOCOL)).await {
            Ok(client) => {
                client.close().await;
                false
            }
            Err(failure) => {
                let (status, code, _) = refusal_status(failure)?;
                status == 429 && code == "RESOURCE_EXHAUSTED"
            }
        };
    let other_tenant_read_during_pressure =
        read_attached(&mut other_live).await? == other_bytes && upgrade_c.is_held();
    let before_owner_dispatch = total_dispatch(cluster).await?;
    first.stop().await?;
    let active_session_close = match active.recv_event().await? {
        wire::Event::Close(code) => code,
        wire::Event::Ended => None,
        wire::Event::Frame(_) => {
            return Err(HarnessError::Process(
                "M4-80 unexpected 9P reply after losing the owner".into(),
            ));
        }
    };
    cluster
        .wait_for_owner_clear(device.tenant_id, device.id, PHASE_TIMEOUT)
        .await?;
    let successor_addr = device_addr(cluster, SUCCESSOR_OWNER_NODE)?;
    let successor = start_connector(
        harness,
        device,
        echo_service,
        fs_service.service_id,
        fs_service.operations,
        root.path(),
        successor_addr,
    )
    .await?;
    let successor_owner =
        wait_for_owner(cluster, device.tenant_id, device.id, SUCCESSOR_OWNER_NODE).await?;
    if successor_owner.token == owner.token {
        return Err(HarnessError::Process(
            "M4-80 successor owner reused the predecessor fencing token".into(),
        ));
    }
    upgrade_c.release();
    let owner_refusal = timeout(PHASE_TIMEOUT, &mut held)
        .await
        .map_err(|_| HarnessError::Timeout("M4-80 superseded-owner response timed out".into()))?;
    let (owner_status, owner_code, owner_no_101) = match owner_refusal {
        Ok(client) => {
            client.close().await;
            return Err(HarnessError::Process(
                "M4-80 superseded owner received a public 101".into(),
            ));
        }
        Err(failure) => refusal_status(failure)?,
    };
    let owner_dispatch_delta = total_dispatch(cluster)
        .await?
        .saturating_sub(before_owner_dispatch);
    let (recovered, owner_recovery) = read_probe(&target_c, &ca, &token, "successor").await?;
    recovered.close().await;
    let owner_recovery_read_matches = owner_recovery == bytes;

    let upgrade_a = upgrade_barriers
        .get("relay-a")
        .ok_or_else(|| HarnessError::Process("M4-80 relay-a upgrade barrier missing".into()))?;
    if !upgrade_a.arm() {
        return Err(HarnessError::Process(
            "M4-80 relay-a upgrade barrier could not arm".into(),
        ));
    }
    let _release_grant = ReleaseBarriers {
        peer: None,
        upgrade: Some(Arc::clone(upgrade_a)),
    };
    let target_a = Target {
        consumer_addr: ingress_a,
        device_id: device.id,
        service: fs_service.service_id.to_string(),
    };
    let mut held_grant = Box::pin(NinepClient::connect(
        &target_a,
        &ca,
        &token,
        Some(SUBPROTOCOL),
    ));
    tokio::select! {
        result = &mut held_grant => return Err(early_upgrade("grant private admission", result).await),
        reached = timeout(PHASE_TIMEOUT, upgrade_a.wait_reached()) => {
            reached.map_err(|_| HarnessError::Timeout("M4-80 grant upgrade barrier was not reached".into()))?;
        }
    }
    if upgrade_a.hit_count() != 1 || !upgrade_a.is_held() {
        return Err(HarnessError::Process(
            "M4-80 grant race did not hold before public 101".into(),
        ));
    }
    let before_grant_dispatch = total_dispatch(cluster).await?;
    let principal =
        harness.topology.consumers_a.first().ok_or_else(|| {
            HarnessError::InvalidInput("M4-80 consumer principal is missing".into())
        })?;
    let grant_before = cluster
        .catalog
        .authorize(
            &tunnel_catalog::AuthenticatedConsumer {
                tenant_id: principal.tenant_id,
                principal_id: principal.id,
            },
            device.id,
            fs_service.service_id,
            Utc::now(),
            Utc::now(),
        )
        .await
        .map_err(|error| HarnessError::Redis(format!("M4-80 grant lookup: {error}")))?
        .ok_or_else(|| HarnessError::Process("M4-80 seeded grant was missing".into()))?;
    let grant_after = cluster
        .catalog
        .upsert_grant(&tunnel_catalog::GrantSpec {
            tenant_id: principal.tenant_id,
            principal_id: principal.id,
            device_id: device.id,
            service_id: fs_service.service_id,
            permissions: tunnel_catalog::PermissionSet {
                operations: fs_service
                    .operations
                    .iter()
                    .map(|operation| (*operation).to_owned())
                    .collect(),
            },
            constraints: serde_json::Value::Object(serde_json::Map::new()),
            expires_at: None,
            active: true,
        })
        .await
        .map_err(|error| HarnessError::Redis(format!("M4-80 grant revision update: {error}")))?;
    let grant_changed = grant_after.revision != grant_before.revision;
    upgrade_a.release();
    let grant_refusal = timeout(PHASE_TIMEOUT, &mut held_grant)
        .await
        .map_err(|_| HarnessError::Timeout("M4-80 changed-grant response timed out".into()))?;
    let (grant_status, grant_code, grant_no_101) = match grant_refusal {
        Ok(client) => {
            client.close().await;
            return Err(HarnessError::Process(
                "M4-80 changed grant received a public 101".into(),
            ));
        }
        Err(failure) => refusal_status(failure)?,
    };
    let grant_dispatch_delta = total_dispatch(cluster)
        .await?
        .saturating_sub(before_grant_dispatch);
    let (regranted, grant_recovery) = read_probe(&target_a, &ca, &token, "regrant").await?;
    regranted.close().await;
    let grant_recovery_read_matches = grant_recovery == bytes;

    let other_tenant_read_after_handoff = read_attached(&mut other_live).await? == other_bytes;
    let blocked = NinepClient::connect(&target_c, &ca, &other_token, Some(SUBPROTOCOL)).await;
    let (blocked_status, blocked_code, blocked_reader_refused) = match blocked {
        Ok(client) => {
            client.close().await;
            (101, String::new(), false)
        }
        Err(failure) => refusal_status(failure)?,
    };

    other_live.close().await;
    other.stop().await?;
    successor.stop().await?;
    Ok(FsPeerAdmissionEvidence {
        relay_count: cluster.relays.len(),
        owner_node: owner.token.node_id.clone(),
        successor_owner_node: successor_owner.token.node_id.clone(),
        peer_admission_hit,
        peer_scope_matches,
        upgrade_barrier_hit,
        owner_superseded: successor_owner.token != owner.token,
        pressure_refused,
        other_tenant_read_during_pressure,
        other_tenant_read_after_handoff,
        active_session_close,
        owner_refusal_status: owner_status,
        owner_refusal_code: owner_code,
        owner_refusal_no_101: owner_no_101,
        owner_refusal_dispatch_delta: owner_dispatch_delta,
        fresh_owner_recovered: successor_owner.token.node_id == SUCCESSOR_OWNER_NODE,
        owner_recovery_read_matches,
        grant_changed,
        grant_refusal_status: grant_status,
        grant_refusal_code: grant_code,
        grant_refusal_no_101: grant_no_101,
        grant_refusal_dispatch_delta: grant_dispatch_delta,
        grant_recovery_read_matches,
        blocked_reader_refused,
        blocked_reader_status: blocked_status,
        blocked_reader_code: blocked_code,
        cleanup_joined: false,
    })
}

fn device_addr(cluster: &ProductionCluster, node: &str) -> Result<std::net::SocketAddr> {
    cluster
        .relay(node)?
        .running
        .as_ref()
        .map(|running| running.device_addr)
        .ok_or_else(|| {
            HarnessError::Process(format!("M4-80 {node} device listener is unavailable"))
        })
}

#[allow(clippy::too_many_arguments)]
async fn start_connector(
    harness: &RunningHarness,
    device: &crate::fixture::DeviceFixture,
    echo_service: Uuid,
    fs_service: Uuid,
    operations: &[&str],
    root: &Path,
    relay_addr: std::net::SocketAddr,
) -> Result<Connector> {
    let profile_dir = tempfile::tempdir().map_err(HarnessError::Io)?;
    let mut profile = write_device_profile(
        profile_dir.path(),
        device.id,
        echo_service,
        "m4-80-fs-peer-admission",
        relay_addr,
        &device.certificate.certificate_pem,
        &device.certificate.private_key_pem,
        &harness.pki.server_ca.certificate_pem,
    )?;
    profile.config.exports.insert(
        fs_service.to_string(),
        LocalExport {
            kind: LocalExportKind::Fs,
            device_canary: None,
            mcp: None,
            acp: None,
            cua: None,
            fs: Some(FsExportSettings {
                root: root.to_path_buf(),
                capabilities: operations
                    .iter()
                    .filter(|operation| !operation.ends_with(":connect"))
                    .filter_map(|operation| operation.strip_prefix("fs:"))
                    .map(str::to_owned)
                    .collect(),
                features: Vec::new(),
            }),
            proxy: None,
        },
    );
    profile
        .config
        .validate()
        .map_err(|error| HarnessError::InvalidInput(format!("M4-80 device config: {error}")))?;
    let mut handle = timeout(
        STARTUP_TIMEOUT,
        tunnel_exit_node::connect_with_http_handlers(
            ConnectOptions::new(profile.config.clone()),
            HttpHandlers::new(),
        ),
    )
    .await
    .map_err(|_| HarnessError::Timeout("M4-80 connector startup timed out".into()))?
    .map_err(|error| HarnessError::Process(format!("M4-80 connector startup: {error}")))?;
    timeout(STARTUP_TIMEOUT, handle.wait_ready())
        .await
        .map_err(|_| HarnessError::Timeout("M4-80 connector readiness timed out".into()))?
        .map_err(|error| HarnessError::Process(format!("M4-80 connector readiness: {error}")))?;
    Ok(Connector {
        handle,
        _profile: profile,
        _profile_dir: profile_dir,
    })
}

async fn wait_for_owner(
    cluster: &ProductionCluster,
    tenant_id: Uuid,
    device_id: Uuid,
    node_id: &str,
) -> Result<tunnel_catalog::OwnerClaim> {
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    loop {
        if let Some(owner) = cluster
            .catalog
            .current_owner(tenant_id, device_id, Utc::now())
            .await
            .map_err(|error| HarnessError::Redis(format!("M4-80 owner lookup: {error}")))?
            && owner.token.node_id == node_id
        {
            return Ok(owner);
        }
        if Instant::now() >= deadline {
            return Err(HarnessError::Timeout(format!(
                "M4-80 owner did not become {node_id}"
            )));
        }
        sleep(Duration::from_millis(50)).await;
    }
}

async fn read_probe(
    target: &Target,
    ca: &[u8],
    token: &str,
    phase: &str,
) -> Result<(NinepClient, Vec<u8>)> {
    let mut client = match NinepClient::connect(target, ca, token, Some(SUBPROTOCOL)).await {
        Ok(client) => client,
        Err(failure) => {
            let (status, code, _) = refusal_status(failure)?;
            return Err(HarnessError::Http(format!(
                "M4-80 {phase} filesystem admission refused with {status} {code}"
            )));
        }
    };
    let (_, dialect) = client.version(OFFERED_MSIZE).await?;
    if dialect != tunnel_fs_ninep::DIALECT {
        return Err(HarnessError::Process(
            "M4-80 healthy filesystem admission selected the wrong dialect".into(),
        ));
    }
    client.attach(0).await?;
    let data = read_attached(&mut client).await?;
    Ok((client, data))
}

async fn read_attached(client: &mut NinepClient) -> Result<Vec<u8>> {
    match client.walk(0, 1, &[PROBE_NAME]).await? {
        Message::Rwalk { qids } if qids.len() == 1 => {}
        message => return Err(unexpected("Rwalk", &message)),
    }
    match client.lopen(1, O_RDONLY).await? {
        Message::Rlopen { .. } => {}
        message => return Err(unexpected("Rlopen", &message)),
    }
    let mut data = Vec::new();
    loop {
        match client
            .read(1, data.len() as u64, READ_COUNT.min(PROBE_BYTES as u32))
            .await?
        {
            Message::Rread { data: chunk } if chunk.is_empty() => break,
            Message::Rread { data: chunk } => data.extend_from_slice(&chunk),
            message => return Err(unexpected("Rread", &message)),
        }
        if data.len() >= PROBE_BYTES {
            break;
        }
    }
    match client.clunk(1).await? {
        Message::Rclunk => {}
        message => return Err(unexpected("Rclunk", &message)),
    }
    Ok(data)
}

async fn early_upgrade(
    phase: &str,
    result: std::result::Result<NinepClient, UpgradeFailure>,
) -> HarnessError {
    match result {
        Ok(client) => {
            client.close().await;
            HarnessError::Process(format!(
                "M4-80 request completed with 101 before {phase} barrier"
            ))
        }
        Err(UpgradeFailure::Status { status, .. }) => HarnessError::Process(format!(
            "M4-80 request was refused with HTTP {status} before {phase} barrier"
        )),
        Err(UpgradeFailure::Harness(error)) => error,
    }
}

fn refusal_status(failure: UpgradeFailure) -> Result<(u16, String, bool)> {
    let (status, body) = failure.into_status()?;
    let code = body
        .as_deref()
        .and_then(|body| serde_json::from_slice::<serde_json::Value>(body).ok())
        .and_then(|value| {
            value
                .pointer("/error/code")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_default();
    Ok((status, code, true))
}

async fn total_dispatch(cluster: &ProductionCluster) -> Result<u64> {
    let mut total = 0_u64;
    for relay in &cluster.relays {
        total = total.saturating_add(relay.snapshot().await?.lifetime_application_dispatches);
    }
    Ok(total)
}

fn synthetic_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|index| (index % 251) as u8).collect()
}
