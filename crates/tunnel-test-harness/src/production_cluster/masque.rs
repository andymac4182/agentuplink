//! Mixed-ingress MASQUE-H2 regression for the production three-relay fixture.
//!
//! The device TCP fanouts keep TLS opaque but route each carrier to a known
//! relay: tenant A's control socket enters relay-a, its data socket enters
//! relay-b, and its first replacement enters relay-c.  Public consumer streams
//! enter relay-c, so both the device data path and consumer path cross the
//! existing authenticated private HTTP/3 links to the owner.  Tenant B uses
//! its independent fanout at the same time to make the isolation assertion
//! meaningful.

use super::{CrossTenantProbe, ProductionCluster, assert_committed_rotation};
use crate::acceptance::helpers::{DeviceProfile, write_device_profile};
use crate::m2_acceptance::{self as m2, ConsumerStream};
use crate::{
    FanoutProxyHandle, Harness, HarnessError, HarnessOptions, OidcTokenOptions, Result,
    RunningHarness,
};
use chrono::Utc;
use std::{net::SocketAddr, path::Path, time::Duration};
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;
use tunnel_core::RotationConfig;
use tunnel_exit_node::{ConnectOptions, ConnectionHandle, ConnectionTransport};
use uuid::Uuid;

const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
const SCENARIO_TIMEOUT: Duration = Duration::from_secs(90);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(30);
const ROUTE_TIMEOUT: Duration = Duration::from_secs(10);
const ROUTE_POLL: Duration = Duration::from_millis(50);

/// Run the bounded private-H3 mixed-ingress MASQUE-H2 regression.
#[cfg(feature = "masque")]
pub async fn verify_masque_split() -> Result<()> {
    let options = HarnessOptions::from_env()?
        .rotation(RotationConfig {
            interval_seconds: 3,
            handshake_timeout_seconds: 1,
            overlap_seconds: 2,
        })
        .shared_device_uuid(true);
    let mut harness = timeout(STARTUP_TIMEOUT, Harness::start(options))
        .await
        .map_err(|_| HarnessError::Timeout("MASQUE split harness startup timed out".into()))??;
    harness.device_masque = true;
    let mut cluster = match timeout(STARTUP_TIMEOUT, ProductionCluster::start(&mut harness)).await {
        Ok(Ok(cluster)) => cluster,
        Ok(Err(error)) => {
            let _ = harness.shutdown().await;
            return Err(error);
        }
        Err(_) => {
            let _ = harness.shutdown().await;
            return Err(HarnessError::Timeout(
                "MASQUE split production cluster startup timed out".into(),
            ));
        }
    };

    // `run_scenario` owns the live client handles and applies the scenario
    // deadline around only the active phase, so a timeout cannot cancel the
    // cleanup path that joins those handles.
    let scenario = run_scenario(&mut cluster, &harness).await;
    let mut cleanup_errors = Vec::new();
    if let Err(error) = cluster.shutdown().await {
        cleanup_errors.push(format!("MASQUE split cluster cleanup: {error}"));
    }
    if let Err(error) = harness.shutdown().await {
        cleanup_errors.push(format!("MASQUE split harness cleanup: {error}"));
    }
    if cleanup_errors.is_empty() {
        scenario.map(|()| {
            println!(
                "MASQUE split acceptance passed: control=relay-a data=relay-b candidate=relay-c consumer=relay-c rotations=1 cross-tenant=absent"
            );
        })
    } else {
        let cleanup = cleanup_errors.join("; ");
        match scenario {
            Ok(()) => Err(HarnessError::Process(cleanup)),
            Err(error) => Err(HarnessError::Process(format!("{error}; {cleanup}"))),
        }
    }
}

struct DeviceSession {
    profile: DeviceProfile,
    tenant_id: Uuid,
    device_id: Uuid,
    token: String,
    handle: ConnectionHandle,
    stream: ConsumerStream,
}

async fn run_scenario(cluster: &mut ProductionCluster, harness: &RunningHarness) -> Result<()> {
    // Make the A-device route schedule explicit: control -> relay-a, active
    // data -> relay-b, and the first candidate -> relay-c.  No socket has
    // been accepted yet, so replacing the startup fanout is deterministic.
    cluster
        .rebind_device_fanout(&["relay-a", "relay-b", "relay-c"])
        .await?;

    let relay_a_device = relay_device_addr(cluster, "relay-a")?;
    let relay_b_device = relay_device_addr(cluster, "relay-b")?;
    let relay_c_device = relay_device_addr(cluster, "relay-c")?;
    let relay_b_consumer = cluster.relay("relay-b")?.consumer_addr()?;
    let relay_c_consumer = cluster.relay("relay-c")?.consumer_addr()?;
    let root = tempfile::tempdir().map_err(HarnessError::Io)?;

    let mut tenant_a = connect_device(
        harness,
        root.path(),
        &harness.topology.devices_a,
        0,
        cluster.device_fanout.local_addr(),
        relay_c_consumer,
        "masque-split-a",
    )
    .await?;
    let mut tenant_b = match connect_device(
        harness,
        root.path(),
        &harness.topology.devices_b,
        0,
        cluster.tenant_b_fanout.local_addr(),
        relay_b_consumer,
        "masque-split-b",
    )
    .await
    {
        Ok(session) => session,
        Err(error) => {
            let _ = timeout(CLEANUP_TIMEOUT, tenant_a.handle.stop()).await;
            return Err(error);
        }
    };

    let result = match timeout(
        SCENARIO_TIMEOUT,
        run_connected(
            cluster,
            harness,
            &mut tenant_a,
            &mut tenant_b,
            relay_a_device,
            relay_b_device,
            relay_c_device,
        ),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(HarnessError::Timeout(
            "MASQUE split scenario exceeded its bounded deadline".into(),
        )),
    };

    let _ = tenant_a.stream.close().await;
    let _ = tenant_b.stream.close().await;
    let stop_a = timeout(CLEANUP_TIMEOUT, tenant_a.handle.stop()).await;
    let stop_b = timeout(CLEANUP_TIMEOUT, tenant_b.handle.stop()).await;
    let mut cleanup_errors = Vec::new();
    match stop_a {
        Ok(Ok(())) => {}
        Ok(Err(error)) => cleanup_errors.push(format!("tenant-A MASQUE-H2 stop failed: {error}")),
        Err(error) => cleanup_errors.push(format!("tenant-A MASQUE-H2 stop timed out: {error}")),
    }
    match stop_b {
        Ok(Ok(())) => {}
        Ok(Err(error)) => cleanup_errors.push(format!("tenant-B MASQUE-H2 stop failed: {error}")),
        Err(error) => cleanup_errors.push(format!("tenant-B MASQUE-H2 stop timed out: {error}")),
    }
    if let Err(error) = cluster
        .wait_for_no_owner(tenant_a.tenant_id, tenant_a.device_id)
        .await
    {
        cleanup_errors.push(format!("tenant-A owner cleanup: {error}"));
    }
    if let Err(error) = cluster
        .wait_for_no_owner(tenant_b.tenant_id, tenant_b.device_id)
        .await
    {
        cleanup_errors.push(format!("tenant-B owner cleanup: {error}"));
    }
    if cleanup_errors.is_empty() {
        result
    } else {
        let cleanup = cleanup_errors.join("; ");
        match result {
            Ok(()) => Err(HarnessError::Process(cleanup)),
            Err(error) => Err(HarnessError::Process(format!("{error}; {cleanup}"))),
        }
    }
}

async fn connect_device(
    harness: &RunningHarness,
    root: &Path,
    devices: &[crate::fixture::DeviceFixture],
    index: usize,
    device_addr: SocketAddr,
    consumer_addr: SocketAddr,
    canary_prefix: &str,
) -> Result<DeviceSession> {
    let device = devices.get(index).ok_or_else(|| {
        HarnessError::InvalidInput("MASQUE split device fixture is missing".into())
    })?;
    let service_id = *harness
        .topology
        .service_ids
        .get(&device.id)
        .ok_or_else(|| HarnessError::InvalidInput("MASQUE split echo service is missing".into()))?;
    let canary = format!("{canary_prefix}-{}", Uuid::new_v4());
    crate::c11_capture::record_payload_sentinel(canary.as_bytes())?;
    let mut profile = write_device_profile(
        root,
        device.id,
        service_id,
        &canary,
        device_addr,
        &device.certificate.certificate_pem,
        &device.certificate.private_key_pem,
        &harness.pki.server_ca.certificate_pem,
    )?;
    profile.config.connection.transport = ConnectionTransport::MasqueH2;
    profile.config.rotation = harness.rotation_config();
    profile.config.validate().map_err(|error| {
        HarnessError::InvalidInput(format!("MASQUE split client config is invalid: {error}"))
    })?;
    let mut handle = timeout(
        STARTUP_TIMEOUT,
        tunnel_exit_node::connect(ConnectOptions {
            config: profile.config.clone(),
            cancellation: CancellationToken::new(),
            profile: tunnel_exit_node::TransportProfile::M2,
        }),
    )
    .await
    .map_err(|_| HarnessError::Timeout("MASQUE split device connect timed out".into()))?
    .map_err(|error| {
        HarnessError::Process(format!("MASQUE split device connect failed: {error}"))
    })?;
    match timeout(STARTUP_TIMEOUT, handle.wait_ready()).await {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => {
            let _ = handle.stop().await;
            return Err(HarnessError::Process(format!(
                "MASQUE split device not ready: {error}"
            )));
        }
        Err(_) => {
            let _ = handle.stop().await;
            return Err(HarnessError::Timeout(
                "MASQUE split device readiness timed out".into(),
            ));
        }
    }
    if handle.transport() != ConnectionTransport::MasqueH2 {
        let _ = handle.stop().await;
        return Err(HarnessError::Process(
            "MASQUE split device did not select masque-h2".into(),
        ));
    }
    let consumer = if device.tenant_id == harness.topology.tenant_a.id {
        harness
            .topology
            .consumers_a
            .first()
            .ok_or_else(|| HarnessError::InvalidInput("tenant A consumer is missing".into()))?
    } else {
        harness
            .topology
            .consumers_b
            .first()
            .ok_or_else(|| HarnessError::InvalidInput("tenant B consumer is missing".into()))?
    };
    let token = harness.oidc.issue_with(
        &consumer.name,
        OidcTokenOptions {
            expires_in: Duration::from_secs(120),
            ..OidcTokenOptions::default()
        },
    )?;
    let stream = match m2::open_consumer_stream(
        consumer_addr,
        &harness.pki.server_ca.certificate_der,
        &token,
        device.id,
        service_id,
    )
    .await
    {
        Ok(stream) => stream.with_peer_chunks(),
        Err(error) => {
            let _ = handle.stop().await;
            return Err(m2::connect_failure_to_harness(error));
        }
    };
    Ok(DeviceSession {
        profile,
        tenant_id: device.tenant_id,
        device_id: device.id,
        token,
        handle,
        stream,
    })
}

async fn run_connected(
    cluster: &ProductionCluster,
    harness: &RunningHarness,
    tenant_a: &mut DeviceSession,
    tenant_b: &mut DeviceSession,
    relay_a_device: SocketAddr,
    relay_b_device: SocketAddr,
    relay_c_device: SocketAddr,
) -> Result<()> {
    let device_a = harness
        .topology
        .devices_a
        .first()
        .ok_or_else(|| HarnessError::InvalidInput("tenant A device is missing".into()))?;
    let device_b = harness
        .topology
        .devices_b
        .first()
        .ok_or_else(|| HarnessError::InvalidInput("tenant B device is missing".into()))?;
    let service_a = tenant_a.profile.service_id;
    let canary_a = tenant_a.profile.canary.as_bytes();
    let canary_b = tenant_b.profile.canary.as_bytes();

    let owner_a = current_owner(cluster, device_a.tenant_id, device_a.id).await?;
    let owner_b = current_owner(cluster, device_b.tenant_id, device_b.id).await?;
    if owner_a.token.node_id != "relay-a" || owner_b.token.node_id != "relay-b" {
        return Err(HarnessError::Process(
            "MASQUE split owners did not land on the expected relay ingresses".into(),
        ));
    }
    if owner_a.token.tenant_id == owner_b.token.tenant_id
        || owner_a.token.device_id != owner_b.token.device_id
    {
        return Err(HarnessError::Process(
            "MASQUE split owners did not preserve tenant-scoped identity".into(),
        ));
    }

    wait_for_routes(
        &cluster.device_fanout,
        &[relay_a_device, relay_b_device],
        "tenant-A control/data fanout",
    )
    .await?;
    wait_for_routes(
        &cluster.tenant_b_fanout,
        &[relay_b_device, relay_c_device],
        "tenant-B control/data fanout",
    )
    .await?;

    tenant_a
        .stream
        .round_trip(b"m2-record-masque-split-before-a", canary_a)
        .await?;
    tenant_b
        .stream
        .round_trip(b"m2-record-masque-split-before-b", canary_b)
        .await?;
    m2::verify_record_framing(&mut tenant_a.stream, canary_a).await?;
    m2::verify_record_framing(&mut tenant_b.stream, canary_b).await?;

    let status_a = tenant_a.handle.status_snapshot();
    let previous_generation = status_a.active_generation.ok_or_else(|| {
        HarnessError::Process("MASQUE split tenant-A session had no active generation".into())
    })?;
    let previous_active_local_addr = status_a.active_local_addr;
    let rotated = cluster
        .wait_for_rotation(
            &mut tenant_a.handle,
            previous_generation,
            previous_active_local_addr,
            1,
        )
        .await?;
    let status_after = tenant_a.handle.status_snapshot();
    assert_committed_rotation(
        &cluster.relay("relay-a")?.snapshot().await?,
        device_a.id,
        1,
        rotated.active_generation,
        status_after.active_local_addr,
    )?;
    cluster
        .wait_for_tenant_rotations(&mut tenant_b.handle, "relay-b", 1)
        .await?;

    wait_for_candidate_route(&cluster.device_fanout, relay_c_device).await?;
    let a_snapshot = cluster.relay("relay-a")?.snapshot().await?;
    crate::c11_capture::record_snapshot(
        "masque_split",
        m2::redacted_relay_snapshot(&a_snapshot).as_bytes(),
    )?;

    tenant_a
        .stream
        .round_trip(b"m2-record-masque-split-after-a", canary_a)
        .await?;
    tenant_b
        .stream
        .round_trip(b"m2-record-masque-split-after-b", canary_b)
        .await?;

    let cross_tenant = cluster
        .cross_tenant_canary_absent(
            harness,
            cluster.relay("relay-b")?.consumer_addr()?,
            cluster.relay("relay-c")?.consumer_addr()?,
            CrossTenantProbe {
                device_id: device_a.id,
                service_id: service_a,
                tenant_a_token: &tenant_a.token,
                tenant_b_token: &tenant_b.token,
                tenant_a_canary: canary_a,
                tenant_b_canary: canary_b,
            },
        )
        .await?;
    if !cross_tenant {
        return Err(HarnessError::Process(
            "MASQUE split cross-tenant probe observed a foreign canary".into(),
        ));
    }
    Ok(())
}

async fn current_owner(
    cluster: &ProductionCluster,
    tenant_id: Uuid,
    device_id: Uuid,
) -> Result<tunnel_catalog::OwnerClaim> {
    cluster
        .catalog
        .current_owner(tenant_id, device_id, Utc::now())
        .await
        .map_err(|error| HarnessError::Redis(format!("reading MASQUE split owner: {error}")))?
        .ok_or_else(|| HarnessError::Process("MASQUE split device has no owner".into()))
}

fn relay_device_addr(cluster: &ProductionCluster, node_id: &str) -> Result<SocketAddr> {
    cluster
        .relay(node_id)?
        .running
        .as_ref()
        .map(|running| running.device_addr)
        .ok_or_else(|| HarnessError::Process(format!("relay {node_id} has no device listener")))
}

async fn wait_for_routes(
    fanout: &FanoutProxyHandle,
    targets: &[SocketAddr],
    label: &str,
) -> Result<()> {
    let deadline = Instant::now() + ROUTE_TIMEOUT;
    loop {
        let diagnostics = fanout.diagnostics();
        let matched = targets.iter().enumerate().all(|(index, target)| {
            diagnostics
                .open
                .iter()
                .chain(diagnostics.closed.iter())
                .any(|route| route.index == index as u64 && route.target == *target)
        });
        if matched {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(HarnessError::Timeout(format!(
                "{label} did not expose its bounded ingress route schedule"
            )));
        }
        sleep(ROUTE_POLL).await;
    }
}

async fn wait_for_candidate_route(fanout: &FanoutProxyHandle, target: SocketAddr) -> Result<()> {
    let deadline = Instant::now() + ROUTE_TIMEOUT;
    loop {
        let diagnostics = fanout.diagnostics();
        if diagnostics.accepted >= 3
            && diagnostics
                .open
                .iter()
                .chain(diagnostics.closed.iter())
                .any(|route| route.index == 2 && route.target == target)
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(HarnessError::Timeout(
                "MASQUE split candidate did not enter relay-c's device ingress".into(),
            ));
        }
        sleep(ROUTE_POLL).await;
    }
}
