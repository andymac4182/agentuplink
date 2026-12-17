//! Real mTLS, production Redis and the same echo/framing checks as M2.
//! Only the device carrier changes. Consumer streams always use WebSockets.

use crate::acceptance::helpers::{DeviceProfile, write_device_profile};
use crate::m2_acceptance::{self as m2, ConsumerStream};
use crate::{
    Harness, HarnessError, HarnessOptions, OidcTokenOptions, ProxyConfig, Result, RunningHarness,
    TcpProxy,
};
use std::{fs, net::SocketAddr, path::Path, time::Duration};
use tokio::time::{Instant, sleep, timeout};
use tunnel_core::RotationConfig;
use tunnel_exit_node::{
    ClientError, ConnectConfig, ConnectOptions, ConnectionHandle, ConnectionTransport as Transport,
};
use uuid::Uuid;

const WAIT: Duration = Duration::from_secs(25);
const CLEANUP: Duration = Duration::from_secs(15);

#[derive(Clone, Copy, Eq, PartialEq)]
enum Check {
    Accelerated,
    Idle,
    DefaultRotations,
}

/// Run both generations of the device listener, with a clean namespace each.
pub async fn verify() -> Result<()> {
    for (enabled, check) in [
        (true, Check::Accelerated),
        (false, Check::Accelerated),
        (true, Check::Idle),
    ] {
        run_case(enabled, check).await?;
    }
    println!(
        "MASQUE acceptance passed with mixed devices, three auto selections, authenticated echo, owner refusal and clean rotation"
    );
    Ok(())
}

/// Hold one real consumer stream per MASQUE carrier through all three
/// five-minute intervals, with authenticated traffic throughout.
pub async fn verify_default() -> Result<()> {
    run_case(true, Check::DefaultRotations).await
}

async fn run_case(enabled: bool, check: Check) -> Result<()> {
    let rotation = if check != Check::Accelerated {
        RotationConfig::default()
    } else {
        RotationConfig {
            interval_seconds: 3,
            handshake_timeout_seconds: 1,
            overlap_seconds: 2,
        }
    };
    let options = HarnessOptions::from_env()?.rotation(rotation.clone());
    let mut harness = Harness::start(options).await?;
    let result = timeout(
        if check == Check::DefaultRotations {
            Duration::from_secs(960)
        } else {
            Duration::from_secs(105)
        },
        run(&mut harness, enabled, &rotation, check),
    )
    .await;
    timeout(CLEANUP, harness.shutdown())
        .await
        .map_err(|_| HarnessError::Timeout("MASQUE relay cleanup".into()))??;
    result.map_err(|_| HarnessError::Timeout("MASQUE device acceptance".into()))?
}

async fn run(
    harness: &mut RunningHarness,
    enabled: bool,
    rotation: &RotationConfig,
    check: Check,
) -> Result<()> {
    harness.device_masque = enabled;
    let (consumer, device) = harness.start_production_relay().await?;
    let setup = Setup {
        harness,
        rotation,
        consumer,
        check,
    };
    if check != Check::Accelerated {
        return setup
            .exercise(
                device,
                &[
                    ("masque", Transport::Masque),
                    ("masque-h2", Transport::MasqueH2),
                ],
            )
            .await;
    }
    if enabled {
        // Keep all three sessions alive at once. Each owns its own pair
        // of sockets and rotates independently under the same admission cap.
        setup
            .exercise(
                device,
                &[
                    ("websocket", Transport::WebSocket),
                    ("masque", Transport::Masque),
                    ("masque-h2", Transport::MasqueH2),
                ],
            )
            .await?;
        setup
            .exercise(device, &[("auto", Transport::Masque)])
            .await?;
    }
    // The TCP forwarder has no UDP path. Hold the matching UDP port silently
    // so this is a genuine unanswered QUIC probe, even on a busy test host.
    let proxy = TcpProxy::bind(device, ProxyConfig::default()).await?;
    let blackhole = tokio::net::UdpSocket::bind(proxy.local_addr()).await?;
    let expected = if enabled {
        Transport::MasqueH2
    } else {
        Transport::WebSocket
    };
    let result = setup
        .exercise(proxy.local_addr(), &[("auto", expected)])
        .await;
    let stats = proxy.stats();
    let mut packet = [0u8; 1];
    let saw_probe = matches!(
        timeout(Duration::from_secs(1), blackhole.recv(&mut packet)).await,
        Ok(Ok(_))
    );
    proxy.shutdown().await?;
    result?;
    if !saw_probe || stats.accepted < 3 {
        return Err(HarnessError::Process(
            "missing UDP probe or TCP candidate".into(),
        ));
    }
    Ok(())
}

struct Setup<'a> {
    harness: &'a RunningHarness,
    rotation: &'a RotationConfig,
    consumer: SocketAddr,
    check: Check,
}

struct Device {
    profile: DeviceProfile,
    handle: ConnectionHandle,
    stream: ConsumerStream,
}

impl Device {
    async fn probe(&mut self, harness: &RunningHarness, stage: &'static str) -> Result<()> {
        let payload = format!("m2-record-{}", Uuid::new_v4());
        let Err(error) = self
            .stream
            .round_trip(payload.as_bytes(), self.profile.canary.as_bytes())
            .await
        else {
            return Ok(());
        };
        // Both carriers use the same consumer WebSocket. Capture the failed
        // leg before stopping either device. Never replay the failed record.
        let status = self.handle.status_snapshot();
        let relay = match timeout(Duration::from_secs(2), harness.production_snapshot()).await {
            Ok(Ok(snapshot)) => m2::redacted_relay_snapshot(&snapshot),
            _ => "unavailable".to_owned(),
        };
        Err(HarnessError::Process(format!(
            "MASQUE {stage} probe failed: {error}; carrier={:?} phase={} session={:?} rotations={} sent={} received={} timeouts={} replay_frames={} relay={relay}",
            self.handle.transport(),
            status.phase,
            status.session_id,
            status.rotations_completed,
            status.emitted_sequences,
            status.received_sequences,
            status.socket_receive_timeouts,
            status.replay_frames,
        )))
    }
}

impl Setup<'_> {
    async fn connect(
        &self,
        root: &Path,
        device_addr: SocketAddr,
        index: usize,
        mode: &str,
        expected: Transport,
    ) -> Result<Device> {
        let topology = &self.harness.topology;
        let device = topology
            .devices_a
            .get(index)
            .ok_or_else(|| HarnessError::InvalidInput("missing synthetic MASQUE device".into()))?;
        let service = *topology
            .service_ids
            .get(&device.id)
            .ok_or_else(|| HarnessError::InvalidInput("missing MASQUE echo service".into()))?;
        let mut profile = write_device_profile(
            root,
            device.id,
            service,
            &format!("echo-{}", Uuid::new_v4()),
            device_addr,
            &device.certificate.certificate_pem,
            &device.certificate.private_key_pem,
            &self.harness.pki.server_ca.certificate_pem,
        )?;
        // Exercise the real TOML surface, including the unmodified default.
        if mode != "websocket" {
            let mut config = fs::read_to_string(&profile.config_path)?;
            config.push_str(&format!("\n[connection]\ntransport = \"{mode}\"\n"));
            profile.config = ConnectConfig::parse(&config)
                .map_err(|e| HarnessError::InvalidInput(format!("MASQUE config failed: {e}")))?;
        }
        profile.config.rotation = self.rotation.clone();
        let mut handle = tunnel_exit_node::connect(ConnectOptions::new(profile.config.clone()))
            .await
            .map_err(|e| {
                HarnessError::Process(format!(
                    "{mode} expected {expected:?}, connection failed: {e}"
                ))
            })?;
        handle
            .wait_ready()
            .await
            .map_err(|e| HarnessError::Process(format!("{mode} readiness failed: {e}")))?;
        if handle.transport() != expected {
            return Err(HarnessError::Process(format!(
                "{mode} selected {:?} instead of {expected:?}",
                handle.transport()
            )));
        }
        let consumer = topology
            .consumers_a
            .first()
            .ok_or_else(|| HarnessError::InvalidInput("missing echo consumer".into()))?;
        let token = self.harness.oidc.issue_with(
            &consumer.name,
            OidcTokenOptions {
                expires_in: Duration::from_secs(if self.check == Check::DefaultRotations {
                    1080
                } else {
                    120
                }),
                ..Default::default()
            },
        )?;
        let stream = m2::open_consumer_stream(
            self.consumer,
            &self.harness.pki.server_ca.certificate_der,
            &token,
            device.id,
            service,
        )
        .await
        .map_err(m2::connect_failure_to_harness)?;
        Ok(Device {
            profile,
            handle,
            stream,
        })
    }

    async fn exercise(&self, device_addr: SocketAddr, modes: &[(&str, Transport)]) -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut devices = Vec::with_capacity(modes.len());
        let result = async {
            for &(mode, expected) in modes {
                devices.push(
                    self.connect(root.path(), device_addr, devices.len(), mode, expected)
                        .await?,
                );
            }
            for device in &mut devices {
                device.probe(self.harness, "initial").await?;
                m2::verify_record_framing(&mut device.stream, device.profile.canary.as_bytes())
                    .await?;
            }
            if modes.len() == 3 {
                // A timeout or a generic transport error cannot prove an
                // authenticated application-level refusal.
                for device in &devices[1..] {
                    let options = ConnectOptions::new(device.profile.config.clone());
                    match tunnel_exit_node::connect(options).await {
                        Err(ClientError::OwnerBusy) => {}
                        Err(e) => {
                            return Err(HarnessError::Process(format!(
                                "expected owner refusal, got {}",
                                e.code()
                            )));
                        }
                        Ok(other) => {
                            let _ = other.stop().await;
                            return Err(HarnessError::Process("duplicate device admitted".into()));
                        }
                    }
                }
            }
            if self.check == Check::Idle {
                // No application traffic and no scheduled rotation for longer
                // than the relay permits a silent socket to remain attached.
                sleep(tunnel_protocol::DEVICE_CONTROL_IDLE_TIMEOUT + Duration::from_secs(3)).await;
                let snapshot = self.harness.production_snapshot().await?;
                if snapshot.sessions.len() != devices.len()
                    || snapshot.sessions.iter().any(|s| {
                        s.sockets != 2 || s.rotations_completed != 0 || s.total_replayed_frames != 0
                    })
                {
                    return Err(HarnessError::Process("idle device lost a socket".into()));
                }
            } else {
                self.wait_for_rotation(&mut devices).await?;
            }
            for device in &mut devices {
                device.probe(self.harness, "final").await?;
            }
            Ok::<(), HarnessError>(())
        }
        .await;
        let mut cleanup = Ok(());
        for device in devices {
            drop(device.stream);
            let stopped = match timeout(CLEANUP, device.handle.stop()).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(e)) => Err(HarnessError::Process(format!(
                    "MASQUE stop failed: {}",
                    e.code()
                ))),
                Err(_) => Err(HarnessError::Timeout("MASQUE client stop".into())),
            };
            cleanup = cleanup.and(stopped);
        }
        // Preserve the first probe failure even when cleanup also fails.
        result?;
        cleanup?;
        timeout(CLEANUP, async {
            while !self
                .harness
                .production_snapshot()
                .await?
                .sessions
                .is_empty()
            {
                sleep(Duration::from_millis(50)).await;
            }
            Ok::<(), HarnessError>(())
        })
        .await
        .map_err(|_| HarnessError::Timeout("MASQUE session cleanup".into()))??;
        println!(
            "verified modes={modes:?} interval_seconds={} replay=0 sockets=2 sessions_after_stop=0",
            self.rotation.interval_seconds
        );
        Ok(())
    }

    async fn wait_for_rotation(&self, devices: &mut [Device]) -> Result<()> {
        let long = self.check == Check::DefaultRotations;
        let rotations = if long { 3 } else { 1 };
        let started = Instant::now();
        let deadline = started + if long { Duration::from_secs(950) } else { WAIT };
        let mut records_per_device = 0_u64;
        loop {
            let snapshot = self.harness.production_snapshot().await?;
            let status = devices
                .iter()
                .map(|device| {
                    let status = device.handle.status_snapshot();
                    (
                        device.handle.transport(),
                        status.phase,
                        status.rotations_completed,
                    )
                })
                .collect::<Vec<_>>();
            if snapshot
                .sessions
                .iter()
                .any(|s| s.sockets > 3 || s.total_replayed_frames != 0)
                || status
                    .iter()
                    .any(|(_, phase, _)| matches!(phase.as_str(), "closed" | "failed"))
            {
                return Err(HarnessError::Process(format!(
                    "unexpected device recovery or close {status:?}"
                )));
            }
            if snapshot.sessions.len() == devices.len()
                && snapshot
                    .sessions
                    .iter()
                    .all(|s| s.sockets == 2 && s.rotations_completed >= rotations)
                && status
                    .iter()
                    .all(|(_, phase, count)| phase == "active" && *count >= rotations)
            {
                if long {
                    if records_per_device < 3
                        || devices.iter().any(|device| {
                            device.handle.status_snapshot().rotations_completed != rotations
                        })
                    {
                        return Err(HarnessError::Process(
                            "incomplete default MASQUE exercise".into(),
                        ));
                    }
                    println!(
                        "MASQUE traffic passed rotations_per_device={rotations} records_per_device={records_per_device} elapsed_seconds={} devices={}",
                        started.elapsed().as_secs(),
                        devices.len()
                    );
                }
                crate::c11_capture::record_snapshot(
                    "masque_relay",
                    m2::redacted_relay_snapshot(&snapshot).as_bytes(),
                )?;
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(HarnessError::Timeout(format!(
                    "incomplete MASQUE rotation {status:?}"
                )));
            }
            if long {
                for device in devices.iter_mut() {
                    device
                        .probe(self.harness, "rotation")
                        .await
                        .map_err(|error| {
                            HarnessError::Process(format!(
                                "records_per_device={records_per_device} elapsed_ms={} {error}",
                                started.elapsed().as_millis(),
                            ))
                        })?;
                }
                records_per_device += 1;
                sleep(Duration::from_millis(250)).await;
            } else {
                sleep(Duration::from_millis(50)).await;
            }
        }
    }
}
