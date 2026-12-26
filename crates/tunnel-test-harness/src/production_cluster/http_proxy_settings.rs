//! Runs [`settings`] and [`connect`] over three relays, so that every setting
//! and every connection is used both at the relay that owns the device's session and
//! through one that forwards to it.

use std::time::Duration;

use tokio::time::timeout;
use tunnel_core::RotationConfig;

use super::{ProductionCluster, STARTUP_TIMEOUT, finish_scenario_with_cleanup, push_cleanup_error};
use crate::{
    Harness, HarnessError, HarnessOptions, Result,
    http_proxy::{connect, settings},
};

/// Shorter than the cluster's signed membership records last.
const SCENARIO_TIMEOUT: Duration = Duration::from_secs(50);

pub(crate) async fn verify() -> Result<()> {
    verify_one(false).await?;
    verify_one(true).await
}

async fn verify_one(connects: bool) -> Result<()> {
    // The devices of [`settings`] keep the default rotation.
    let options = HarnessOptions::from_env()?.rotation(RotationConfig::default());
    let mut harness = timeout(STARTUP_TIMEOUT, Harness::start(options))
        .await
        .map_err(|_| HarnessError::Timeout("HTTP proxy settings harness startup".into()))??;
    let exports = match settings::relay_exports() {
        Ok(exports) => exports,
        Err(error) => {
            let _ = harness.shutdown().await;
            return Err(error);
        }
    };
    harness.http_forward = Some(exports);
    let cluster = match ProductionCluster::start(&mut harness).await {
        Ok(cluster) => cluster,
        Err(error) => {
            let _ = harness.shutdown().await;
            return Err(error);
        }
    };
    let scenario = async {
        let owner = cluster.relay("relay-a")?;
        let device_addr = owner
            .running
            .as_ref()
            .map(|running| running.device_addr)
            .ok_or_else(|| HarnessError::Process("relay-a is not running".into()))?;
        let consumer_addrs = [
            owner.consumer_addr()?,
            cluster.relay("relay-c")?.consumer_addr()?,
        ];
        timeout(SCENARIO_TIMEOUT, async {
            if connects {
                connect::exercise(&harness, device_addr, &consumer_addrs).await
            } else {
                settings::exercise(&harness, device_addr, &consumer_addrs).await
            }
        })
        .await
        .map_err(|_| HarnessError::Timeout("HTTP proxy settings scenario".into()))?
    }
    .await;
    let mut errors = Vec::new();
    push_cleanup_error(&mut errors, "relay cleanup", cluster.shutdown().await);
    push_cleanup_error(&mut errors, "catalog cleanup", harness.shutdown().await);
    finish_scenario_with_cleanup(scenario, errors)
}
