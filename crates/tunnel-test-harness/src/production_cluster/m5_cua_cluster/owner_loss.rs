//! The owner-loss fixture must correlate the live request before dropping its owner.

use super::{
    FixturePaths, HarnessError, Path, PathBuf, ProductionCluster, RelaySnapshot, Result, Utc, json,
    matching_session, relay_snapshot, require_loopback, sleep, write_json_new,
};
use std::collections::BTreeSet;
use std::time::Duration;
use tunnel_catalog::OwnerToken;

#[derive(Clone)]
pub(super) struct Paths {
    pub(super) before: PathBuf,
    pub(super) ready: PathBuf,
    pub(super) request: PathBuf,
    pub(super) stopped: PathBuf,
}

impl Paths {
    pub(super) fn new(dir: &Path) -> Self {
        Self {
            before: dir.join("owner-loss.before"),
            ready: dir.join("owner-loss-ready.json"),
            request: dir.join("owner-loss.request"),
            stopped: dir.join("owner-loss-stopped.json"),
        }
    }
}

fn fail(message: &str) -> HarnessError {
    HarnessError::Process(format!("M5 CUA owner loss: {message}"))
}

pub(super) fn held_request(
    ingress: &RelaySnapshot,
    owner: &RelaySnapshot,
) -> Result<Option<String>> {
    let ingress_id = one_live(ingress, "ingress_remote")?;
    let owner_id = one_live(owner, "owner_peer")?;
    match (ingress_id, owner_id) {
        (Some(ingress_id), Some(owner_id)) if ingress_id == owner_id => {
            Ok(Some(ingress_id.to_owned()))
        }
        (Some(_), Some(_)) => Err(fail("live request IDs differ across relays")),
        _ => Ok(None),
    }
}

pub(super) fn baseline(
    ingress: &RelaySnapshot,
    owner: &RelaySnapshot,
) -> Result<Option<BTreeSet<String>>> {
    if one_live(ingress, "ingress_remote")?.is_some() || one_live(owner, "owner_peer")?.is_some() {
        return Ok(None);
    }
    let ingress_ids = recorded(ingress, "ingress_remote")?;
    let owner_ids = recorded(owner, "owner_peer")?;
    Ok((!ingress_ids.is_empty() && ingress_ids == owner_ids).then_some(ingress_ids))
}

fn recorded(snapshot: &RelaySnapshot, role: &str) -> Result<BTreeSet<String>> {
    let http = &snapshot.http_forward;
    if http.unavailable
        || http.diagnostic_records_dropped != 0
        || http.diagnostic_reads_refused != 0
        || u64::try_from(http.exchanges.len()).ok() != Some(http.exchanges_recorded)
    {
        return Err(fail("retained exchange diagnostics are incomplete"));
    }
    let mut ids = BTreeSet::new();
    for row in http.exchanges.iter().filter(|row| row.role == role) {
        let id = row
            .request_id
            .as_ref()
            .ok_or_else(|| fail("exchange ID missing"))?;
        if !ids.insert(id.clone()) {
            return Err(fail(
                "the same request appeared twice in ingress diagnostics",
            ));
        }
    }
    Ok(ids)
}

fn one_live<'a>(snapshot: &'a RelaySnapshot, role: &str) -> Result<Option<&'a str>> {
    let http = &snapshot.http_forward;
    if http.unavailable
        || http.diagnostic_reads_refused != 0
        || http.diagnostic_records_dropped != 0
    {
        return Err(fail("relay diagnostics are incomplete"));
    }
    let mut hops = http.live_peer_hops.iter().filter(|hop| hop.role == role);
    let Some(hop) = hops.next() else {
        return Ok(None);
    };
    if hops.next().is_some() {
        return Err(fail(
            "more than one live peer request at the fault checkpoint",
        ));
    }
    let id = hop
        .request_id
        .as_deref()
        .filter(|id| !id.is_empty())
        .ok_or_else(|| fail("live peer request has no request ID"))?;
    Ok(Some(id))
}

pub(super) async fn stop_and_observe(
    cluster: &mut ProductionCluster,
    paths: &FixturePaths,
    files: &Paths,
    prior: OwnerToken,
    request_id: String,
    baseline: &BTreeSet<String>,
) -> Result<()> {
    let replacement_addr = cluster
        .relay("relay-c")?
        .running
        .as_ref()
        .ok_or_else(|| fail("replacement relay is not running"))?
        .device_addr;
    require_loopback("replacement relay", replacement_addr)?;
    cluster.shutdown_node("relay-a").await?;
    write_json_new(
        &files.stopped,
        &json!({
            "run_id": paths.run_id,
            "stopped_owner": "relay-a",
            "replacement_device_addr": replacement_addr,
        }),
    )?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    let mut witnessed_replacement = false;
    while tokio::time::Instant::now() < deadline {
        if paths.stop_path.exists() {
            return if witnessed_replacement {
                Ok(())
            } else {
                Err(fail("fixture stopped before the replacement proof"))
            };
        }
        if witnessed_replacement {
            sleep(Duration::from_millis(100)).await;
            continue;
        }
        let ingress = relay_snapshot(cluster, "relay-b").await?;
        let http = &ingress.http_forward;
        let ingress_ids = recorded(&ingress, "ingress_remote")?;
        if !baseline.is_subset(&ingress_ids)
            || ingress_ids.difference(baseline).any(|id| id != &request_id)
        {
            return Err(fail(
                "ingress lost prior evidence or admitted another request",
            ));
        }
        let mut rows = http.exchanges.iter().filter(|row| {
            row.role == "ingress_remote" && row.request_id.as_deref() == Some(request_id.as_str())
        });
        if let Some(terminal) = rows.next()
            && terminal.response_outcome != "pending"
        {
            if rows.next().is_some()
                || terminal.response_outcome != "aborted"
                || terminal.execution != "unknown"
            {
                return Err(fail(
                    "the held request did not terminate exactly once as unknown",
                ));
            }
            let owner = cluster
                .catalog
                .current_owner(prior.tenant_id, prior.device_id, Utc::now())
                .await
                .map_err(|error| {
                    HarnessError::Redis(format!("reading replacement owner: {error}"))
                })?;
            if let Some(owner) = owner
                && owner.token.node_id == "relay-c"
                && owner.token.session_id != prior.session_id
                && owner.token.epoch > prior.epoch
            {
                let snapshot = relay_snapshot(cluster, "relay-c").await?;
                if matching_session(
                    &snapshot,
                    prior.tenant_id,
                    prior.device_id,
                    &owner.token.session_id,
                )
                .is_some_and(|session| session.epoch == owner.token.epoch)
                {
                    write_json_new(
                        &paths.final_path,
                        &json!({
                            "run_id": paths.run_id,
                            "ingress_request_id": request_id,
                            "owner_request_id": request_id,
                            "final_ingress_request_id": request_id,
                            "initial_owner": "relay-a",
                            "ingress": "relay-b",
                            "stopped_owner": "relay-a",
                            "replacement_owner": "relay-c",
                            "same_device": true,
                            "owner_session_replaced": true,
                            "ingress_click_requests": 1,
                        }),
                    )?;
                    witnessed_replacement = true;
                }
            }
        }
        sleep(Duration::from_millis(100)).await;
    }
    Err(fail(
        "timed out waiting for replacement proof or fixture stop",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_relay::http_forward_diagnostics::{HttpExchangeRecord, HttpLiveHopRecord};

    fn live(role: &'static str, id: &str) -> HttpLiveHopRecord {
        HttpLiveHopRecord {
            role,
            request_id: Some(id.to_owned()),
            ..Default::default()
        }
    }

    fn settled(role: &'static str, id: &str) -> RelaySnapshot {
        let mut snapshot = RelaySnapshot::default();
        snapshot.http_forward.exchanges_recorded = 1;
        snapshot.http_forward.exchanges.push(HttpExchangeRecord {
            role,
            request_id: Some(id.to_owned()),
            ..Default::default()
        });
        snapshot
    }

    #[test]
    fn owner_loss_checkpoint_requires_one_matching_live_request() {
        let mut ingress = settled("ingress_remote", "previous");
        let mut owner = settled("owner_peer", "previous");
        assert_eq!(
            baseline(&ingress, &owner).unwrap(),
            Some(BTreeSet::from(["previous".to_owned()]))
        );
        ingress
            .http_forward
            .live_peer_hops
            .push(live("ingress_remote", "click"));
        assert_eq!(baseline(&ingress, &owner).unwrap(), None);
        assert_eq!(held_request(&ingress, &owner).unwrap(), None);
        owner
            .http_forward
            .live_peer_hops
            .push(live("owner_peer", "another"));
        assert!(held_request(&ingress, &owner).is_err());
        owner.http_forward.live_peer_hops[0] = live("owner_peer", "click");
        assert_eq!(
            held_request(&ingress, &owner).unwrap().as_deref(),
            Some("click")
        );
        owner
            .http_forward
            .live_peer_hops
            .push(live("owner_peer", "extra"));
        assert!(held_request(&ingress, &owner).is_err());
    }

    #[test]
    fn owner_loss_checkpoint_rejects_an_incomplete_baseline() {
        let ingress = settled("ingress_remote", "previous");
        let mut owner = settled("owner_peer", "different");
        assert_eq!(baseline(&ingress, &owner).unwrap(), None);
        owner.http_forward.exchanges_recorded = 2;
        assert!(baseline(&ingress, &owner).is_err());
    }
}
