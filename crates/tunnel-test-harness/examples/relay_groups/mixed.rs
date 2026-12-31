//! Verify actual owner placement and service receipts for mixed relay binaries.
use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, atomic::Ordering::Relaxed},
    time::Duration,
};

use chrono::Utc;
use serde_json::{Value, json};
use tokio::time::{sleep, timeout};
use tunnel_catalog::Catalog;

use super::{
    Exit, Group, Outcome, Sample, Targets,
    streams::{self, Front},
};

pub(super) struct Fixture<'a> {
    pub targets: &'a Arc<Targets>,
    pub exits: &'a [Arc<Exit>],
    pub tls: &'a Arc<rustls::ClientConfig>,
    pub candidate: &'a Path,
}

// The regular traffic ledger includes caller drain. Do not let a successful
// probe stand in for an exit that was never exercised during the roll.
pub(super) fn traffic_receipts(
    samples: &[Sample],
    stopped: u64,
    exits: usize,
) -> Outcome<Vec<usize>> {
    let mut counts = vec![0; exits];
    for call in samples.iter().filter(|call| call.offered_at >= stopped) {
        if call.status != 200 {
            return Err("background call failed during mixed roll".to_owned());
        }
        let count = counts
            .get_mut(call.exit)
            .ok_or("background traffic reached a fixed probe exit")?;
        *count += 1;
    }
    if counts.is_empty() || counts.contains(&0) {
        return Err("missing background traffic for a load-balanced exit".to_owned());
    }
    Ok(counts)
}

#[derive(Default)]
pub(super) struct Probes {
    receipts: Vec<Probe>,
    managed_mode_checks: Vec<Value>,
}

struct Probe {
    record: Value,
    admitted: String,
    denied: String,
}

#[derive(Clone, Copy)]
enum Route {
    PriorOnly,
    PriorToCandidate,
    CandidateToPrior,
}

impl Route {
    fn name(self) -> &'static str {
        match self {
            Self::PriorOnly => "prior_to_prior",
            Self::PriorToCandidate => "prior_to_candidate",
            Self::CandidateToPrior => "candidate_to_prior",
        }
    }
}

impl Fixture<'_> {
    async fn route(&self, group: &Group, route: Route) -> Outcome<(usize, usize, usize)> {
        let candidate = |i: usize| group.relays[i].binaries == self.candidate;
        let first_probe = self.exits.len() - group.relays.len();
        loop {
            for (exit_index, exit) in self.exits.iter().enumerate().skip(first_probe) {
                if !exit.ready.load(Relaxed) {
                    continue;
                }
                let Some(claim) = group
                    .catalog
                    .current_owner(group.tenant, exit.device, Utc::now())
                    .await
                    .map_err(|error| format!("reading mixed relay owner: {error}"))?
                else {
                    continue;
                };
                let Some(owner) = group
                    .relays
                    .iter()
                    .position(|relay| relay.name == claim.token.node_id)
                else {
                    continue;
                };
                if owner != exit_index - first_probe {
                    return Err("fixed probe has an unexpected owner".into());
                }
                if candidate(owner) != matches!(route, Route::PriorToCandidate) {
                    continue;
                }
                if let Some(ingress) = (0..group.relays.len()).find(|&i| {
                    i != owner && candidate(i) == matches!(route, Route::CandidateToPrior)
                }) {
                    return Ok((ingress, owner, exit_index));
                }
            }
            sleep(Duration::from_millis(50)).await;
        }
    }

    async fn probe(&self, group: &Group, phase: &str, route: Route) -> Outcome<Probe> {
        let (ingress, owner, exit) = self.route(group, route).await?;
        let front = Front::Exits {
            relays: group.relays.iter().map(|relay| relay.consumer).collect(),
            targets: self.targets.clone(),
            exits: self.exits.to_vec(),
            service: group.service.to_string(),
            token: group.token.clone(),
            tls: self.tls.clone(),
        };
        let admitted = streams::probe_admitted(&front, ingress, exit).await?;
        let (denied, status) =
            streams::probe_denied(&front, ingress, exit, &group.ungranted_token).await?;
        let current = group
            .catalog
            .current_owner(group.tenant, self.exits[exit].device, Utc::now())
            .await
            .map_err(|error| format!("rechecking mixed relay owner: {error}"))?;
        if !current.is_some_and(|claim| claim.token.node_id == group.relays[owner].name) {
            return Err("owner changed during mixed relay probes".into());
        }
        Ok(Probe {
            record: json!({
                "phase": phase, "route": route.name(), "ingress_relay": ingress,
                "owner_relay": owner, "exit": exit, "denied_status": status,
            }),
            admitted,
            denied,
        })
    }
}

impl Probes {
    async fn observe(
        &mut self,
        fixture: &Fixture<'_>,
        group: &Group,
        phase: &str,
        route: Route,
    ) -> Outcome {
        let probe = timeout(Duration::from_secs(30), fixture.probe(group, phase, route))
            .await
            .map_err(|_| format!("{phase} {} timed out", route.name()))??;
        self.receipts.push(probe);
        Ok(())
    }

    pub(super) async fn prior_only(
        &mut self,
        fixture: &Fixture<'_>,
        group: &Group,
        phase: &str,
    ) -> Outcome {
        if group
            .relays
            .iter()
            .any(|relay| relay.binaries == fixture.candidate)
        {
            return Err(format!("candidate relay in prior-only phase {phase}"));
        }
        self.observe(fixture, group, phase, Route::PriorOnly).await
    }

    pub(super) async fn mixed(
        &mut self,
        fixture: &Fixture<'_>,
        group: &mut Group,
        rolled: usize,
    ) -> Outcome {
        let candidate_relays = group
            .relays
            .iter()
            .enumerate()
            .filter_map(|(index, relay)| (relay.binaries == fixture.candidate).then_some(index))
            .collect::<Vec<_>>();
        if rolled == 0
            || rolled >= group.relays.len()
            || !candidate_relays.iter().copied().eq(0..rolled)
        {
            return Err("partial roll installed the wrong relay versions".into());
        }
        for (phase, mode) in [
            ("default_mixed_versions", None),
            ("maintenance", Some("maintenance")),
            ("authorization", Some("authorization")),
            ("returned_to_default_off", Some("off")),
        ] {
            if let Some(mode) = mode {
                group
                    .set_redis_transport_on(&candidate_relays, Some(mode))
                    .await?;
                self.managed_mode_checks.push(json!({
                    "mode": mode,
                    "relays": candidate_relays,
                }));
                if mode == "maintenance" {
                    // Allow the 500 ms device-check and renewal tick to run.
                    sleep(Duration::from_secs(1)).await;
                }
            }
            for route in [Route::PriorToCandidate, Route::CandidateToPrior] {
                self.observe(fixture, group, phase, route).await?;
            }
        }
        group.assert_redis_transport_logs_clean(&candidate_relays)
    }

    // Separate these explicitly checked probes from the existing background
    // workload. Never discard a receipt by prefix or suppress unrelated traffic.
    pub(super) fn reconcile(&self, receipts: &mut HashMap<String, usize>) -> Outcome {
        for probe in &self.receipts {
            if receipts.remove(&probe.admitted) != Some(1) || receipts.contains_key(&probe.denied) {
                return Err("expected one admitted service receipt and no denied receipt".into());
            }
        }
        Ok(())
    }

    pub(super) fn evidence(&self, relays: usize, rolled: usize, traffic: Vec<usize>) -> Value {
        json!({
            "same_disposable_redis": true,
            "answered_per_traffic_exit": traffic,
            "prior_relays": relays - rolled, "candidate_relays": rolled, "relays": relays,
            "lanes": self.receipts.iter().map(|probe| &probe.record).collect::<Vec<_>>(),
            "managed_mode_checks": self.managed_mode_checks,
            "admitted_receipts": self.receipts.len(), "denied_receipts": 0,
            "return_to_off_confirmed_for_every_relay": true,
            "prior_relays_after_rollback": relays,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn background_coverage_excludes_warmup_and_counts_drain() {
        let call = |exit, offered_at, status| Sample {
            exit,
            status,
            offered_at,
            at: offered_at + 10,
            group: 0,
            relay: 0,
            micros: 0,
            refusal: String::new(),
            path: String::new(),
        };
        let mut calls = vec![call(1, 9, 200), call(0, 10, 200)];
        assert!(traffic_receipts(&calls, 10, 2).is_err());
        calls.push(call(1, 11, 200));
        assert_eq!(traffic_receipts(&calls, 10, 2).unwrap(), [1, 1]);
        assert!(traffic_receipts(&calls, 10, 1).is_err());
        calls.push(call(0, 12, 503));
        assert!(traffic_receipts(&calls, 10, 2).is_err());
    }

    #[test]
    fn reconcile_only_exactly_once_probes_and_preserve_all_other_receipts() {
        let probes = Probes {
            receipts: vec![Probe {
                record: Value::Null,
                admitted: "/probe".into(),
                denied: "/denied".into(),
            }],
            managed_mode_checks: Vec::new(),
        };
        for (admitted, denied, valid) in [(1, 0, true), (0, 0, false), (2, 0, false), (1, 1, false)]
        {
            let mut receipts = HashMap::from([("/probe-other".to_owned(), 2)]);
            if admitted > 0 {
                receipts.insert("/probe".into(), admitted);
            }
            if denied > 0 {
                receipts.insert("/denied".into(), denied);
            }
            assert_eq!(probes.reconcile(&mut receipts).is_ok(), valid);
            assert_eq!(receipts.get("/probe-other"), Some(&2));
        }
    }

    #[test]
    fn managed_mode_evidence_names_only_the_candidate_relays() {
        let probes = Probes {
            receipts: Vec::new(),
            managed_mode_checks: vec![
                json!({"mode": "maintenance", "relays": [0]}),
                json!({"mode": "authorization", "relays": [0]}),
                json!({"mode": "off", "relays": [0]}),
            ],
        };
        let evidence = probes.evidence(3, 1, vec![1; 6]);
        assert_eq!(
            evidence["managed_mode_checks"],
            json!([
                {"mode": "maintenance", "relays": [0]},
                {"mode": "authorization", "relays": [0]},
                {"mode": "off", "relays": [0]},
            ])
        );
    }
}
