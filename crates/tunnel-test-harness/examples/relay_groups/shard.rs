//! Opt-in, one shard on loopback. Ownership is sampled on the relay.
//! HTTP work is attributed exactly once, at its consumer ingress. Neither
//! the number of exit holders nor the peer hop adds a relay or a completion.
//!
//! Schema 1 counts offers at admission, submissions at the single Hyper
//! handoff, outcomes at completion and origin receipts against the offer.
//! `offered = admitted + admission_rejected`. `not_sent` includes admission
//! rejections and other failures before submission. `failed = not_sent +
//! failed_after_submit`. `uncertain` counts submitted calls lost without an
//! answer. At each boundary, `pending = pre_submit_pending + in_flight`,
//! including warmup. `late` marks outcomes outside the offer bucket.
//! `sessions_min` uses the relay's test-hooks admission-ready gauge.
//! `shard_drain.controls_ok` covers only this sampled loopback workload.
//! A holder reports changes on the parent observation clock. Changes
//! wholly between reports can still escape observation.

use std::{
    collections::BTreeMap,
    sync::{Arc, OnceLock, atomic::Ordering::Relaxed},
    time::{Duration, Instant},
};

use futures_util::future::join_all;
use serde_json::{Value, json};
use tokio::{
    task::JoinHandle,
    time::{sleep_until, timeout, timeout_at},
};

use super::{Exit, Group, Options, Outcome, Sample, say};
use crate::group::{CALLER_TTL, metrics, metrics_response};

#[path = "shard/accounting.rs"]
mod accounting;
#[path = "shard/observations.rs"]
mod observations;
#[path = "shard/origin.rs"]
mod origin;

pub(super) use accounting::fixed_ports;
pub(crate) use observations::SessionChanges;
pub(super) use origin::Origin;

use accounting::{Answer, Ledger, RELAYS, SECOND_US, TOTAL, Traffic, Window};
use observations::{Health, OFFSETS_MS, Progress, Reading, TIMEOUT_MS};

const WARMUP: usize = 3;
const MAX_CALLS: usize = 1_000_000;

#[derive(Clone, Copy)]
pub(super) struct Config {
    exits: usize,
    rps: usize,
}

impl Config {
    pub(super) fn take(args: &mut BTreeMap<String, String>) -> Outcome<Option<Self>> {
        match args.remove("--shard-samples").as_deref() {
            None | Some("false") => return Ok(None),
            Some("true") if args.contains_key("--seconds") => (),
            _ => return Err("use --shard-samples true with explicit --seconds 2..60".into()),
        }
        let mut target = |flag: &str, default: usize| {
            args.remove(flag)
                .map_or(Some(default), |s| s.parse().ok())
                .filter(|n| *n > 0)
                .ok_or_else(|| format!("{flag} needs a positive integer"))
        };
        Ok(Some(Self {
            exits: target("--target-exits-per-host", 20_000)?,
            rps: target("--target-rps-per-host", 1_000)?,
        }))
    }

    pub(super) fn validate(&self, o: &Options) -> Outcome {
        if o.groups != 1
            || o.relays != RELAYS
            || o.stop != "none"
            || o.held != 0
            || o.linked
            || o.redis_ports.iter().any(|&p| p != 0)
        {
            return Err("shard samples need one loopback group, three relays, one local Redis, no held exits and --stop none".into());
        }
        if !o.samples.is_empty() || !o.witness.is_empty() {
            return Err(
                "shard samples use payload-free stdout without --samples or --witness".into(),
            );
        }
        if !matches!(o.transport.as_str(), "websocket" | "masque" | "masque-h2")
            || o.exits == 0
            || o.rps == 0
            || !o.shares.iter().any(|&s| s != 0)
            || !(2..=60).contains(&o.seconds)
            || !(1..=60).contains(&o.patience)
            || Self::capacity(o) > MAX_CALLS
        {
            return Err("shard samples need a supported transport, positive exits, shares and rps, 2..60 seconds, 1..60 patience and at most 1000000 call slots".into());
        }
        Ok(())
    }

    fn capacity(o: &Options) -> usize {
        // Include warmup, initial ticks and jitter. Exhaustion is an
        // instrumentation error, never a silently dropped offer.
        (o.seconds as usize + WARMUP + 2)
            .saturating_mul(o.rps)
            .saturating_add(RELAYS)
    }

    fn facts(self, window: Window, options: &Options, callers: usize) -> Value {
        let per_relay = std::array::from_fn::<_, RELAYS, _>(|n| {
            callers / RELAYS + usize::from(n < callers % RELAYS)
        });
        json!({
            "schema": 1, "scope": "loopback", "relays": RELAYS, "seconds": window.seconds,
            "profile": "echo", "target_exits_per_host": self.exits, "target_rps_per_host": self.rps,
            "start_ms": window.start_ms, "end_ms": window.end_ms(), "warmup_seconds": WARMUP,
            "exits": options.exits, "requested_rps": options.rps, "callers_per_relay": per_relay,
            "transport": options.transport, "placement": format!("{:?}", options.placement).to_ascii_lowercase(),
            "requested_exit_processes": options.processes, "shares": options.shares,
            "http": "HTTP/1.1 GET", "request_body_bytes": 0, "response": "exact path",
            "selection": "random exit", "attribution": "ingress", "patience_seconds": options.patience,
            "patience_from": "offer", "identity": "registered device Host", "caller_retries": 0,
            "sessions": "sampled active data carriers without rotation",
            "sample_offsets_ms": OFFSETS_MS, "sample_timeout_ms": TIMEOUT_MS,
        })
    }

    pub(super) fn trial(
        &self,
        options: &Options,
        start: Instant,
        exits: &[Arc<Exit>],
    ) -> Arc<Trial> {
        Arc::new(Trial {
            config: *self,
            start,
            window: OnceLock::new(),
            calls: Ledger::new(
                Self::capacity(options),
                exits
                    .iter()
                    .map(|exit| format!("{}.invalid", exit.device))
                    .collect(),
                options.patience * SECOND_US,
            ),
        })
    }
}

/// Fail before registering exits if the relay binary lacks the opt-in
/// observation. These setup scrapes never contribute to a measured slot.
pub(super) async fn require_observer(group: &Group) -> Outcome {
    let replies = join_all(group.relays.iter().map(metrics)).await;
    for (relay, reply) in replies.into_iter().enumerate() {
        let series =
            reply.ok_or_else(|| format!("relay {relay} metrics unavailable before shard trial"))?;
        if !series
            .iter()
            .any(|(name, _)| name == observations::ADMISSION_READY)
        {
            return Err(format!(
                "relay {relay} lacks the shard observation, build tunnel-relay with --features test-hooks"
            ));
        }
    }
    Ok(())
}

pub struct Trial {
    config: Config,
    start: Instant,
    window: OnceLock<Window>,
    calls: Ledger,
}

impl Trial {
    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    fn deadline(&self, ms: u64) -> tokio::time::Instant {
        (self.start + Duration::from_millis(ms)).into()
    }

    pub(super) fn begin(&self, options: &Options, callers: usize, exits: &[Arc<Exit>]) -> Outcome {
        let window = Window {
            start_ms: self.now_ms() + WARMUP as u64 * 1_000,
            seconds: options.seconds as usize,
        };
        // This clock started before the fixture issued its whole-second
        // token. Allow for truncation, setup and the last request's drain.
        if Duration::from_millis(window.end_ms()) + drain_timeout(options) + Duration::from_secs(1)
            >= CALLER_TTL
        {
            return Err("caller credential may expire before the shard trial drains".into());
        }
        self.window
            .set(window)
            .map_err(|_| "shard trial already started")?;
        if !exits.iter().all(|exit| exit.shard_changes.arm(window))
            || self.now_ms() >= window.start_ms
        {
            return Err("could not arm all shard observers before the window".into());
        }
        say("shard_window", self.config.facts(window, options, callers));
        Ok(())
    }

    pub fn offer(&self, relay: usize, seed: u64, admitted: bool) -> Option<u64> {
        let us = self.start.elapsed().as_micros() as u64;
        if us >= self.window.get()?.end_ms() * 1_000 {
            return None;
        }
        self.calls.offer(relay, seed, us, admitted)
    }

    pub fn expires(&self, id: u64) -> tokio::time::Instant {
        (self.start + Duration::from_micros(self.calls.expires_us(id))).into()
    }

    pub fn submit(&self, id: u64, exit: usize) -> bool {
        self.calls
            .submit(id, self.start.elapsed().as_micros() as u64, exit)
    }

    fn answer(sample: &Sample) -> Answer {
        match sample.status {
            200 => Answer::Echo(sample.exit), // Caller::ask already checked the entire body.
            1 => Answer::Wrong,
            0 if sample.exit == usize::MAX => Answer::Full,
            0 if sample.refusal == "not connected" => Answer::NotConnected,
            0 if sample.refusal == "expired" => Answer::Expired,
            0 => Answer::Lost,
            _ => Answer::Refused,
        }
    }

    pub fn finish(&self, id: u64, sample: &Sample) {
        let us = self.start.elapsed().as_micros() as u64;
        self.calls.finish(id, us, Self::answer(sample));
    }

    async fn observe(
        &self,
        group: &Group,
        exits: &[Arc<Exit>],
        from: u64,
        progress: &mut Progress,
    ) -> [Health; RELAYS + 1] {
        let mut rounds = [[None; RELAYS]; 2];
        let mut online = [0; 2];
        for (slot, offset) in OFFSETS_MS.into_iter().enumerate() {
            let due = from + offset;
            sleep_until(self.deadline(due)).await;
            let cutoff = self.deadline(due + TIMEOUT_MS);
            if self.now_ms() >= due + TIMEOUT_MS {
                continue;
            }
            online[slot] = exits.iter().filter(|exit| exit.ready.load(Relaxed)).count();
            let reads = group.relays.iter().map(|relay| async move {
                let response = timeout_at(cutoff, metrics_response(relay)).await.ok()??;
                Reading::parse(&response, due, self.now_ms())
            });
            let readings = join_all(reads).await;
            // join_all preserves indices, including a timeout in the middle.
            rounds[slot].copy_from_slice(&readings);
        }
        progress.summarize(rounds, online)
    }
}

fn drain_timeout(options: &Options) -> Duration {
    // Up to 3 s to the next caller tick. Dial is inside patience.
    Duration::from_secs(options.patience + 4)
}

pub(super) async fn drain(callers: Vec<JoinHandle<()>>, limit: Duration) -> bool {
    let aborts: Vec<_> = callers.iter().map(JoinHandle::abort_handle).collect();
    let mut joined = Box::pin(join_all(callers));
    match timeout(limit, &mut joined).await {
        Ok(results) => results.iter().all(Result::is_ok),
        Err(_) => {
            for handle in aborts {
                handle.abort();
            }
            let _ = joined.await;
            false
        }
    }
}

fn traffic(row: &Traffic) -> Value {
    json!({
        "offered": row.offered, "admitted": row.admitted, "submitted": row.submitted,
        "admission_rejected": row.offered - row.admitted,
        "verified": row.micros.len(), "failed": row.failed(),
        "failed_after_submit": row.failed_after_submit(), "uncertain": row.uncertain,
        "in_flight_start": row.in_flight_start, "in_flight_end": row.in_flight_end,
        "pre_submit_pending_start": row.pending_start - row.in_flight_start,
        "pre_submit_pending_end": row.pending_end - row.in_flight_end,
        "lost": row.lost, "rejected": row.rejected, "invalid": row.invalid,
        "expired": row.expired, "not_sent": row.not_sent, "late": row.late,
        "pending_start": row.pending_start, "pending_end": row.pending_end,
        "p50_us": row.percentile(50), "p95_us": row.percentile(95), "p99_us": row.percentile(99),
        "origin_receipts_for_offers": row.receipts, "duplicate_receipts": row.duplicates,
        "unverified_receipts_for_offers": row.unverified_receipts,
        "identity_mismatches": row.identity_mismatches,
    })
}

fn second(window: Window, index: usize, relay: usize, health: Health, row: &Traffic) -> Value {
    let start = window.start_ms + index as u64 * 1_000;
    let mut facts = traffic(row);
    facts["schema"] = json!(1);
    facts["group"] = json!(0);
    if relay != TOTAL {
        facts["relay"] = json!(relay);
    }
    facts["second"] = json!(index);
    facts["start_ms"] = json!(start);
    facts["end_ms"] = json!(start + 1_000);
    facts["ready"] = json!(health.ready);
    facts["sessions_min"] = json!(health.sessions_min);
    facts["samples"] = json!(health.samples);
    facts["observed_ms"] = json!(health.observed_ms);
    facts
}

pub(super) async fn measure(
    options: &Options,
    group: &Group,
    exits: &[Arc<Exit>],
    trial: Arc<Trial>,
    callers: Vec<JoinHandle<()>>,
    origin: Origin,
    stop_exits: impl Future<Output = bool>,
) -> Outcome {
    let window = *trial.window.get().expect("trial armed before callers");
    let mut progress = Progress::default();
    let mut health = Vec::with_capacity(window.seconds);
    let work = async {
        for index in 0..window.seconds {
            let from = window.start_ms + index as u64 * 1_000;
            health.push(trial.observe(group, exits, from, &mut progress).await);
        }
        sleep_until(trial.deadline(window.end_ms())).await;
        let callers_joined = drain(callers, drain_timeout(options)).await;
        (callers_joined, stop_exits.await)
    };
    let ((callers_joined, exits_joined), origin_joined) = origin.during(&trial, work).await;
    // Read only after both kinds of transition writer have joined.
    let session_changes = exits
        .iter()
        .filter(|exit| exit.shard_changes.seen())
        .count();
    let joined = callers_joined && exits_joined && origin_joined;
    // Require exclusive access too. A detached writer cannot silently race
    // final accounting even if a join is accidentally removed in the future.
    let mut trial = Arc::try_unwrap(trial).map_err(|_| "shard ledger still has writers")?;
    let rows = trial.calls.rows(window);
    let targets_met = health.iter().enumerate().all(|(index, readings)| {
        observations::meets_targets(
            readings,
            &rows[index + 1],
            trial.config.exits,
            trial.config.rps,
        )
    });
    for (index, readings) in health.into_iter().enumerate() {
        for (relay, reading) in readings.into_iter().enumerate() {
            let event = if relay == TOTAL {
                "shard_aggregate"
            } else {
                "shard_second"
            };
            say(
                event,
                second(window, index, relay, reading, &rows[index + 1][relay]),
            );
        }
    }
    let tail = &rows[window.seconds + 1];
    let outside = |relay: usize| {
        json!({
            "relay": (relay != TOTAL).then_some(relay),
            "warmup": traffic(&rows[0][relay]), "drain": traffic(&tail[relay]),
        })
    };
    let errors = trial.calls.errors.load(Relaxed);
    let controls_ok =
        targets_met && session_changes == 0 && observations::clean_drain(&rows, joined, errors);
    say(
        "shard_drain",
        json!({
            "schema": 1, "group": 0, "joined": joined, "accounting_errors": errors,
            "callers_joined": callers_joined, "exits_joined": exits_joined, "origin_joined": origin_joined,
            "targets_met": targets_met, "controls_ok": controls_ok, "scope": "loopback",
            "exits_with_observed_session_changes": session_changes,
            "relays": (0..RELAYS).map(outside).collect::<Vec<_>>(), "aggregate": outside(TOTAL),
        }),
    );
    if !controls_ok {
        return Err("loopback shard controls failed, see shard_second and shard_drain".into());
    }
    Ok(())
}

#[cfg(test)]
#[path = "shard/contract_tests.rs"]
mod contract_tests;
#[cfg(test)]
#[path = "shard/fixture_tests.rs"]
mod fixture_tests;
