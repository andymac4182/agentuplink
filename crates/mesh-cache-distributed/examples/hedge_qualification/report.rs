//! Turn verified observations into JSON outside the measured requests.
use mesh_test_support::measurement::MeasurementRecord;
use serde_json::{Value, json};

use super::HEDGE_AFTER;

pub(super) struct Operation {
    pub(super) id: u64,
    pub(super) primary_peer: String,
    pub(super) alternate_peer: String,
    pub(super) winner_peer: String,
    pub(super) winner_latency_ns: u64,
    pub(super) primary_start_ns: u64,
    pub(super) alternate_start_ns: Option<u64>,
    pub(super) attempts: usize,
    pub(super) logical_bytes: u64,
    pub(super) peer_payload_bytes_received: u64,
    pub(super) loser_bytes_before_cancel: u64,
    pub(super) loser_bytes_after_cancel: u64,
    pub(super) origin_calls: usize,
    pub(super) attempt_limit: usize,
    pub(super) concurrency_limit: usize,
    pub(super) peak_peer_concurrency: usize,
    pub(super) canceled_attempts: usize,
    pub(super) stages_created: usize,
    pub(super) stages_dropped: usize,
}

impl Operation {
    fn as_json(&self) -> Value {
        let order: &[&str] = if self.alternate_start_ns.is_some() {
            &["primary", "alternate"]
        } else {
            &["primary"]
        };
        json!({
            "start_order": order,
            "id": self.id,
            "primary_peer": self.primary_peer,
            "alternate_peer": self.alternate_peer,
            "winner_peer": self.winner_peer,
            "winner_latency_ns": self.winner_latency_ns,
            "primary_start_ns": self.primary_start_ns,
            "alternate_start_ns": self.alternate_start_ns,
            "attempts": self.attempts,
            "logical_bytes": self.logical_bytes,
            "peer_payload_bytes_received": self.peer_payload_bytes_received,
            "loser_bytes_before_cancel": self.loser_bytes_before_cancel,
            "loser_bytes_after_cancel": self.loser_bytes_after_cancel,
            "origin_calls": self.origin_calls,
            "attempt_limit": self.attempt_limit,
            "concurrency_limit": self.concurrency_limit,
            "peak_peer_concurrency": self.peak_peer_concurrency,
            "canceled_attempts": self.canceled_attempts,
            "stages_created": self.stages_created,
            "stages_dropped": self.stages_dropped,
            "stage_cleanup_verified": self.stages_created == self.stages_dropped,
        })
    }
}

#[derive(Default)]
struct Totals {
    attempts: usize,
    logical_bytes: u64,
    peer_bytes: u64,
    before_cancel: u64,
    after_cancel: u64,
    origin_calls: usize,
    canceled_attempts: usize,
    peak_concurrency: usize,
    stages_created: usize,
    stages_dropped: usize,
}

impl Totals {
    fn wasted_bytes(&self) -> u64 {
        self.peer_bytes - self.logical_bytes
    }
}

pub(super) struct Run {
    repeat: u32,
    p50_ns: Option<u64>,
    trace: String,
    operations: Vec<Operation>,
    totals: Totals,
}

impl Run {
    pub(super) fn new(
        repeat: u32,
        p50_ns: Option<u64>,
        trace: String,
        operations: Vec<Operation>,
    ) -> Self {
        let mut totals = Totals::default();
        for op in &operations {
            totals.attempts += op.attempts;
            totals.logical_bytes += op.logical_bytes;
            totals.peer_bytes += op.peer_payload_bytes_received;
            totals.before_cancel += op.loser_bytes_before_cancel;
            totals.after_cancel += op.loser_bytes_after_cancel;
            totals.origin_calls += op.origin_calls;
            totals.canceled_attempts += op.canceled_attempts;
            totals.peak_concurrency = totals.peak_concurrency.max(op.peak_peer_concurrency);
            totals.stages_created += op.stages_created;
            totals.stages_dropped += op.stages_dropped;
        }
        Self {
            repeat,
            p50_ns,
            trace,
            operations,
            totals,
        }
    }

    pub(super) fn to_json_line(&self, record: &MeasurementRecord) -> String {
        let totals = &self.totals;
        json!({
            "schema_version": 1,
            "record_type": "hedge_observation",
            "scenario": record.plan.scenario,
            "seed": record.metadata.seed,
            "repeat": self.repeat,
            "variant": record.plan.variant,
            "match_id": record.plan.match_id,
            "load_model": "closed_loop",
            "load_concurrency": 1,
            "hedge_after_ms": HEDGE_AFTER.as_millis(),
            "p50_latency_ns": self.p50_ns,
            "p95_latency_ns": record.summary.latency.p95_ns,
            "attempts": totals.attempts,
            "logical_bytes": totals.logical_bytes,
            "peer_payload_bytes_received": totals.peer_bytes,
            "wasted_peer_payload_bytes": totals.wasted_bytes(),
            "loser_bytes_before_cancel": totals.before_cancel,
            "loser_bytes_after_cancel": totals.after_cancel,
            "origin_calls": totals.origin_calls,
            "peak_peer_concurrency": totals.peak_concurrency,
            "canceled_attempts": totals.canceled_attempts,
            "stages_created": totals.stages_created,
            "stages_dropped": totals.stages_dropped,
            "stage_cleanup_verified": totals.stages_created == totals.stages_dropped,
            "fault_schedule_trace": self.trace,
            "operations": self.operations.iter().map(Operation::as_json).collect::<Vec<_>>(),
        })
        .to_string()
    }
}

pub(super) fn tradeoff_json(
    scenario: &str,
    seed: u64,
    unhedged: &[Run],
    hedged: &[Run],
) -> Result<String, String> {
    if unhedged.len() != hedged.len() || unhedged.is_empty() {
        return Err("missing matched hedge repeats".into());
    }
    let mut pairs = Vec::with_capacity(unhedged.len());
    for (baseline, candidate) in unhedged.iter().zip(hedged) {
        if baseline.repeat != candidate.repeat
            || baseline.operations.len() != candidate.operations.len()
        {
            return Err(format!("unmatched hedge repeat {}", baseline.repeat));
        }
        let before = &baseline.totals;
        let after = &candidate.totals;
        let delta = baseline
            .p50_ns
            .zip(candidate.p50_ns)
            .map(|(base, hedge)| i128::from(hedge) - i128::from(base));
        pairs.push(json!({
            "repeat": baseline.repeat,
            "unhedged_p50_latency_ns": baseline.p50_ns,
            "hedged_p50_latency_ns": candidate.p50_ns,
            "hedged_minus_unhedged_p50_ns": delta,
            "unhedged_wasted_peer_payload_bytes": before.wasted_bytes(),
            "hedged_wasted_peer_payload_bytes": after.wasted_bytes(),
            "unhedged_loser_bytes_before_cancel": before.before_cancel,
            "hedged_loser_bytes_before_cancel": after.before_cancel,
            "hedged_loser_bytes_after_cancel": after.after_cancel,
            "unhedged_duplicate_attempts": before.attempts - baseline.operations.len(),
            "hedged_duplicate_attempts": after.attempts - candidate.operations.len(),
            "unhedged_origin_calls": before.origin_calls,
            "hedged_origin_calls": after.origin_calls,
        }));
    }
    Ok(json!({
        "schema_version": 1,
        "record_type": "hedge_latency_waste_tradeoff",
        "scenario": scenario,
        "seed": seed,
        "match_id": format!("mesh-hedge-354-{scenario}"),
        "load_model": "closed_loop",
        "load_concurrency": 1,
        "operations_per_repeat": unhedged[0].operations.len(),
        "pairs": pairs,
    })
    .to_string())
}
