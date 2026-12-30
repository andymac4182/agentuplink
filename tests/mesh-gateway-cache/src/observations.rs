//! Per-request counters and output shared by all synthetic scenarios.
use crate::gateway::GatewayError;
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::time::Instant;

#[derive(Default)]
pub(super) struct Counters {
    pub(super) origin_reads: AtomicU64,
    pub(super) origin_writes: AtomicU64,
    pub(super) origin_failures: AtomicU64,
    pub(super) peer_reads: AtomicU64,
    pub(super) peer_hits: AtomicU64,
    pub(super) peer_errors: AtomicU64,
    pub(super) peer_writes: AtomicU64,
    pub(super) corrupt_peer_replies: AtomicU64,
    pub(super) authorization_checks: AtomicU64,
    pub(super) authorization_denials: AtomicU64,
    pub(super) app_verifications: AtomicU64,
    pub(super) mesh_verifications: AtomicU64,
}

impl Counters {
    pub(super) fn reset(&self) {
        for counter in [
            &self.origin_reads,
            &self.origin_writes,
            &self.origin_failures,
            &self.peer_reads,
            &self.peer_hits,
            &self.peer_errors,
            &self.peer_writes,
            &self.corrupt_peer_replies,
            &self.authorization_checks,
            &self.authorization_denials,
            &self.app_verifications,
            &self.mesh_verifications,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
    }

    fn snapshot(&self) -> CounterSnapshot {
        CounterSnapshot {
            origin_reads: self.origin_reads.load(Ordering::Relaxed),
            origin_writes: self.origin_writes.load(Ordering::Relaxed),
            origin_failures: self.origin_failures.load(Ordering::Relaxed),
            peer_reads: self.peer_reads.load(Ordering::Relaxed),
            peer_hits: self.peer_hits.load(Ordering::Relaxed),
            peer_errors: self.peer_errors.load(Ordering::Relaxed),
            peer_writes: self.peer_writes.load(Ordering::Relaxed),
            corrupt_peer_replies: self.corrupt_peer_replies.load(Ordering::Relaxed),
            authorization_checks: self.authorization_checks.load(Ordering::Relaxed),
            authorization_denials: self.authorization_denials.load(Ordering::Relaxed),
            app_verifications: self.app_verifications.load(Ordering::Relaxed),
            mesh_verifications: self.mesh_verifications.load(Ordering::Relaxed),
        }
    }
}

#[derive(Clone, Copy, Default)]
struct CounterSnapshot {
    origin_reads: u64,
    origin_writes: u64,
    origin_failures: u64,
    peer_reads: u64,
    peer_hits: u64,
    peer_errors: u64,
    peer_writes: u64,
    corrupt_peer_replies: u64,
    authorization_checks: u64,
    authorization_denials: u64,
    app_verifications: u64,
    mesh_verifications: u64,
}

#[derive(Default)]
pub(super) struct Outcomes {
    pub(super) successes: u64,
    pub(super) expected_rejections: u64,
    pub(super) cancelled: u64,
    pub(super) coordination_followers: u64,
    pub(super) coordination_capacity: u64,
}

#[derive(Default)]
pub(super) struct CaseRecord {
    operations: u64,
    outcomes: Outcomes,
    elapsed_ns: u64,
    latency_p50_ns: u64,
    latency_p95_ns: u64,
    latency_p99_ns: u64,
    counters: CounterSnapshot,
    correct: bool,
}

impl Outcomes {
    pub(super) fn finish(
        self,
        started: Instant,
        latencies: &mut [u64],
        counters: &Counters,
        correct: bool,
    ) -> CaseRecord {
        let elapsed_ns = nanos(started.elapsed());
        let operations = latencies.len() as u64;
        let accounted = self.successes + self.expected_rejections + self.cancelled;
        latencies.sort_unstable();
        let percentile = |p: usize| {
            let rank = (latencies.len() * p).div_ceil(100);
            latencies
                .get(rank.saturating_sub(1))
                .copied()
                .unwrap_or_default()
        };
        CaseRecord {
            operations,
            outcomes: self,
            elapsed_ns,
            latency_p50_ns: percentile(50),
            latency_p95_ns: percentile(95),
            latency_p99_ns: percentile(99),
            counters: counters.snapshot(),
            correct: correct && operations != 0 && operations == accounted,
        }
    }
}

pub(super) fn nanos(duration: Duration) -> u64 {
    duration.as_nanos().min(u64::MAX as u128) as u64
}

pub(super) type CaseResult = Result<CaseRecord, CaseFailure>;

pub(super) enum CaseFailure {
    Setup,
    WrongValue,
    Application(GatewayError),
}

impl From<()> for CaseFailure {
    fn from(_: ()) -> Self {
        Self::Setup
    }
}

impl From<GatewayError> for CaseFailure {
    fn from(error: GatewayError) -> Self {
        Self::Application(error)
    }
}

pub(super) fn emit_case(name: &'static str, seed: u64, result: CaseResult, failed: &mut bool) {
    let record = match result {
        Ok(record) => record,
        Err(error) => {
            match error {
                CaseFailure::Setup => eprintln!("{name} setup failed"),
                CaseFailure::WrongValue => eprintln!("{name} returned an unexpected value"),
                CaseFailure::Application(error) => eprintln!("{name} failed with {error:?}"),
            }
            *failed = true;
            CaseRecord::default()
        }
    };
    *failed |= !record.correct;
    let throughput = if record.elapsed_ns == 0 {
        0.0
    } else {
        record.operations as f64 * 1_000_000_000.0 / record.elapsed_ns as f64
    };
    let status = if record.correct { "passed" } else { "failed" };
    println!(
        "{{\"schema\":\"mesh-gateway-cache/v1\",\"case\":\"{name}\",\"status\":\"{status}\",\"seed\":{seed},\"operations\":{},\"successes\":{},\"expected_rejections\":{},\"cancelled\":{},\"coordination_followers\":{},\"coordination_capacity\":{},\"origin_reads\":{},\"origin_writes\":{},\"origin_failures\":{},\"peer_reads\":{},\"peer_hits\":{},\"peer_errors\":{},\"peer_writes\":{},\"corrupt_peer_replies\":{},\"authorization_checks\":{},\"authorization_denials\":{},\"app_verifications\":{},\"mesh_verifications\":{},\"elapsed_ns\":{},\"latency_p50_ns\":{},\"latency_p95_ns\":{},\"latency_p99_ns\":{},\"throughput_ops_per_sec\":{throughput:.3},\"correct\":{}}}",
        record.operations,
        record.outcomes.successes,
        record.outcomes.expected_rejections,
        record.outcomes.cancelled,
        record.outcomes.coordination_followers,
        record.outcomes.coordination_capacity,
        record.counters.origin_reads,
        record.counters.origin_writes,
        record.counters.origin_failures,
        record.counters.peer_reads,
        record.counters.peer_hits,
        record.counters.peer_errors,
        record.counters.peer_writes,
        record.counters.corrupt_peer_replies,
        record.counters.authorization_checks,
        record.counters.authorization_denials,
        record.counters.app_verifications,
        record.counters.mesh_verifications,
        record.elapsed_ns,
        record.latency_p50_ns,
        record.latency_p95_ns,
        record.latency_p99_ns,
        record.correct,
    );
}

pub(super) fn sample(started: Instant, samples: &mut Vec<u64>) {
    samples.push(nanos(started.elapsed()));
}
