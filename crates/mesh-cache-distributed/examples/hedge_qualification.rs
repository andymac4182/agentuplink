//! Matched synthetic measurement of hedged and unhedged verified peer reads.
//!
//! The example exercises Engine's production peer scheduler and the production
//! incremental staging verifier without a relay, Redis, or network sockets.
#![forbid(unsafe_code)]

use std::{
    env,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, SyncSender},
    },
    task::{Context, Poll},
    thread,
    time::{Duration, Instant as StdInstant},
};

use bytes::Bytes;
use mesh_cache_distributed::{
    Hit, MemoryStore, Store,
    engine::{Engine, EngineConfig, Maintenance, NoCoordination, PeerBackend},
    peers::{Placement, SchedulerConfig},
    stream::{Verifier, verify_to_stage},
};
use mesh_test_support::{
    fault_schedule::{FaultSchedule, FaultScheduleRun, FaultTrace},
    measurement::{
        LoadModel, LogicalOperation, MeasurementCollector, MeasurementPlan, MeasurementRecord,
        OperationOutcome, compare_matched,
    },
    qualification::{FixtureAvailability, FixtureRecord, RunMetadata, Verdict},
};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::Notify,
    time::{self, Instant},
};

const HEDGE_AFTER: Duration = Duration::from_millis(40);
const PEER_DEADLINE: Duration = Duration::from_millis(250);
const READ_DEADLINE: Duration = Duration::from_millis(300);
const SCHEDULE_TIMEOUT: Duration = Duration::from_secs(10);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(1);
const PEER_PAYLOAD_CHUNK: usize = 1024;
const MAX_ROUNDS: u32 = 5;
const MIN_OPERATIONS: u64 = 4;
const MAX_OPERATIONS: u64 = 32;
const MIN_PAYLOAD_BYTES: u64 = 2048;
const MAX_PAYLOAD_BYTES: u64 = 65_536;
const KEY: &[u8] = b"synthetic/immutable/hedge-object-v1";

#[derive(Clone, Copy)]
struct Scenario {
    name: &'static str,
    primary_first_byte: Duration,
    primary_midstream: Duration,
    slow: bool,
}

const SCENARIOS: [Scenario; 3] = [
    Scenario {
        name: "fast-primary-control",
        primary_first_byte: Duration::ZERO,
        primary_midstream: Duration::ZERO,
        slow: false,
    },
    Scenario {
        name: "first-byte-stall",
        primary_first_byte: Duration::from_millis(120),
        primary_midstream: Duration::ZERO,
        slow: true,
    },
    Scenario {
        name: "midstream-stall",
        primary_first_byte: Duration::from_millis(1),
        primary_midstream: Duration::from_millis(120),
        slow: true,
    },
];

struct Args {
    seed: u64,
    rounds: u32,
    operations: u64,
    payload_bytes: u64,
    output: Option<String>,
    revision: String,
    toolchain: String,
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("hedge qualification failed: {error}");
        std::process::exit(2);
    }
}

async fn run() -> Result<(), String> {
    let args = Args::parse()?;
    let metadata = RunMetadata {
        seed: args.seed,
        revision: args.revision.clone(),
        toolchain: args.toolchain.clone(),
        features: vec!["hedge-qualification".to_owned()],
        environment: std::collections::BTreeMap::from([
            ("os".to_owned(), env::consts::OS.to_owned()),
            ("arch".to_owned(), env::consts::ARCH.to_owned()),
            (
                "available_parallelism".to_owned(),
                thread::available_parallelism()
                    .map_or(1, usize::from)
                    .to_string(),
            ),
            (
                "ci".to_owned(),
                env::var("CI").unwrap_or_else(|_| "false".to_owned()),
            ),
        ]),
    };
    let fixtures = vec![FixtureRecord {
        name: "synthetic_verified_peer_stages".to_owned(),
        required: true,
        status: FixtureAvailability::Available,
        reason: None,
    }];

    let mut output = String::new();
    for scenario in SCENARIOS {
        let match_id = format!("mesh-hedge-354-{}", scenario.name);
        let mut unhedged_records = Vec::with_capacity(args.rounds as usize);
        let mut hedged_records = Vec::with_capacity(args.rounds as usize);
        let mut unhedged_observations = Vec::with_capacity(args.rounds as usize);
        let mut hedged_observations = Vec::with_capacity(args.rounds as usize);

        for repeat in 0..args.rounds {
            let variants = if repeat.is_multiple_of(2) {
                [false, true]
            } else {
                [true, false]
            };
            for hedged in variants {
                let variant = if hedged { "hedged" } else { "unhedged" };
                let (record, observation) = run_variant(
                    &args, &metadata, &fixtures, scenario, &match_id, variant, repeat, hedged,
                )
                .await?;
                if hedged {
                    hedged_records.push(record);
                    hedged_observations.push(observation);
                } else {
                    unhedged_records.push(record);
                    unhedged_observations.push(observation);
                }
            }
        }

        let comparison = compare_matched(&unhedged_records, &hedged_records)?;
        assert_slow_hedge_improves_latency(scenario, &unhedged_records, &hedged_records)?;
        let tradeoff = tradeoff_json(
            scenario,
            args.seed,
            &unhedged_records,
            &hedged_records,
            &unhedged_observations,
            &hedged_observations,
        )?;
        let mut runs = unhedged_observations
            .iter()
            .map(|observation| {
                let record = unhedged_records
                    .iter()
                    .find(|record| record.plan.repeat == observation.repeat)
                    .expect("matched observation has a measurement record");
                (record, observation)
            })
            .chain(hedged_observations.iter().map(|observation| {
                let record = hedged_records
                    .iter()
                    .find(|record| record.plan.repeat == observation.repeat)
                    .expect("matched observation has a measurement record");
                (record, observation)
            }))
            .collect::<Vec<_>>();
        runs.sort_by(
            |(left_record, left_observation), (right_record, right_observation)| {
                left_record
                    .plan
                    .repeat
                    .cmp(&right_record.plan.repeat)
                    .then_with(|| left_observation.variant.cmp(&right_observation.variant))
            },
        );
        for (record, observation) in runs {
            output.push_str(&record.to_json_line());
            output.push('\n');
            output.push_str(&observation.to_json_line());
            output.push('\n');
        }
        output.push_str(&comparison.to_json_line());
        output.push('\n');
        output.push_str(&tradeoff);
        output.push('\n');
    }

    if let Some(path) = args.output {
        std::fs::write(&path, output)
            .map_err(|error| format!("could not write JSONL to {path}: {error}"))?;
    } else {
        use io::Write as _;
        io::stdout()
            .write_all(output.as_bytes())
            .map_err(|error| format!("could not write JSONL: {error}"))?;
    }
    Ok(())
}

async fn run_variant(
    args: &Args,
    metadata: &RunMetadata,
    fixtures: &[FixtureRecord],
    scenario: Scenario,
    match_id: &str,
    variant: &str,
    repeat: u32,
    hedged: bool,
) -> Result<(MeasurementRecord, HedgeRunObservation), String> {
    let attempt_limit = 2usize;
    let concurrency_limit = if hedged { 2usize } else { 1usize };
    let ordered_peers = Placement::new(1, args.seed)
        .map_err(|error| error.to_string())?
        .select_count(KEY, ["replica-a".to_owned(), "replica-b".to_owned()], 2);
    let primary_peer = ordered_peers[0].clone();
    let alternate_peer = ordered_peers[1].clone();
    let schedule = StartSchedule::new(
        schedule_seed(args.seed, repeat, 0),
        args.operations as usize,
        hedged && scenario.slow,
    )?;
    let mut operations = Vec::with_capacity(args.operations as usize);
    for operation_id in 0..args.operations {
        let index = operation_id as usize;
        let payload_bytes = synthetic_payload(
            args.seed,
            scenario.name,
            operation_id,
            args.payload_bytes as usize,
        );
        let payload = Arc::<[u8]>::from(payload_bytes.clone());
        let digest: [u8; 32] = Sha256::digest(&payload).into();
        let stats = Arc::new(OperationStats::default());
        let origin_calls = Arc::new(AtomicUsize::new(0));
        let primary_expiry = Instant::now() + Duration::from_secs(600);
        let alternate_expiry = primary_expiry + Duration::from_secs(1);
        let peer_backend = SyntheticPeers {
            primary_peer: primary_peer.clone(),
            alternate_peer: alternate_peer.clone(),
            primary_first_byte: scenario.primary_first_byte,
            primary_midstream: scenario.primary_midstream,
            stats: Arc::clone(&stats),
            payload,
            digest,
            primary_expiry,
            alternate_expiry,
            primary_gate: Some(Arc::clone(&schedule.primary_gates[index])),
            alternate_gate: schedule
                .alternate_gates
                .as_ref()
                .map(|gates| Arc::clone(&gates[index])),
            peer_stage_timeout: PEER_DEADLINE,
        };
        let mut engine_config = EngineConfig::default();
        engine_config.read_timeout = READ_DEADLINE;
        engine_config.peer_timeout = PEER_DEADLINE;
        engine_config.replication_factor = 1;
        engine_config.placement_seed = args.seed;
        engine_config.scheduler = SchedulerConfig {
            max_attempts: attempt_limit,
            max_concurrency: concurrency_limit,
            max_candidates: 2,
            hedge_min: HEDGE_AFTER,
            hedge_max: HEDGE_AFTER,
            ..SchedulerConfig::default()
        };
        let (engine, maintenance) = Engine::new(
            engine_config,
            empty_store()?,
            empty_store()?,
            CountingOrigin {
                calls: Arc::clone(&origin_calls),
            },
            peer_backend,
        )
        .map_err(|error| error.to_string())?;
        operations.push(PreparedOperation {
            engine,
            _maintenance: maintenance,
            stats,
            origin_calls,
            payload: payload_bytes,
            primary_peer: primary_peer.clone(),
            alternate_peer: alternate_peer.clone(),
            primary_expiry,
            alternate_expiry,
            attempt_limit,
            concurrency_limit,
        });
    }

    let plan = measurement_plan(
        args,
        scenario,
        match_id,
        variant,
        repeat,
        hedged,
        attempt_limit,
        concurrency_limit,
    );
    let mut collector = MeasurementCollector::new(plan.clone())?;
    collector.observe_in_flight(1);
    let mut operation_observations = Vec::with_capacity(operations.len());

    for (operation_id, operation) in operations.into_iter().enumerate() {
        let submitted_at = StdInstant::now();
        operation
            .stats
            .submitted_at
            .set(submitted_at)
            .map_err(|_| "operation submission time was already set".to_owned())?;
        let result = operation
            .engine
            .get_verified(KEY, |value| value == operation.payload.as_slice())
            .await
            .map_err(|error| format!("{} operation {operation_id}: {error}", scenario.name))?;
        let completed_at = StdInstant::now();
        let hit = result.ok_or_else(|| {
            format!(
                "{} operation {operation_id} returned no verified replica",
                scenario.name
            )
        })?;
        if hit.value.as_ref() != operation.payload.as_slice() {
            return Err(format!(
                "{} operation {operation_id} returned incorrect logical bytes",
                scenario.name
            ));
        }
        let winner = if hit.expires_at == operation.primary_expiry {
            Role::Primary
        } else if hit.expires_at == operation.alternate_expiry {
            Role::Alternate
        } else {
            return Err(format!(
                "{} operation {operation_id} did not return a tagged replica hit",
                scenario.name
            ));
        };
        let winner_latency = completed_at.duration_since(submitted_at);
        if winner_latency >= READ_DEADLINE {
            return Err(format!(
                "{} operation {operation_id} exceeded the {READ_DEADLINE:?} read deadline",
                scenario.name
            ));
        }

        wait_for_cleanup(&operation.stats).await?;
        let attempts = operation.stats.attempts.load(Ordering::Acquire);
        let peer_peak = operation.stats.peak_concurrency.load(Ordering::Acquire);
        if attempts > operation.attempt_limit {
            return Err(format!(
                "{} operation {operation_id} made {attempts} attempts, above {}",
                scenario.name, operation.attempt_limit
            ));
        }
        if peer_peak > operation.concurrency_limit {
            return Err(format!(
                "{} operation {operation_id} reached peer concurrency {peer_peak}, above {}",
                scenario.name, operation.concurrency_limit
            ));
        }

        let primary = &operation.stats.peers[Role::Primary.index()];
        let alternate = &operation.stats.peers[Role::Alternate.index()];
        let primary_start_ns = optional_counter(&primary.started_ns);
        let alternate_start_ns = optional_counter(&alternate.started_ns);
        let Some(primary_start_ns) = primary_start_ns else {
            return Err(format!(
                "{} operation {operation_id} never started the intended primary",
                scenario.name
            ));
        };
        if let Some(alternate_start_ns) = alternate_start_ns {
            if alternate_start_ns < primary_start_ns {
                return Err(format!(
                    "{} operation {operation_id} started the alternate before the primary",
                    scenario.name
                ));
            }
            if hedged && scenario.slow && alternate_start_ns < duration_ns(HEDGE_AFTER) {
                return Err(format!(
                    "{} operation {operation_id} started the hedge before its delay",
                    scenario.name
                ));
            }
        }
        let should_start_alternate = hedged && scenario.slow;
        if alternate_start_ns.is_some() != should_start_alternate {
            return Err(format!(
                "{} operation {operation_id} alternate start did not match the expected control",
                scenario.name
            ));
        }
        let expected_winner = if should_start_alternate {
            Role::Alternate
        } else {
            Role::Primary
        };
        if winner != expected_winner {
            return Err(format!(
                "{} operation {operation_id} returned {winner:?}; expected {expected_winner:?}",
                scenario.name
            ));
        }
        let expected_attempts = if should_start_alternate { 2 } else { 1 };
        if attempts != expected_attempts {
            return Err(format!(
                "{} operation {operation_id} made {attempts} attempts; expected {expected_attempts}",
                scenario.name
            ));
        }
        let expected_peak_concurrency = expected_attempts;
        if peer_peak != expected_peak_concurrency {
            return Err(format!(
                "{} operation {operation_id} reached peer concurrency {peer_peak}; expected {expected_peak_concurrency}",
                scenario.name
            ));
        }
        let canceled_attempts = primary
            .canceled
            .load(Ordering::Acquire)
            .saturating_add(alternate.canceled.load(Ordering::Acquire));
        let expected_canceled = usize::from(should_start_alternate);
        if canceled_attempts != expected_canceled {
            return Err(format!(
                "{} operation {operation_id} released {canceled_attempts} canceled attempts; expected {expected_canceled}",
                scenario.name
            ));
        }
        let loser = if winner == Role::Primary {
            alternate
        } else {
            primary
        };
        let loser_before_cancel = loser.bytes_received.load(Ordering::Acquire);
        let loser_after_cancel = loser.bytes_after_cancel.load(Ordering::Acquire);
        if loser_after_cancel != 0 {
            return Err(format!(
                "{} operation {operation_id} received {loser_after_cancel} loser bytes after cancellation",
                scenario.name
            ));
        }
        if hedged && scenario.name == "first-byte-stall" && loser_before_cancel != 0 {
            return Err(format!(
                "{} operation {operation_id} received losing bytes before the first-byte stall released",
                scenario.name
            ));
        }
        if hedged
            && scenario.name == "midstream-stall"
            && loser_before_cancel != PEER_PAYLOAD_CHUNK as u64
        {
            return Err(format!(
                "{} operation {operation_id} expected one losing chunk before cancellation, got {loser_before_cancel}",
                scenario.name
            ));
        }
        let stages_created = operation.stats.stages_created.load(Ordering::Acquire);
        let stages_dropped = operation.stats.stages_dropped.load(Ordering::Acquire);
        if stages_created != stages_dropped || stages_created != attempts {
            return Err(format!(
                "{} operation {operation_id} staged {stages_created} attempts but released {stages_dropped} stages",
                scenario.name
            ));
        }
        let origin_calls = operation.origin_calls.load(Ordering::Acquire);
        if origin_calls != 0 {
            return Err(format!(
                "{} operation {operation_id} made {origin_calls} origin calls despite a healthy replica",
                scenario.name
            ));
        }
        let logical_bytes = operation.payload.len() as u64;
        let peer_payload_bytes = primary
            .bytes_received
            .load(Ordering::Acquire)
            .saturating_add(alternate.bytes_received.load(Ordering::Acquire));
        let duplicate_attempts = attempts.saturating_sub(1);
        collector
            .record(LogicalOperation {
                id: operation_id as u64,
                submitted_at,
                completed_at,
                queue_delay: None,
                outcome: OperationOutcome::Verified,
                attempts: attempts as u32,
                retries: attempts.saturating_sub(1) as u32,
                duplicate_attempts: duplicate_attempts as u32,
                corrupt_responses: 0,
                attempted_wire_bytes: None,
                useful_bytes: logical_bytes,
            })
            .map_err(|error| format!("recording {} measurement: {error}", scenario.name))?;

        operation_observations.push(HedgeOperationObservation {
            id: operation_id as u64,
            primary_peer: operation.primary_peer,
            alternate_peer: operation.alternate_peer,
            winner_peer: winner.label().to_owned(),
            winner_latency_ns: duration_ns(winner_latency),
            primary_start_ns,
            alternate_start_ns,
            attempts,
            logical_bytes,
            peer_payload_bytes_received: peer_payload_bytes,
            loser_bytes_before_cancel: loser_before_cancel,
            loser_bytes_after_cancel: loser_after_cancel,
            origin_calls,
            attempt_limit: operation.attempt_limit,
            concurrency_limit: operation.concurrency_limit,
            peak_peer_concurrency: peer_peak,
            canceled_attempts,
            stages_created,
            stages_dropped,
        });
    }

    let fault_schedule_trace = schedule.finish()?;
    let summary = collector.finish()?;
    let record = MeasurementRecord::new(metadata.clone(), fixtures.to_vec(), plan, summary)?;
    if record.verdict() != Verdict::Passed {
        return Err(record
            .failure()
            .unwrap_or_else(|| "measurement did not pass its sample gate".to_owned()));
    }
    let observation = HedgeRunObservation {
        scenario: scenario.name.to_owned(),
        repeat,
        variant: variant.to_owned(),
        match_id: match_id.to_owned(),
        seed: args.seed,
        p50_latency_ns: record.summary.latency.p50_ns,
        p95_latency_ns: record.summary.latency.p95_ns,
        fault_schedule_trace,
        operations: operation_observations,
    };
    Ok((record, observation))
}

fn assert_slow_hedge_improves_latency(
    scenario: Scenario,
    unhedged: &[MeasurementRecord],
    hedged: &[MeasurementRecord],
) -> Result<(), String> {
    if !scenario.slow {
        return Ok(());
    }
    for baseline in unhedged {
        let candidate = hedged
            .iter()
            .find(|record| record.plan.repeat == baseline.plan.repeat)
            .ok_or_else(|| format!("missing hedged repeat {}", baseline.plan.repeat))?;
        let (Some(unhedged_p50), Some(hedged_p50)) = (
            baseline.summary.latency.p50_ns,
            candidate.summary.latency.p50_ns,
        ) else {
            return Err(format!(
                "{} repeat {} has no sufficient latency samples",
                scenario.name, baseline.plan.repeat
            ));
        };
        if hedged_p50 >= unhedged_p50 {
            return Err(format!(
                "{} repeat {} did not improve p50 latency: hedged {hedged_p50} ns, unhedged {unhedged_p50} ns",
                scenario.name, baseline.plan.repeat
            ));
        }
    }
    Ok(())
}

fn measurement_plan(
    args: &Args,
    scenario: Scenario,
    match_id: &str,
    variant: &str,
    repeat: u32,
    hedged: bool,
    attempt_limit: usize,
    concurrency_limit: usize,
) -> MeasurementPlan {
    use std::collections::BTreeMap;

    MeasurementPlan {
        scenario: scenario.name.to_owned(),
        operation_class: "verified_peer_read".to_owned(),
        load: LoadModel::ClosedLoop { concurrency: 1 },
        warmup: Duration::ZERO,
        duration: Duration::from_secs(30),
        timeout: Duration::from_secs(60),
        max_operations: args.operations,
        max_attempts_per_operation: 2,
        payload_bytes: args.payload_bytes,
        connection_count: 0,
        connection_reuse: false,
        minimum_latency_samples: args.operations,
        impairment: BTreeMap::from([
            (
                "primary_first_byte_delay_ms".to_owned(),
                scenario.primary_first_byte.as_millis().to_string(),
            ),
            (
                "primary_midstream_stall_ms".to_owned(),
                scenario.primary_midstream.as_millis().to_string(),
            ),
            ("alternate_first_byte_delay_ms".to_owned(), "1".to_owned()),
            ("alternate_midstream_stall_ms".to_owned(), "0".to_owned()),
            (
                "hedge_after_ms".to_owned(),
                HEDGE_AFTER.as_millis().to_string(),
            ),
            (
                "peer_deadline_ms".to_owned(),
                PEER_DEADLINE.as_millis().to_string(),
            ),
            (
                "read_deadline_ms".to_owned(),
                READ_DEADLINE.as_millis().to_string(),
            ),
        ]),
        resource_limits: BTreeMap::from([
            ("max_peer_attempts".to_owned(), "2".to_owned()),
            ("max_peer_concurrency".to_owned(), "2".to_owned()),
            (
                "max_payload_bytes".to_owned(),
                MAX_PAYLOAD_BYTES.to_string(),
            ),
            ("max_stage_resources".to_owned(), "2".to_owned()),
        ]),
        fixture_control: BTreeMap::from([
            ("hedging_enabled".to_owned(), hedged.to_string()),
            (
                "max_attempts_configured".to_owned(),
                attempt_limit.to_string(),
            ),
            (
                "max_concurrency_configured".to_owned(),
                concurrency_limit.to_string(),
            ),
        ]),
        match_id: Some(match_id.to_owned()),
        variant: variant.to_owned(),
        repeat,
    }
}

struct PreparedOperation {
    engine: TestEngine,
    _maintenance: Maintenance<SyntheticPeers>,
    stats: Arc<OperationStats>,
    origin_calls: Arc<AtomicUsize>,
    payload: Vec<u8>,
    primary_peer: String,
    alternate_peer: String,
    primary_expiry: Instant,
    alternate_expiry: Instant,
    attempt_limit: usize,
    concurrency_limit: usize,
}

type TestEngine = Engine<MemoryStore, MemoryStore, CountingOrigin, SyntheticPeers, NoCoordination>;

fn empty_store() -> Result<MemoryStore, String> {
    MemoryStore::new(8, 8, MAX_PAYLOAD_BYTES as usize * 2)
        .map_err(|error| format!("could not create private memory tier: {error}"))
}

#[derive(Clone)]
struct CountingOrigin {
    calls: Arc<AtomicUsize>,
}

impl Store for CountingOrigin {
    type Error = io::Error;

    async fn get(&self, _key: &[u8]) -> Result<Option<Hit>, Self::Error> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(None)
    }

    async fn put(&self, _key: &[u8], _value: &[u8], _ttl: Duration) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn invalidate(&self, _key: &[u8]) -> Result<(), Self::Error> {
        Ok(())
    }
}

struct SyntheticPeers {
    primary_peer: String,
    alternate_peer: String,
    primary_first_byte: Duration,
    primary_midstream: Duration,
    stats: Arc<OperationStats>,
    payload: Arc<[u8]>,
    digest: [u8; 32],
    primary_expiry: Instant,
    alternate_expiry: Instant,
    primary_gate: Option<Arc<StartGate>>,
    alternate_gate: Option<Arc<StartGate>>,
    peer_stage_timeout: Duration,
}

impl PeerBackend for SyntheticPeers {
    type Peer = String;
    type Error = io::Error;

    async fn candidates(&self, _key: &[u8]) -> Result<Vec<Self::Peer>, Self::Error> {
        Ok(vec![self.primary_peer.clone(), self.alternate_peer.clone()])
    }

    async fn get(&self, peer: Self::Peer, _key: Bytes) -> Result<Option<Hit>, Self::Error> {
        let (role, gate, first_byte_delay, midstream_stall, expires_at) =
            if peer == self.primary_peer {
                (
                    Role::Primary,
                    self.primary_gate.clone(),
                    self.primary_first_byte,
                    self.primary_midstream,
                    self.primary_expiry,
                )
            } else if peer == self.alternate_peer {
                (
                    Role::Alternate,
                    self.alternate_gate.clone(),
                    Duration::from_millis(1),
                    Duration::ZERO,
                    self.alternate_expiry,
                )
            } else {
                return Err(io::Error::other("scheduler selected an unknown peer"));
            };
        let mut attempt = AttemptGuard::start(Arc::clone(&self.stats), role);
        if let Some(gate) = gate {
            gate.wait_for_start().await?;
        }
        let reader = ReplicaReader::new(
            Arc::clone(&self.payload),
            Arc::clone(&self.stats),
            role,
            first_byte_delay,
            midstream_stall,
        );
        let stage = CountingStage::new(Arc::clone(&self.stats));
        let deadline = Instant::now() + self.peer_stage_timeout;
        let verified = verify_to_stage(
            reader,
            stage,
            DigestVerifier::new(self.digest),
            self.payload.len() as u64,
            self.payload.len() as u64,
            deadline,
        )
        .await
        .map_err(|error| io::Error::other(error.to_string()))?;
        if verified.bytes_written() != self.payload.len() as u64 {
            return Err(io::Error::other("verified stage had an unexpected length"));
        }
        let mut stage = verified.into_inner();
        let value = Bytes::from(std::mem::take(&mut stage.bytes));
        drop(stage);
        attempt.finish();
        Ok(Some(Hit { value, expires_at }))
    }

    async fn put(&self, _peer: &Self::Peer, _key: &[u8], _hit: Hit) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn advertise(
        &self,
        _peer: &Self::Peer,
        _key: &[u8],
        _expires_at: Instant,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Role {
    Primary,
    Alternate,
}

impl Role {
    fn index(self) -> usize {
        match self {
            Self::Primary => 0,
            Self::Alternate => 1,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Alternate => "alternate",
        }
    }
}

#[derive(Default)]
struct PeerCounters {
    started_ns: AtomicU64,
    bytes_received: AtomicU64,
    bytes_after_cancel: AtomicU64,
    canceled: AtomicUsize,
    canceled_flag: AtomicBool,
}

#[derive(Default)]
struct OperationStats {
    submitted_at: OnceLock<StdInstant>,
    attempts: AtomicUsize,
    active: AtomicUsize,
    peak_concurrency: AtomicUsize,
    peers: [PeerCounters; 2],
    stages_created: AtomicUsize,
    stages_dropped: AtomicUsize,
}

impl OperationStats {
    fn peer_started(&self, role: Role) {
        let submitted_at = *self
            .submitted_at
            .get()
            .expect("operation time is set before its peer starts");
        self.peers[role.index()].started_ns.store(
            duration_ns(submitted_at.elapsed()).max(1),
            Ordering::Release,
        );
        self.attempts.fetch_add(1, Ordering::Relaxed);
        let active = self.active.fetch_add(1, Ordering::AcqRel) + 1;
        atomic_max(&self.peak_concurrency, active);
    }

    fn received(&self, role: Role, bytes: usize) {
        let counters = &self.peers[role.index()];
        if counters.canceled_flag.load(Ordering::Acquire) {
            counters
                .bytes_after_cancel
                .fetch_add(bytes as u64, Ordering::Relaxed);
        } else {
            counters
                .bytes_received
                .fetch_add(bytes as u64, Ordering::Relaxed);
        }
    }
}

struct AttemptGuard {
    stats: Arc<OperationStats>,
    role: Role,
    finished: bool,
}

impl AttemptGuard {
    fn start(stats: Arc<OperationStats>, role: Role) -> Self {
        stats.peer_started(role);
        Self {
            stats,
            role,
            finished: false,
        }
    }

    fn finish(&mut self) {
        self.finished = true;
    }
}

impl Drop for AttemptGuard {
    fn drop(&mut self) {
        if !self.finished {
            let counters = &self.stats.peers[self.role.index()];
            counters.canceled_flag.store(true, Ordering::Release);
            counters.canceled.fetch_add(1, Ordering::Relaxed);
        }
        self.stats.active.fetch_sub(1, Ordering::AcqRel);
    }
}

struct CountingStage {
    stats: Arc<OperationStats>,
    bytes: Vec<u8>,
}

impl CountingStage {
    fn new(stats: Arc<OperationStats>) -> Self {
        stats.stages_created.fetch_add(1, Ordering::Relaxed);
        Self {
            stats,
            bytes: Vec::new(),
        }
    }
}

impl AsyncWrite for CountingStage {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.bytes.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Drop for CountingStage {
    fn drop(&mut self) {
        self.stats.stages_dropped.fetch_add(1, Ordering::Release);
    }
}

struct DigestVerifier {
    hash: Sha256,
    expected: [u8; 32],
}

impl DigestVerifier {
    fn new(expected: [u8; 32]) -> Self {
        Self {
            hash: Sha256::new(),
            expected,
        }
    }
}

impl Verifier for DigestVerifier {
    fn update(&mut self, chunk: &[u8]) {
        self.hash.update(chunk);
    }

    fn finish(self) -> bool {
        self.hash.finalize()[..] == self.expected
    }
}

struct ReplicaReader {
    bytes: Arc<[u8]>,
    stats: Arc<OperationStats>,
    role: Role,
    offset: usize,
    first_byte_delay: Duration,
    midstream_stall: Duration,
    first_byte_sleep: Option<Pin<Box<time::Sleep>>>,
    midstream_sleep: Option<Pin<Box<time::Sleep>>>,
    first_byte_ready: bool,
    midstream_ready: bool,
}

impl ReplicaReader {
    fn new(
        bytes: Arc<[u8]>,
        stats: Arc<OperationStats>,
        role: Role,
        first_byte_delay: Duration,
        midstream_stall: Duration,
    ) -> Self {
        Self {
            bytes,
            stats,
            role,
            offset: 0,
            first_byte_delay,
            midstream_stall,
            first_byte_sleep: None,
            midstream_sleep: None,
            first_byte_ready: false,
            midstream_ready: false,
        }
    }
}

impl Unpin for ReplicaReader {}

impl AsyncRead for ReplicaReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.first_byte_ready {
            if poll_delay(&mut this.first_byte_sleep, this.first_byte_delay, cx).is_pending() {
                return Poll::Pending;
            }
            this.first_byte_ready = true;
        }
        if this.offset >= PEER_PAYLOAD_CHUNK
            && this.offset < this.bytes.len()
            && !this.midstream_ready
        {
            if poll_delay(&mut this.midstream_sleep, this.midstream_stall, cx).is_pending() {
                return Poll::Pending;
            }
            this.midstream_ready = true;
        }
        if this.offset == this.bytes.len() {
            return Poll::Ready(Ok(()));
        }
        let chunk_end = (this.offset + PEER_PAYLOAD_CHUNK).min(this.bytes.len());
        let count = (chunk_end - this.offset).min(output.remaining());
        if count == 0 {
            return Poll::Ready(Ok(()));
        }
        let end = this.offset + count;
        output.put_slice(&this.bytes[this.offset..end]);
        this.stats.received(this.role, count);
        this.offset = end;
        Poll::Ready(Ok(()))
    }
}

fn poll_delay(
    sleep: &mut Option<Pin<Box<time::Sleep>>>,
    delay: Duration,
    cx: &mut Context<'_>,
) -> Poll<()> {
    if delay.is_zero() {
        return Poll::Ready(());
    }
    let timer = sleep.get_or_insert_with(|| Box::pin(time::sleep(delay)));
    if timer.as_mut().poll(cx).is_ready() {
        *sleep = None;
        Poll::Ready(())
    } else {
        Poll::Pending
    }
}

struct StartGate {
    request: SyncSender<()>,
    state: AtomicU8,
    notify: Notify,
}

impl StartGate {
    fn new() -> (Arc<Self>, mpsc::Receiver<()>) {
        let (request, receiver) = mpsc::sync_channel(1);
        (
            Arc::new(Self {
                request,
                state: AtomicU8::new(0),
                notify: Notify::new(),
            }),
            receiver,
        )
    }

    async fn wait_for_start(&self) -> Result<(), io::Error> {
        self.request
            .try_send(())
            .map_err(|error| io::Error::other(format!("fault gate request failed: {error}")))?;
        loop {
            match self.state.load(Ordering::Acquire) {
                1 => return Ok(()),
                2 => return Err(io::Error::other("fault schedule rejected peer start")),
                _ => self.notify.notified().await,
            }
        }
    }

    fn release(&self, succeeded: bool) {
        self.state
            .store(if succeeded { 1 } else { 2 }, Ordering::Release);
        self.notify.notify_one();
    }
}

struct StartSchedule {
    primary_gates: Vec<Arc<StartGate>>,
    alternate_gates: Option<Vec<Arc<StartGate>>>,
    workers: Vec<thread::JoinHandle<Result<(), String>>>,
    controller: thread::JoinHandle<Result<FaultTrace, String>>,
    planned: FaultTrace,
}

impl StartSchedule {
    fn new(seed: u64, operations: usize, include_alternate: bool) -> Result<Self, String> {
        let mut schedule = FaultSchedule::new(seed);
        for dependency in ["peer-deadline", "first-byte-delay", "midstream-stall"] {
            schedule
                .note_real_time_dependency(dependency)
                .map_err(|error| error.to_string())?;
        }
        for operation in 0..operations {
            schedule
                .push_step("primary", format!("request-{operation}"))
                .map_err(|error| error.to_string())?;
            if include_alternate {
                schedule
                    .push_step("alternate", format!("request-{operation}"))
                    .map_err(|error| error.to_string())?;
            }
        }
        let planned = schedule.trace();
        let step_count = planned.steps().len();
        let mut run = schedule.start();
        let (primary_gates, primary_worker) =
            schedule_gate_sequence(&mut run, "primary", operations)?;
        let (alternate_gates, alternate_worker) = if include_alternate {
            let (gates, worker) = schedule_gate_sequence(&mut run, "alternate", operations)?;
            (Some(gates), Some(worker))
        } else {
            (None, None)
        };
        let controller = thread::Builder::new()
            .name("hedge-fault-schedule".to_owned())
            .spawn(move || {
                for _ in 0..step_count {
                    run.release_next(SCHEDULE_TIMEOUT)
                        .map_err(|error| error.to_string())?;
                }
                run.finish().map_err(|error| error.to_string())
            })
            .map_err(|error| format!("could not start fault schedule: {error}"))?;
        let mut workers = vec![primary_worker];
        if let Some(worker) = alternate_worker {
            workers.push(worker);
        }
        Ok(Self {
            primary_gates,
            alternate_gates,
            workers,
            controller,
            planned,
        })
    }

    fn finish(self) -> Result<String, String> {
        let mut worker_error = None;
        for participant in self.workers {
            match participant.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    worker_error.get_or_insert(error);
                }
                Err(_) => {
                    worker_error
                        .get_or_insert_with(|| "fault schedule participant panicked".to_owned());
                }
            }
        }
        let observed = self
            .controller
            .join()
            .map_err(|_| "fault schedule controller panicked".to_owned())??;
        if let Some(error) = worker_error {
            return Err(error);
        }
        if observed != self.planned {
            return Err("observed fault schedule differs from its replay plan".to_owned());
        }
        Ok(observed.to_text())
    }
}

fn schedule_gate_sequence(
    run: &mut FaultScheduleRun,
    name: &'static str,
    operations: usize,
) -> Result<(Vec<Arc<StartGate>>, thread::JoinHandle<Result<(), String>>), String> {
    let participant = run
        .participant(name, SCHEDULE_TIMEOUT)
        .map_err(|error| error.to_string())?;
    let mut gates = Vec::with_capacity(operations);
    let mut receivers = Vec::with_capacity(operations);
    for _ in 0..operations {
        let (gate, receiver) = StartGate::new();
        gates.push(gate);
        receivers.push(receiver);
    }
    let worker_gates = gates.clone();
    let worker = thread::Builder::new()
        .name(format!("hedge-fault-{name}"))
        .spawn(move || {
            for (index, (receiver, gate)) in receivers.into_iter().zip(worker_gates).enumerate() {
                let result = receiver
                    .recv_timeout(SCHEDULE_TIMEOUT)
                    .map_err(|error| format!("{name} request {index} was not reached: {error}"))
                    .and_then(|()| {
                        participant
                            .step(format!("request-{index}"))
                            .map_err(|error| error.to_string())
                    });
                gate.release(result.is_ok());
                result?;
            }
            Ok(())
        })
        .map_err(|error| format!("could not start {name} schedule participant: {error}"))?;
    Ok((gates, worker))
}

struct HedgeOperationObservation {
    id: u64,
    primary_peer: String,
    alternate_peer: String,
    winner_peer: String,
    winner_latency_ns: u64,
    primary_start_ns: Option<u64>,
    alternate_start_ns: Option<u64>,
    attempts: usize,
    logical_bytes: u64,
    peer_payload_bytes_received: u64,
    loser_bytes_before_cancel: u64,
    loser_bytes_after_cancel: u64,
    origin_calls: usize,
    attempt_limit: usize,
    concurrency_limit: usize,
    peak_peer_concurrency: usize,
    canceled_attempts: usize,
    stages_created: usize,
    stages_dropped: usize,
}

struct HedgeRunObservation {
    scenario: String,
    repeat: u32,
    variant: String,
    match_id: String,
    seed: u64,
    p50_latency_ns: Option<u64>,
    p95_latency_ns: Option<u64>,
    fault_schedule_trace: String,
    operations: Vec<HedgeOperationObservation>,
}

impl HedgeRunObservation {
    fn attempts(&self) -> usize {
        self.operations
            .iter()
            .map(|operation| operation.attempts)
            .sum()
    }

    fn logical_bytes(&self) -> u64 {
        self.operations
            .iter()
            .map(|operation| operation.logical_bytes)
            .sum()
    }

    fn peer_payload_bytes(&self) -> u64 {
        self.operations
            .iter()
            .map(|operation| operation.peer_payload_bytes_received)
            .sum()
    }

    fn loser_bytes_before(&self) -> u64 {
        self.operations
            .iter()
            .map(|operation| operation.loser_bytes_before_cancel)
            .sum()
    }

    fn loser_bytes_after(&self) -> u64 {
        self.operations
            .iter()
            .map(|operation| operation.loser_bytes_after_cancel)
            .sum()
    }

    fn origin_calls(&self) -> usize {
        self.operations
            .iter()
            .map(|operation| operation.origin_calls)
            .sum()
    }

    fn canceled_attempts(&self) -> usize {
        self.operations
            .iter()
            .map(|operation| operation.canceled_attempts)
            .sum()
    }

    fn peak_concurrency(&self) -> usize {
        self.operations
            .iter()
            .map(|operation| operation.peak_peer_concurrency)
            .max()
            .unwrap_or_default()
    }

    fn stages_created(&self) -> usize {
        self.operations
            .iter()
            .map(|operation| operation.stages_created)
            .sum()
    }

    fn stages_dropped(&self) -> usize {
        self.operations
            .iter()
            .map(|operation| operation.stages_dropped)
            .sum()
    }

    fn to_json_line(&self) -> String {
        let operations = self
            .operations
            .iter()
            .map(operation_json)
            .collect::<Vec<_>>()
            .join(",");
        let wasted = self
            .peer_payload_bytes()
            .saturating_sub(self.logical_bytes());
        format!(
            "{{\"schema_version\":1,\"record_type\":\"hedge_observation\",\"scenario\":{},\"seed\":{},\"repeat\":{},\"variant\":{},\"match_id\":{},\"load_model\":\"closed_loop\",\"load_concurrency\":1,\"hedge_after_ms\":{},\"p50_latency_ns\":{},\"p95_latency_ns\":{},\"attempts\":{},\"logical_bytes\":{},\"peer_payload_bytes_received\":{},\"wasted_peer_payload_bytes\":{},\"loser_bytes_before_cancel\":{},\"loser_bytes_after_cancel\":{},\"origin_calls\":{},\"peak_peer_concurrency\":{},\"canceled_attempts\":{},\"stages_created\":{},\"stages_dropped\":{},\"stage_cleanup_verified\":{},\"fault_schedule_trace\":{},\"operations\":[{operations}]}}",
            json_string(&self.scenario),
            self.seed,
            self.repeat,
            json_string(&self.variant),
            json_string(&self.match_id),
            HEDGE_AFTER.as_millis(),
            json_option_u64(self.p50_latency_ns),
            json_option_u64(self.p95_latency_ns),
            self.attempts(),
            self.logical_bytes(),
            self.peer_payload_bytes(),
            wasted,
            self.loser_bytes_before(),
            self.loser_bytes_after(),
            self.origin_calls(),
            self.peak_concurrency(),
            self.canceled_attempts(),
            self.stages_created(),
            self.stages_dropped(),
            self.stages_created() == self.stages_dropped(),
            json_string(&self.fault_schedule_trace),
        )
    }
}

fn operation_json(operation: &HedgeOperationObservation) -> String {
    let start_order = match operation.alternate_start_ns {
        Some(_) => "[\"primary\",\"alternate\"]",
        None => "[\"primary\"]",
    };
    format!(
        "{{\"id\":{},\"primary_peer\":{},\"alternate_peer\":{},\"start_order\":{},\"winner_peer\":{},\"winner_latency_ns\":{},\"primary_start_ns\":{},\"alternate_start_ns\":{},\"attempts\":{},\"attempt_limit\":{},\"concurrency_limit\":{},\"peak_peer_concurrency\":{},\"logical_bytes\":{},\"peer_payload_bytes_received\":{},\"loser_bytes_before_cancel\":{},\"loser_bytes_after_cancel\":{},\"origin_calls\":{},\"canceled_attempts\":{},\"stages_created\":{},\"stages_dropped\":{},\"stage_cleanup_verified\":{}}}",
        operation.id,
        json_string(&operation.primary_peer),
        json_string(&operation.alternate_peer),
        start_order,
        json_string(&operation.winner_peer),
        operation.winner_latency_ns,
        json_option_u64(operation.primary_start_ns),
        json_option_u64(operation.alternate_start_ns),
        operation.attempts,
        operation.attempt_limit,
        operation.concurrency_limit,
        operation.peak_peer_concurrency,
        operation.logical_bytes,
        operation.peer_payload_bytes_received,
        operation.loser_bytes_before_cancel,
        operation.loser_bytes_after_cancel,
        operation.origin_calls,
        operation.canceled_attempts,
        operation.stages_created,
        operation.stages_dropped,
        operation.stages_created == operation.stages_dropped,
    )
}

fn tradeoff_json(
    scenario: Scenario,
    seed: u64,
    unhedged_records: &[MeasurementRecord],
    hedged_records: &[MeasurementRecord],
    unhedged: &[HedgeRunObservation],
    hedged: &[HedgeRunObservation],
) -> Result<String, String> {
    let mut pairs = Vec::with_capacity(unhedged.len());
    for baseline in unhedged {
        let candidate = hedged
            .iter()
            .find(|observation| observation.repeat == baseline.repeat)
            .ok_or_else(|| format!("missing hedged repeat {}", baseline.repeat))?;
        let baseline_record = unhedged_records
            .iter()
            .find(|record| record.plan.repeat == baseline.repeat)
            .ok_or_else(|| format!("missing unhedged measurement {}", baseline.repeat))?;
        let candidate_record = hedged_records
            .iter()
            .find(|record| record.plan.repeat == baseline.repeat)
            .ok_or_else(|| format!("missing hedged measurement {}", baseline.repeat))?;
        let base_p50 = baseline_record.summary.latency.p50_ns;
        let hedge_p50 = candidate_record.summary.latency.p50_ns;
        let delta = base_p50
            .zip(hedge_p50)
            .map(|(base, hedge)| hedge as i128 - base as i128);
        pairs.push(format!(
            "{{\"repeat\":{},\"unhedged_p50_latency_ns\":{},\"hedged_p50_latency_ns\":{},\"hedged_minus_unhedged_p50_ns\":{},\"unhedged_wasted_peer_payload_bytes\":{},\"hedged_wasted_peer_payload_bytes\":{},\"unhedged_loser_bytes_before_cancel\":{},\"hedged_loser_bytes_before_cancel\":{},\"hedged_loser_bytes_after_cancel\":{},\"unhedged_duplicate_attempts\":{},\"hedged_duplicate_attempts\":{},\"unhedged_origin_calls\":{},\"hedged_origin_calls\":{}}}",
            baseline.repeat,
            json_option_u64(base_p50),
            json_option_u64(hedge_p50),
            delta.map_or_else(|| "null".to_owned(), |value| value.to_string()),
            baseline.peer_payload_bytes().saturating_sub(baseline.logical_bytes()),
            candidate.peer_payload_bytes().saturating_sub(candidate.logical_bytes()),
            baseline.loser_bytes_before(),
            candidate.loser_bytes_before(),
            candidate.loser_bytes_after(),
            baseline.attempts().saturating_sub(baseline.operations.len()),
            candidate.attempts().saturating_sub(candidate.operations.len()),
            baseline.origin_calls(),
            candidate.origin_calls(),
        ));
    }
    Ok(format!(
        "{{\"schema_version\":1,\"record_type\":\"hedge_latency_waste_tradeoff\",\"scenario\":{},\"seed\":{},\"match_id\":{},\"load_model\":\"closed_loop\",\"load_concurrency\":1,\"operations_per_repeat\":{},\"pairs\":[{}]}}",
        json_string(scenario.name),
        seed,
        json_string(&format!("mesh-hedge-354-{}", scenario.name)),
        unhedged.first().map_or(0, |run| run.operations.len()),
        pairs.join(","),
    ))
}

async fn wait_for_cleanup(stats: &OperationStats) -> Result<(), String> {
    time::timeout(CLEANUP_TIMEOUT, async {
        loop {
            if stats.active.load(Ordering::Acquire) == 0
                && stats.stages_created.load(Ordering::Acquire)
                    == stats.stages_dropped.load(Ordering::Acquire)
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .map_err(|_| {
        "loser request or private stage did not release before cleanup deadline".to_owned()
    })
}

fn optional_counter(counter: &AtomicU64) -> Option<u64> {
    match counter.load(Ordering::Acquire) {
        0 => None,
        value => Some(value),
    }
}

fn atomic_max(target: &AtomicUsize, candidate: usize) {
    let mut observed = target.load(Ordering::Relaxed);
    while observed < candidate {
        match target.compare_exchange_weak(
            observed,
            candidate,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(current) => observed = current,
        }
    }
}

fn synthetic_payload(seed: u64, scenario: &str, operation: u64, length: usize) -> Vec<u8> {
    let mut state = seed ^ operation.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for byte in scenario.bytes() {
        state = state.rotate_left(7) ^ u64::from(byte);
        state = state.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    }
    (0..length)
        .map(|index| {
            state ^= state >> 30;
            state = state.wrapping_mul(0xbf58_476d_1ce4_e5b9);
            state ^= state >> 27;
            state = state.wrapping_mul(0x94d0_49bb_1331_11eb);
            state ^= state >> 31;
            (state ^ index as u64) as u8
        })
        .collect()
}

fn schedule_seed(seed: u64, repeat: u32, operation: u64) -> u64 {
    seed ^ (u64::from(repeat).wrapping_mul(0x9e37_79b9_7f4a_7c15))
        ^ operation.wrapping_mul(0xbf58_476d_1ce4_e5b9)
}

fn duration_ns(duration: Duration) -> u64 {
    duration.as_nanos().min(u128::from(u64::MAX)) as u64
}

fn json_option_u64(value: Option<u64>) -> String {
    value.map_or_else(|| "null".to_owned(), |value| value.to_string())
}

fn json_string(value: &str) -> String {
    let mut output = String::with_capacity(value.len() + 2);
    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if character.is_control() => {
                output.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => output.push(character),
        }
    }
    output.push('"');
    output
}

impl Args {
    fn parse() -> Result<Self, String> {
        let mut result = Self {
            seed: 741,
            rounds: 3,
            operations: 8,
            payload_bytes: 4096,
            output: None,
            revision: env::var("AGENT_UPLINK_REVISION").unwrap_or_else(|_| "unknown".to_owned()),
            toolchain: env::var("AGENT_UPLINK_TOOLCHAIN").unwrap_or_else(|_| "unknown".to_owned()),
        };
        let mut args = env::args().skip(1);
        while let Some(name) = args.next() {
            let value = args
                .next()
                .ok_or_else(|| format!("missing value after {name}"))?;
            match name.as_str() {
                "--seed" => result.seed = parse_number(&value, "--seed")?,
                "--rounds" => result.rounds = parse_number(&value, "--rounds")?,
                "--operations" => result.operations = parse_number(&value, "--operations")?,
                "--payload-bytes" => {
                    result.payload_bytes = parse_number(&value, "--payload-bytes")?
                }
                "--output" => result.output = Some(value),
                other => return Err(format!("unknown argument: {other}")),
            }
        }
        if result.rounds == 0 || result.rounds > MAX_ROUNDS {
            return Err(format!("--rounds must be in 1..={MAX_ROUNDS}"));
        }
        if !(MIN_OPERATIONS..=MAX_OPERATIONS).contains(&result.operations) {
            return Err(format!(
                "--operations must be in {MIN_OPERATIONS}..={MAX_OPERATIONS}"
            ));
        }
        if !(MIN_PAYLOAD_BYTES..=MAX_PAYLOAD_BYTES).contains(&result.payload_bytes) {
            return Err(format!(
                "--payload-bytes must be in {MIN_PAYLOAD_BYTES}..={MAX_PAYLOAD_BYTES}"
            ));
        }
        Ok(result)
    }
}

fn parse_number<T: std::str::FromStr>(value: &str, name: &str) -> Result<T, String> {
    value
        .parse()
        .map_err(|_| format!("{name} must be an unsigned integer"))
}
