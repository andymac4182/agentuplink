//! Bounded synthetic workload for exercising qualification measurements.
//!
//! This example uses an in-memory peer-read fixture. It does not open sockets or
//! contact Redis, relays, or other services.

use std::{
    collections::BTreeMap,
    io::Write,
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant},
};

use mesh_test_support::{
    measurement::{
        LoadModel, LogicalOperation, MeasurementCollector, MeasurementPlan, MeasurementRecord,
        OperationOutcome, compare_matched,
    },
    qualification::{FixtureAvailability, FixtureRecord, RunMetadata},
};

const MAX_ROUNDS: u32 = 10;
const MAX_PAYLOAD_BYTES: u64 = 1_048_576;
const MAX_CONCURRENCY: u64 = 256;

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let args = Args::parse()?;
    let metadata = RunMetadata {
        seed: args.seed,
        revision: args.revision.clone(),
        toolchain: args.toolchain.clone(),
        features: Vec::new(),
        environment: BTreeMap::from([
            ("os".to_owned(), std::env::consts::OS.to_owned()),
            ("arch".to_owned(), std::env::consts::ARCH.to_owned()),
            (
                "available_parallelism".to_owned(),
                thread::available_parallelism()
                    .map_or(1, usize::from)
                    .to_string(),
            ),
            (
                "ci".to_owned(),
                std::env::var("CI").unwrap_or_else(|_| "false".to_owned()),
            ),
        ]),
    };
    let fixture = FixtureRecord {
        name: "in_memory_peer_read".to_owned(),
        required: true,
        status: FixtureAvailability::Available,
        reason: None,
    };
    let mut baseline = Vec::with_capacity(args.rounds as usize);
    let mut candidate = Vec::with_capacity(args.rounds as usize);
    for repeat in 0..args.rounds {
        let first = if repeat % 2 == 0 {
            ("baseline", args.baseline_delay_ms, true)
        } else {
            ("candidate", args.candidate_delay_ms, false)
        };
        let second = if repeat % 2 == 0 {
            ("candidate", args.candidate_delay_ms, false)
        } else {
            ("baseline", args.baseline_delay_ms, true)
        };
        for (variant, delay_ms, is_baseline) in [first, second] {
            let plan = args.plan(variant, delay_ms, repeat);
            let record = run_variant(
                &metadata,
                fixture.clone(),
                plan,
                Duration::from_millis(delay_ms),
            )?;
            if is_baseline {
                baseline.push(record);
            } else {
                candidate.push(record);
            }
        }
    }
    let comparison = compare_matched(&baseline, &candidate);
    let mut output = String::new();
    for repeat in 0..args.rounds {
        let (first, second) = if repeat % 2 == 0 {
            (&baseline[repeat as usize], &candidate[repeat as usize])
        } else {
            (&candidate[repeat as usize], &baseline[repeat as usize])
        };
        output.push_str(&first.to_json_line());
        output.push('\n');
        output.push_str(&second.to_json_line());
        output.push('\n');
    }
    if let Ok(comparison) = &comparison {
        output.push_str(&comparison.to_json_line());
        output.push('\n');
    }
    if let Some(path) = args.output {
        std::fs::write(&path, output).map_err(|error| {
            format!(
                "could not write measurement JSONL to {}: {error}",
                path.display()
            )
        })?;
    } else {
        std::io::stdout()
            .write_all(output.as_bytes())
            .map_err(|error| format!("could not write measurement JSONL: {error}"))?;
    }
    if let Err(error) = comparison {
        return Err(error);
    }
    Ok(())
}

fn run_variant(
    metadata: &RunMetadata,
    fixture: FixtureRecord,
    plan: MeasurementPlan,
    delay: Duration,
) -> Result<MeasurementRecord, String> {
    let started_at = Instant::now();
    let mut collector = MeasurementCollector::start_at(plan.clone(), started_at)?;
    let window_end = collector.measurement_window_end();
    if !plan.warmup.is_zero() {
        let _ = run_operation(
            u64::MAX,
            metadata.seed,
            usize::try_from(plan.payload_bytes)
                .map_err(|_| "payload does not fit this platform".to_owned())?,
            Duration::ZERO,
        );
        thread::sleep(plan.warmup.saturating_sub(started_at.elapsed()));
    }
    let next_id = AtomicU64::new(0);
    let in_flight = AtomicU64::new(0);
    let peak_in_flight = AtomicU64::new(0);
    let concurrency = match &plan.load {
        LoadModel::ClosedLoop { concurrency } => *concurrency,
        LoadModel::OpenLoop { .. } => {
            return Err("this fixture only implements closed-loop load".to_owned());
        }
    };
    let payload_bytes = usize::try_from(plan.payload_bytes)
        .map_err(|_| "payload does not fit this platform".to_owned())?;
    let operations = thread::scope(|scope| {
        let mut workers = Vec::with_capacity(concurrency as usize);
        for _ in 0..concurrency {
            workers.push(scope.spawn(|| {
                let mut operations = Vec::new();
                loop {
                    if Instant::now() >= window_end {
                        break;
                    }
                    let id = next_id.fetch_add(1, Ordering::Relaxed);
                    if id >= plan.max_operations {
                        break;
                    }
                    let active = in_flight.fetch_add(1, Ordering::Relaxed) + 1;
                    peak_in_flight.fetch_max(active, Ordering::Relaxed);
                    operations.push(run_operation(id, metadata.seed, payload_bytes, delay));
                    in_flight.fetch_sub(1, Ordering::Relaxed);
                }
                operations
            }));
        }
        let mut operations = Vec::new();
        for worker in workers {
            let mut completed = worker
                .join()
                .map_err(|_| "synthetic measurement worker panicked".to_owned())?;
            operations.append(&mut completed);
        }
        Ok::<_, String>(operations)
    })?;
    for operation in operations {
        collector.record(operation)?;
    }
    collector.observe_in_flight(peak_in_flight.load(Ordering::Relaxed));
    let summary = collector.finish_at(Instant::now())?;
    MeasurementRecord::new(metadata.clone(), vec![fixture], plan, summary)
}

fn run_operation(id: u64, seed: u64, payload_bytes: usize, delay: Duration) -> LogicalOperation {
    let expected = payload(seed, id, payload_bytes);
    let submitted_at = Instant::now();
    let attempt_limit = if id == 0 { 3 } else { 1 };
    let mut duplicate_attempts = 0;
    let mut corrupt_responses = 0;
    let mut verified = false;
    let mut attempts = 0;
    for attempt in 0..attempt_limit {
        attempts += 1;
        if !delay.is_zero() {
            thread::sleep(delay);
        }
        let (response_id, mut response_payload) = match (id, attempt) {
            (0, 0) => (id, expected.clone()),
            (0, 1) => (u64::MAX, expected.clone()),
            _ => (id, expected.clone()),
        };
        if response_id != id {
            duplicate_attempts += 1;
        } else {
            if id == 0 && attempt == 0 && !response_payload.is_empty() {
                response_payload[0] ^= 1;
            }
            if response_payload != expected {
                corrupt_responses += 1;
            } else {
                verified = true;
                break;
            }
        }
    }
    let completed_at = Instant::now();
    LogicalOperation {
        id,
        submitted_at,
        completed_at,
        queue_delay: None,
        outcome: if verified {
            OperationOutcome::Verified
        } else if corrupt_responses > 0 {
            OperationOutcome::CorruptResponse
        } else {
            OperationOutcome::Error
        },
        attempts,
        retries: attempts.saturating_sub(1),
        duplicate_attempts,
        corrupt_responses,
        attempted_wire_bytes: None,
        useful_bytes: if verified { payload_bytes as u64 } else { 0 },
    }
}

fn payload(seed: u64, id: u64, length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| {
            seed.wrapping_add(id.wrapping_mul(31))
                .wrapping_add(index as u64) as u8
        })
        .collect()
}

struct Args {
    seed: u64,
    revision: String,
    toolchain: String,
    rounds: u32,
    operations: u64,
    payload_bytes: u64,
    concurrency: u64,
    warmup_ms: u64,
    duration_ms: u64,
    timeout_ms: u64,
    minimum_samples: u64,
    baseline_delay_ms: u64,
    candidate_delay_ms: u64,
    output: Option<std::path::PathBuf>,
}

impl Args {
    fn parse() -> Result<Self, String> {
        let mut result = Self {
            seed: 741,
            revision: "working-tree".to_owned(),
            toolchain: "1.95.0".to_owned(),
            rounds: 3,
            operations: 64,
            payload_bytes: 64,
            concurrency: 2,
            warmup_ms: 5,
            duration_ms: 1_000,
            timeout_ms: 30_000,
            minimum_samples: 16,
            baseline_delay_ms: 0,
            candidate_delay_ms: 2,
            output: None,
        };
        let mut args = std::env::args().skip(1);
        while let Some(argument) = args.next() {
            if argument == "--help" || argument == "-h" {
                print_help();
                std::process::exit(0);
            }
            let value = args
                .next()
                .ok_or_else(|| format!("missing value for {argument}"))?;
            match argument.as_str() {
                "--seed" => result.seed = parse_number(&value, "--seed")?,
                "--revision" => result.revision = value,
                "--toolchain" => result.toolchain = value,
                "--rounds" => result.rounds = parse_number(&value, "--rounds")?,
                "--operations" => result.operations = parse_number(&value, "--operations")?,
                "--payload-bytes" => {
                    result.payload_bytes = parse_number(&value, "--payload-bytes")?
                }
                "--concurrency" => result.concurrency = parse_number(&value, "--concurrency")?,
                "--warmup-ms" => result.warmup_ms = parse_number(&value, "--warmup-ms")?,
                "--duration-ms" => result.duration_ms = parse_number(&value, "--duration-ms")?,
                "--timeout-ms" => result.timeout_ms = parse_number(&value, "--timeout-ms")?,
                "--minimum-samples" => {
                    result.minimum_samples = parse_number(&value, "--minimum-samples")?
                }
                "--baseline-delay-ms" => {
                    result.baseline_delay_ms = parse_number(&value, "--baseline-delay-ms")?
                }
                "--candidate-delay-ms" => {
                    result.candidate_delay_ms = parse_number(&value, "--candidate-delay-ms")?
                }
                "--output" => result.output = Some(value.into()),
                other => return Err(format!("unknown argument: {other}")),
            }
        }
        if result.rounds == 0 || result.rounds > MAX_ROUNDS {
            return Err(format!("--rounds must be in 1..={MAX_ROUNDS}"));
        }
        if result.payload_bytes == 0 || result.payload_bytes > MAX_PAYLOAD_BYTES {
            return Err(format!(
                "--payload-bytes must be in 1..={MAX_PAYLOAD_BYTES}"
            ));
        }
        if result.concurrency == 0 || result.concurrency > MAX_CONCURRENCY {
            return Err(format!("--concurrency must be in 1..={MAX_CONCURRENCY}"));
        }
        if result.baseline_delay_ms > 1_000 || result.candidate_delay_ms > 1_000 {
            return Err("fixture delays must be at most 1000 ms".to_owned());
        }
        if result.duration_ms == 0 || result.duration_ms > 60_000 {
            return Err("--duration-ms must be in 1..=60000".to_owned());
        }
        if result.warmup_ms > 5_000 || result.timeout_ms > 120_000 {
            return Err("warmup must be <=5000 ms and timeout must be <=120000 ms".to_owned());
        }
        if result.operations == 0 || result.operations > 100_000 {
            return Err("--operations must be in 1..=100000".to_owned());
        }
        if result.minimum_samples == 0 || result.minimum_samples > result.operations {
            return Err("--minimum-samples must be in 1..=operations".to_owned());
        }
        Ok(result)
    }

    fn plan(&self, variant: &str, delay_ms: u64, repeat: u32) -> MeasurementPlan {
        MeasurementPlan {
            scenario: "synthetic-memory-read".to_owned(),
            operation_class: "peer_read".to_owned(),
            load: LoadModel::ClosedLoop {
                concurrency: self.concurrency,
            },
            warmup: Duration::from_millis(self.warmup_ms),
            duration: Duration::from_millis(self.duration_ms),
            timeout: Duration::from_millis(self.timeout_ms),
            max_operations: self.operations,
            max_attempts_per_operation: 3,
            payload_bytes: self.payload_bytes,
            connection_count: 0,
            connection_reuse: false,
            minimum_latency_samples: self.minimum_samples,
            impairment: BTreeMap::new(),
            resource_limits: BTreeMap::from([
                ("max_operations".to_owned(), self.operations.to_string()),
                ("max_attempts_per_operation".to_owned(), "3".to_owned()),
                (
                    "max_payload_bytes".to_owned(),
                    MAX_PAYLOAD_BYTES.to_string(),
                ),
            ]),
            fixture_control: BTreeMap::from([(
                "response_delay_ms".to_owned(),
                delay_ms.to_string(),
            )]),
            match_id: Some("synthetic-read-delay-pair".to_owned()),
            variant: variant.to_owned(),
            repeat,
        }
    }
}

fn parse_number<T: std::str::FromStr>(value: &str, name: &str) -> Result<T, String> {
    value
        .parse()
        .map_err(|_| format!("{name} must be an unsigned integer"))
}

fn print_help() {
    println!(
        "mesh_measure [--seed N] [--revision TEXT] [--toolchain TEXT] [--rounds N] \\
         [--operations N] [--payload-bytes N] [--concurrency N] [--warmup-ms N] \\
         [--duration-ms N] [--timeout-ms N] [--minimum-samples N] \\
         [--baseline-delay-ms N] [--candidate-delay-ms N] [--output PATH]"
    );
}
