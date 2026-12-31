//! Compare bounded Redis cache and coordination paths under a reproducible load.
//!
//! Each trial uses production RedisStore or RedisBackend instances over
//! separately connected redis-transport Shared lanes. The direct EVAL path is
//! the baseline; the prepared EVALSHA path is the candidate. Only complete,
//! byte-verified logical operations are credited by mesh-test-support's
//! measurement collector.

use std::{
    collections::BTreeMap,
    io::Write,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use bytes::Bytes;
use mesh_coordination::{
    AcquireOutcome, BackendError, BackendErrorKind, LeaseBackend, LeaseKey, LeaseToken,
    MutationOutcome, PublishedOutcome, PublishedValue, redis::RedisBackend,
};
use mesh_test_support::{
    measurement::{
        LoadModel, LogicalOperation, MeasurementCollector, MeasurementPlan, MeasurementRecord,
        OperationOutcome, compare_matched,
    },
    qualification::{FixtureAvailability, FixtureRecord, RunMetadata},
};
use meshmallow_cache_distributed::{Store, redis::RedisStore};
use redis_transport::{Shared, SharedConfig, share_verified};
use tokio::{
    net::TcpStream,
    task::JoinSet,
    time::{Instant as TokioInstant, sleep_until, timeout, timeout_at},
};

const MAX_SWEEP_VALUES: usize = 12;
const MAX_CONCURRENCY: u64 = 256;
const MAX_CONNECTIONS: u64 = 32;
const MAX_OPERATIONS: u64 = 100_000;
const MAX_TOTAL_OPERATION_SLOTS: u64 = 2_000_000;
const MAX_PAYLOAD_BYTES: u64 = 64 * 1024;
const MAX_QUEUE_COMMANDS: u64 = 65_536;
const MAX_QUEUE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_DURATION_MS: u64 = 60_000;
const MAX_WARMUP_MS: u64 = 10_000;
const MAX_TIMEOUT_MS: u64 = 120_000;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(8);
const CACHE_TTL: Duration = Duration::from_secs(120);
const COORDINATION_TTL: Duration = Duration::from_secs(30);
const REDIS_NAMESPACE: &[u8] = b"mesh-cache-load-qualification";
const COORDINATION_NAMESPACE: &str = "mesh-cache-load-qualification";

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    if let Err(error) = run_main().await {
        eprintln!("{error}");
        std::process::exit(2);
    }
}

async fn run_main() -> Result<(), String> {
    let args = Args::parse()?;
    let payload_length = usize::try_from(args.payload_bytes)
        .map_err(|_| "payload length does not fit this platform".to_owned())?;
    let payload = Bytes::from(fixed_payload(args.seed, payload_length));
    known_size_negative_control(&payload)?;

    let process_prefix = format!("p{}", std::process::id());
    let metadata = run_metadata(&args, &process_prefix);
    let mut pairs = Vec::new();

    for &concurrency in &args.concurrency {
        if matches!(args.workload, Workload::All | Workload::Cache) {
            let pair = run_pair(
                &metadata,
                &args,
                &payload,
                &process_prefix,
                Scenario::Cache,
                concurrency,
            )
            .await?;
            pairs.push(pair);
        }
        if matches!(args.workload, Workload::All | Workload::Coordination) {
            let pair = run_pair(
                &metadata,
                &args,
                &payload,
                &process_prefix,
                Scenario::Coordination,
                concurrency,
            )
            .await?;
            pairs.push(pair);
        }
    }

    let mut comparisons = Vec::new();
    let mut comparison_errors = Vec::new();
    for pair in &pairs {
        match compare_matched(&pair.baseline, &pair.candidate) {
            Ok(comparison) => comparisons.push(comparison),
            Err(error) => comparison_errors.push(format!("{}: {error}", pair.label)),
        }
    }

    let mut output = String::new();
    for pair in &pairs {
        for repeat in 0..pair.baseline.len() {
            let (first, second) = if repeat.is_multiple_of(2) {
                (&pair.baseline[repeat], &pair.candidate[repeat])
            } else {
                (&pair.candidate[repeat], &pair.baseline[repeat])
            };
            output.push_str(&first.to_json_line());
            output.push('\n');
            output.push_str(&second.to_json_line());
            output.push('\n');
        }
    }
    for comparison in &comparisons {
        output.push_str(&comparison.to_json_line());
        output.push('\n');
    }
    write_output(args.output.as_deref(), output.as_bytes())?;

    if !comparison_errors.is_empty() {
        return Err(format!(
            "one or more matched comparisons failed; raw JSONL was written: {}",
            comparison_errors.join("; ")
        ));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Workload {
    All,
    Cache,
    Coordination,
}

#[derive(Clone)]
struct Args {
    redis_address: SocketAddr,
    workload: Workload,
    seed: u64,
    revision: String,
    toolchain: String,
    concurrency: Vec<u64>,
    connections: u64,
    queue_commands: u64,
    queue_bytes: u64,
    max_operations: u64,
    payload_bytes: u64,
    warmup_ms: u64,
    duration_ms: u64,
    timeout_ms: u64,
    minimum_samples: u64,
    repeats: u32,
    output: Option<std::path::PathBuf>,
}

impl Args {
    fn parse() -> Result<Self, String> {
        Self::parse_values(std::env::args().skip(1))
    }

    fn parse_values(values: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut redis_address_text = std::env::var("REDIS_TWIN_TEST_ADDRESS")
            .unwrap_or_else(|_| "127.0.0.1:16379".to_owned());
        let mut result = Self {
            redis_address: SocketAddr::from(([127, 0, 0, 1], 16379)),
            workload: Workload::All,
            seed: 741,
            revision: std::env::var("AGENT_UPLINK_REVISION")
                .unwrap_or_else(|_| "working-tree".to_owned()),
            toolchain: std::env::var("AGENT_UPLINK_TOOLCHAIN")
                .unwrap_or_else(|_| "unspecified".to_owned()),
            concurrency: vec![1, 4, 16],
            connections: 2,
            queue_commands: 256,
            queue_bytes: 4 * 1024 * 1024,
            max_operations: 10_000,
            payload_bytes: 256,
            warmup_ms: 100,
            duration_ms: 500,
            timeout_ms: 5_000,
            minimum_samples: 16,
            repeats: 3,
            output: None,
        };

        let mut values = values.into_iter();
        while let Some(argument) = values.next() {
            if argument == "--help" || argument == "-h" {
                print_help();
                std::process::exit(0);
            }
            let value = values
                .next()
                .ok_or_else(|| format!("missing value for {argument}"))?;
            match argument.as_str() {
                "--redis-addr" => redis_address_text = value,
                "--workload" => {
                    result.workload = match value.as_str() {
                        "all" => Workload::All,
                        "cache" => Workload::Cache,
                        "coordination" => Workload::Coordination,
                        _ => {
                            return Err("--workload must be all, cache, or coordination".to_owned());
                        }
                    }
                }
                "--seed" => result.seed = parse_number(&value, "--seed")?,
                "--revision" => result.revision = value,
                "--toolchain" => result.toolchain = value,
                "--concurrency" => result.concurrency = parse_concurrency(&value)?,
                "--connections" => result.connections = parse_number(&value, "--connections")?,
                "--queue-commands" => {
                    result.queue_commands = parse_number(&value, "--queue-commands")?
                }
                "--queue-bytes" => result.queue_bytes = parse_number(&value, "--queue-bytes")?,
                "--max-operations" => {
                    result.max_operations = parse_number(&value, "--max-operations")?
                }
                "--payload-bytes" => {
                    result.payload_bytes = parse_number(&value, "--payload-bytes")?
                }
                "--warmup-ms" => result.warmup_ms = parse_number(&value, "--warmup-ms")?,
                "--duration-ms" => result.duration_ms = parse_number(&value, "--duration-ms")?,
                "--timeout-ms" => result.timeout_ms = parse_number(&value, "--timeout-ms")?,
                "--minimum-samples" => {
                    result.minimum_samples = parse_number(&value, "--minimum-samples")?
                }
                "--repeats" => result.repeats = parse_number(&value, "--repeats")?,
                "--output" => result.output = Some(value.into()),
                other => return Err(format!("unknown argument: {other}")),
            }
        }

        result.redis_address = redis_address_text
            .parse()
            .map_err(|_| "--redis-addr must be a socket address".to_owned())?;
        result.validate()?;
        Ok(result)
    }

    fn validate(&self) -> Result<(), String> {
        if !self.redis_address.ip().is_loopback() {
            return Err("use a dedicated disposable Redis bound to a loopback address".to_owned());
        }
        if self.concurrency.is_empty() || self.concurrency.len() > MAX_SWEEP_VALUES {
            return Err(format!("--concurrency needs 1..={MAX_SWEEP_VALUES} values"));
        }
        if self.connections == 0 || self.connections > MAX_CONNECTIONS {
            return Err(format!("--connections must be in 1..={MAX_CONNECTIONS}"));
        }
        if self.queue_commands == 0 || self.queue_commands > MAX_QUEUE_COMMANDS {
            return Err(format!(
                "--queue-commands must be in 1..={MAX_QUEUE_COMMANDS}"
            ));
        }
        if self.queue_bytes == 0 || self.queue_bytes > MAX_QUEUE_BYTES {
            return Err(format!("--queue-bytes must be in 1..={MAX_QUEUE_BYTES}"));
        }
        if self.max_operations == 0 || self.max_operations > MAX_OPERATIONS {
            return Err(format!("--max-operations must be in 1..={MAX_OPERATIONS}"));
        }
        if self.payload_bytes == 0 || self.payload_bytes > MAX_PAYLOAD_BYTES {
            return Err(format!(
                "--payload-bytes must be in 1..={MAX_PAYLOAD_BYTES}"
            ));
        }
        if self.warmup_ms > MAX_WARMUP_MS {
            return Err(format!("--warmup-ms must be <= {MAX_WARMUP_MS}"));
        }
        if self.duration_ms == 0 || self.duration_ms > MAX_DURATION_MS {
            return Err(format!("--duration-ms must be in 1..={MAX_DURATION_MS}"));
        }
        if self.timeout_ms == 0
            || self.timeout_ms > MAX_TIMEOUT_MS
            || self.warmup_ms.saturating_add(self.duration_ms) > self.timeout_ms
        {
            return Err(format!(
                "--timeout-ms must cover warmup plus duration and be <= {MAX_TIMEOUT_MS}"
            ));
        }
        if self.minimum_samples == 0 || self.minimum_samples > self.max_operations {
            return Err("--minimum-samples must be in 1..=max-operations".to_owned());
        }
        if self.repeats == 0 || self.repeats > 10 {
            return Err("--repeats must be in 1..=10".to_owned());
        }
        let workload_count = match self.workload {
            Workload::All => 2,
            Workload::Cache | Workload::Coordination => 1,
        };
        let sweep_count = u64::try_from(self.concurrency.len())
            .map_err(|_| "concurrency sweep count does not fit u64".to_owned())?;
        let total_operation_slots = sweep_count
            .saturating_mul(workload_count)
            .saturating_mul(2)
            .saturating_mul(u64::from(self.repeats))
            .saturating_mul(self.max_operations);
        if total_operation_slots > MAX_TOTAL_OPERATION_SLOTS {
            return Err(format!(
                "sweep exceeds the {MAX_TOTAL_OPERATION_SLOTS} total per-operation sample cap"
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Scenario {
    Cache,
    Coordination,
}

impl Scenario {
    fn name(self) -> &'static str {
        match self {
            Self::Cache => "redis-cache-get",
            Self::Coordination => "redis-coordination-complete-read",
        }
    }

    fn operation_class(self) -> &'static str {
        match self {
            Self::Cache => "cache_get_verified",
            Self::Coordination => "lease_complete_read_verified",
        }
    }
}

struct PairRecords {
    label: String,
    baseline: Vec<MeasurementRecord>,
    candidate: Vec<MeasurementRecord>,
}

async fn run_pair(
    metadata: &RunMetadata,
    args: &Args,
    payload: &Bytes,
    process_prefix: &str,
    scenario: Scenario,
    concurrency: u64,
) -> Result<PairRecords, String> {
    let match_id = format!(
        "{}-seed{}-c{}-conn{}-bytes{}-q{}",
        scenario.name(),
        args.seed,
        concurrency,
        args.connections,
        args.payload_bytes,
        args.queue_commands
    );
    let label = format!("{} concurrency {concurrency}", scenario.name());
    let repeats = usize::try_from(args.repeats)
        .map_err(|_| "repeat count does not fit this platform".to_owned())?;
    let mut pair = PairRecords {
        label,
        baseline: Vec::with_capacity(repeats),
        candidate: Vec::with_capacity(repeats),
    };

    for repeat in 0..args.repeats {
        let variants = if repeat.is_multiple_of(2) {
            [Variant::Direct, Variant::Prepared]
        } else {
            [Variant::Prepared, Variant::Direct]
        };
        for variant in variants {
            let plan = measurement_plan(args, scenario, concurrency, variant, repeat, &match_id);
            let record = run_variant(
                metadata,
                args,
                payload,
                process_prefix,
                plan,
                scenario,
                variant,
            )
            .await?;
            match variant {
                Variant::Direct => pair.baseline.push(record),
                Variant::Prepared => pair.candidate.push(record),
            }
        }
    }
    Ok(pair)
}

#[derive(Clone, Copy)]
enum Variant {
    Direct,
    Prepared,
}

impl Variant {
    fn name(self) -> &'static str {
        match self {
            Self::Direct => "direct_eval",
            Self::Prepared => "prepared_evalsha",
        }
    }

    fn prepared(self) -> bool {
        matches!(self, Self::Prepared)
    }
}

fn measurement_plan(
    args: &Args,
    scenario: Scenario,
    concurrency: u64,
    variant: Variant,
    repeat: u32,
    match_id: &str,
) -> MeasurementPlan {
    MeasurementPlan {
        scenario: scenario.name().to_owned(),
        operation_class: scenario.operation_class().to_owned(),
        load: LoadModel::ClosedLoop { concurrency },
        warmup: Duration::from_millis(args.warmup_ms),
        duration: Duration::from_millis(args.duration_ms),
        timeout: Duration::from_millis(args.timeout_ms),
        max_operations: args.max_operations,
        max_attempts_per_operation: 1,
        payload_bytes: args.payload_bytes,
        connection_count: args.connections,
        connection_reuse: true,
        minimum_latency_samples: args.minimum_samples,
        impairment: BTreeMap::new(),
        resource_limits: BTreeMap::from([
            ("max_operations".to_owned(), args.max_operations.to_string()),
            (
                "max_total_operation_slots".to_owned(),
                MAX_TOTAL_OPERATION_SLOTS.to_string(),
            ),
            (
                "max_payload_bytes".to_owned(),
                MAX_PAYLOAD_BYTES.to_string(),
            ),
            ("max_connections".to_owned(), MAX_CONNECTIONS.to_string()),
            (
                "per_connection_queue_commands".to_owned(),
                args.queue_commands.to_string(),
            ),
            (
                "per_connection_queue_bytes".to_owned(),
                args.queue_bytes.to_string(),
            ),
            ("max_in_flight".to_owned(), concurrency.to_string()),
            (
                "backend_calls_per_logical_operation".to_owned(),
                match scenario {
                    Scenario::Cache => "1".to_owned(),
                    Scenario::Coordination => "3".to_owned(),
                },
            ),
            ("backend_command_timeout_ms".to_owned(), "2000".to_owned()),
        ]),
        fixture_control: BTreeMap::from([
            ("redis_fixture".to_owned(), "dedicated_loopback".to_owned()),
            (
                "payload_pattern".to_owned(),
                "seeded_fixed_bytes".to_owned(),
            ),
            (
                "known_size_bytes".to_owned(),
                args.payload_bytes.to_string(),
            ),
            (
                "same_length_corrupt_negative_control".to_owned(),
                "rejected_before_run".to_owned(),
            ),
            (
                "script_setup".to_owned(),
                "verified_unmeasured_preflight_per_connection_and_worker_key".to_owned(),
            ),
            (
                "queue_delay_scope".to_owned(),
                "not_exposed_by_adapter".to_owned(),
            ),
            (
                "wire_byte_accounting".to_owned(),
                "unavailable_in_public_api".to_owned(),
            ),
        ]),
        match_id: Some(match_id.to_owned()),
        variant: variant.name().to_owned(),
        repeat,
    }
}

async fn run_variant(
    metadata: &RunMetadata,
    args: &Args,
    payload: &Bytes,
    process_prefix: &str,
    plan: MeasurementPlan,
    scenario: Scenario,
    variant: Variant,
) -> Result<MeasurementRecord, String> {
    let driver = match create_driver(args, payload, process_prefix, scenario, variant).await {
        Ok(driver) => driver,
        Err(reason) => return failed_fixture_record(metadata, plan, reason),
    };
    if !matches!(
        timeout(PREFLIGHT_TIMEOUT, driver.preflight()).await,
        Ok(Ok(()))
    ) {
        return failed_fixture_record(
            metadata,
            plan,
            "required Redis workload preflight did not complete and verify".to_owned(),
        );
    }

    run_measurement(metadata, args, plan, driver).await
}

enum Driver {
    Cache {
        stores: Arc<Vec<RedisStore>>,
        key: Bytes,
        payload: Bytes,
    },
    Coordination {
        backends: Arc<Vec<RedisBackend>>,
        keys: Arc<Vec<LeaseKey>>,
        payload: Bytes,
    },
}

#[derive(Clone, Copy)]
enum DriverError {
    Refused,
    Corrupt,
    Error,
}

impl Driver {
    fn connection_count(&self) -> usize {
        match self {
            Self::Cache { stores, .. } => stores.len(),
            Self::Coordination { backends, .. } => backends.len(),
        }
    }

    fn preflight_worker_count(&self) -> usize {
        match self {
            Self::Cache { stores, .. } => stores.len(),
            Self::Coordination { keys, .. } => keys.len(),
        }
    }

    async fn preflight(&self) -> Result<(), DriverError> {
        let mut tasks = JoinSet::new();
        let lanes = self.connection_count();
        for connection in 0..lanes {
            let driver = self.clone_driver();
            let worker_count = self.preflight_worker_count();
            tasks.spawn(async move {
                for worker in (connection..worker_count).step_by(lanes) {
                    driver.prime(worker).await?;
                }
                Ok::<_, DriverError>(())
            });
        }
        let mut passed = true;
        while let Some(result) = tasks.join_next().await {
            if !matches!(result, Ok(Ok(()))) {
                passed = false;
            }
        }
        passed.then_some(()).ok_or(DriverError::Error)
    }

    fn clone_driver(&self) -> Self {
        match self {
            Self::Cache {
                stores,
                key,
                payload,
            } => Self::Cache {
                stores: Arc::clone(stores),
                key: key.clone(),
                payload: payload.clone(),
            },
            Self::Coordination {
                backends,
                keys,
                payload,
            } => Self::Coordination {
                backends: Arc::clone(backends),
                keys: Arc::clone(keys),
                payload: payload.clone(),
            },
        }
    }

    async fn prime(&self, worker: usize) -> Result<(), DriverError> {
        match self {
            Self::Cache {
                stores,
                key,
                payload,
            } => {
                let store = stores
                    .get(worker % stores.len())
                    .ok_or(DriverError::Refused)?;
                store
                    .put(key, payload, CACHE_TTL)
                    .await
                    .map_err(cache_error)?;
                let hit = store
                    .get(key)
                    .await
                    .map_err(cache_error)?
                    .ok_or(DriverError::Error)?;
                verify_exact(payload, &hit.value)
                    .then_some(())
                    .ok_or(DriverError::Corrupt)
            }
            Self::Coordination {
                backends,
                keys,
                payload,
            } => {
                let backend = backends
                    .get(worker % backends.len())
                    .ok_or(DriverError::Refused)?;
                let key = keys.get(worker).ok_or(DriverError::Refused)?;
                let lease = match backend
                    .acquire(key, LeaseToken::new(), COORDINATION_TTL)
                    .await
                    .map_err(coordination_error)?
                {
                    AcquireOutcome::Acquired(lease) => lease,
                    AcquireOutcome::Busy(_) => return Err(DriverError::Refused),
                };
                let completed = backend
                    .complete(
                        &lease,
                        PublishedOutcome::Success(payload.clone()),
                        COORDINATION_TTL,
                    )
                    .await
                    .map_err(coordination_error)?;
                if completed != MutationOutcome::Applied {
                    return Err(DriverError::Refused);
                }
                let published = backend
                    .read_published(key)
                    .await
                    .map_err(coordination_error)?
                    .ok_or(DriverError::Error)?;
                verify_publication(&lease, payload, &published)
                    .then_some(())
                    .ok_or(DriverError::Corrupt)
            }
        }
    }

    async fn warmup_read(&self, worker: usize) -> Result<(), DriverError> {
        match self {
            Self::Cache {
                stores,
                key,
                payload,
            } => {
                let store = stores
                    .get(worker % stores.len())
                    .ok_or(DriverError::Refused)?;
                let hit = store
                    .get(key)
                    .await
                    .map_err(cache_error)?
                    .ok_or(DriverError::Error)?;
                verify_exact(payload, &hit.value)
                    .then_some(())
                    .ok_or(DriverError::Corrupt)
            }
            Self::Coordination {
                backends,
                keys,
                payload,
            } => {
                let backend = backends
                    .get(worker % backends.len())
                    .ok_or(DriverError::Refused)?;
                let key = keys.get(worker).ok_or(DriverError::Refused)?;
                let published = backend
                    .read_published(key)
                    .await
                    .map_err(coordination_error)?
                    .ok_or(DriverError::Error)?;
                matches!(
                    &published.outcome,
                    PublishedOutcome::Success(value) if verify_exact(payload, value.as_ref())
                )
                .then_some(())
                .ok_or(DriverError::Corrupt)
            }
        }
    }

    async fn execute(&self, worker: usize) -> Result<(), DriverError> {
        match self {
            Self::Cache {
                stores,
                key,
                payload,
            } => {
                let store = stores
                    .get(worker % stores.len())
                    .ok_or(DriverError::Refused)?;
                let hit = store
                    .get(key)
                    .await
                    .map_err(cache_error)?
                    .ok_or(DriverError::Error)?;
                verify_exact(payload, &hit.value)
                    .then_some(())
                    .ok_or(DriverError::Corrupt)
            }
            Self::Coordination {
                backends,
                keys,
                payload,
            } => {
                let backend = backends
                    .get(worker % backends.len())
                    .ok_or(DriverError::Refused)?;
                let key = keys.get(worker).ok_or(DriverError::Refused)?;
                let lease = match backend
                    .acquire(key, LeaseToken::new(), COORDINATION_TTL)
                    .await
                    .map_err(coordination_error)?
                {
                    AcquireOutcome::Acquired(lease) => lease,
                    AcquireOutcome::Busy(_) => return Err(DriverError::Refused),
                };
                let completed = backend
                    .complete(
                        &lease,
                        PublishedOutcome::Success(payload.clone()),
                        COORDINATION_TTL,
                    )
                    .await
                    .map_err(coordination_error)?;
                if completed != MutationOutcome::Applied {
                    return Err(DriverError::Refused);
                }
                let published = backend
                    .read_published(key)
                    .await
                    .map_err(coordination_error)?
                    .ok_or(DriverError::Error)?;
                verify_publication(&lease, payload, &published)
                    .then_some(())
                    .ok_or(DriverError::Corrupt)
            }
        }
    }
}

async fn create_driver(
    args: &Args,
    payload: &Bytes,
    process_prefix: &str,
    scenario: Scenario,
    variant: Variant,
) -> Result<Driver, String> {
    let shared = connect_shared_lanes(args).await?;
    match scenario {
        Scenario::Cache => {
            let key = Bytes::from(format!("{process_prefix}-fixed-object"));
            let mut stores = Vec::with_capacity(shared.len());
            for lane in shared {
                let mut store = RedisStore::new(lane, REDIS_NAMESPACE, 256, payload.len().max(1))
                    .map_err(|_| {
                    "the bounded cache store rejected fixture limits".to_owned()
                })?;
                if variant.prepared() {
                    store = store.with_prepared_scripts();
                }
                stores.push(store);
            }
            Ok(Driver::Cache {
                stores: Arc::new(stores),
                key,
                payload: payload.clone(),
            })
        }
        Scenario::Coordination => {
            let worker_slots = usize::try_from(
                args.connections
                    .max(*args.concurrency.iter().max().unwrap_or(&1)),
            )
            .map_err(|_| "worker cap does not fit this platform".to_owned())?;
            let keys = (0..worker_slots)
                .map(|worker| {
                    LeaseKey::new(
                        COORDINATION_NAMESPACE,
                        format!("{process_prefix}-w{worker}"),
                    )
                })
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| "the coordination fixture key was rejected".to_owned())?;
            let backends: Vec<_> = shared
                .into_iter()
                .map(|lane| {
                    let backend = RedisBackend::new(lane);
                    if variant.prepared() {
                        backend.with_prepared_scripts()
                    } else {
                        backend
                    }
                })
                .collect();
            Ok(Driver::Coordination {
                backends: Arc::new(backends),
                keys: Arc::new(keys),
                payload: payload.clone(),
            })
        }
    }
}

async fn connect_shared_lanes(args: &Args) -> Result<Vec<Shared>, String> {
    let config = SharedConfig {
        queue_commands: usize::try_from(args.queue_commands)
            .map_err(|_| "queue command cap does not fit this platform".to_owned())?,
        queue_bytes: usize::try_from(args.queue_bytes)
            .map_err(|_| "queue byte cap does not fit this platform".to_owned())?,
        ..SharedConfig::default()
    };
    let mut tasks = JoinSet::new();
    for _ in 0..args.connections {
        let address = args.redis_address;
        tasks.spawn(async move {
            let socket = timeout(CONNECT_TIMEOUT, TcpStream::connect(address))
                .await
                .map_err(|_| "loopback Redis connection timed out".to_owned())?
                .map_err(|_| "could not connect to loopback Redis".to_owned())?;
            socket
                .set_nodelay(true)
                .map_err(|_| "could not configure the loopback Redis socket".to_owned())?;
            Ok::<_, String>(share_verified(socket, config))
        });
    }

    let lane_capacity = usize::try_from(args.connections)
        .map_err(|_| "connection count does not fit this platform".to_owned())?;
    let mut lanes = Vec::with_capacity(lane_capacity);
    let mut failure = None;
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok(Ok(lane)) => lanes.push(lane),
            Ok(Err(reason)) => {
                failure.get_or_insert(reason);
            }
            Err(_) => {
                failure.get_or_insert_with(|| "Redis connection task failed".to_owned());
            }
        }
    }
    if let Some(reason) = failure {
        return Err(reason);
    }
    Ok(lanes)
}

async fn run_measurement(
    metadata: &RunMetadata,
    args: &Args,
    plan: MeasurementPlan,
    driver: Driver,
) -> Result<MeasurementRecord, String> {
    let started_at = Instant::now();
    let mut collector = MeasurementCollector::start_at(plan.clone(), started_at)?;
    let measurement_start = collector.measurement_start();
    let measurement_end = collector.measurement_window_end();
    let deadline = collector.deadline();
    let concurrency = match &plan.load {
        LoadModel::ClosedLoop { concurrency } => *concurrency,
        LoadModel::OpenLoop { .. } => {
            return Err("this driver implements closed-loop concurrency sweeps".to_owned());
        }
    };

    if !plan.warmup.is_zero() {
        let warmup_end = measurement_start;
        let mut warmups = JoinSet::new();
        for worker in 0..concurrency {
            let worker_index = usize::try_from(worker)
                .map_err(|_| "worker index does not fit this platform".to_owned())?;
            let driver = driver.clone_driver();
            warmups.spawn(async move {
                loop {
                    if Instant::now() >= warmup_end {
                        break;
                    }
                    match timeout_at(
                        TokioInstant::from_std(warmup_end),
                        driver.warmup_read(worker_index),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) | Err(_) => break,
                    }
                }
            });
        }
        while warmups.join_next().await.is_some() {}
        sleep_until(TokioInstant::from_std(warmup_end)).await;
    }

    let next_id = Arc::new(AtomicU64::new(0));
    let in_flight = Arc::new(AtomicU64::new(0));
    let peak_in_flight = Arc::new(AtomicU64::new(0));
    let payload_bytes = args.payload_bytes;
    let mut workers = JoinSet::new();
    for worker in 0..concurrency {
        let worker_index =
            usize::try_from(worker).map_err(|_| "worker index does not fit this platform")?;
        let driver = driver.clone_driver();
        let next_id = Arc::clone(&next_id);
        let in_flight = Arc::clone(&in_flight);
        let peak_in_flight = Arc::clone(&peak_in_flight);
        let max_operations = plan.max_operations;
        workers.spawn(async move {
            let mut operations = Vec::new();
            loop {
                let submitted_at = Instant::now();
                if submitted_at >= measurement_end {
                    break;
                }
                let id = next_id.fetch_add(1, Ordering::Relaxed);
                if id >= max_operations {
                    break;
                }
                let active = in_flight.fetch_add(1, Ordering::Relaxed) + 1;
                peak_in_flight.fetch_max(active, Ordering::Relaxed);
                operations.push(
                    measure_operation(
                        &driver,
                        worker_index,
                        id,
                        submitted_at,
                        deadline,
                        payload_bytes,
                    )
                    .await,
                );
                in_flight.fetch_sub(1, Ordering::Relaxed);
            }
            operations
        });
    }

    while let Some(result) = workers.join_next().await {
        let operations = result.map_err(|_| "measurement worker failed".to_owned())?;
        for operation in operations {
            collector.record(operation)?;
        }
    }
    collector.observe_in_flight(peak_in_flight.load(Ordering::Relaxed));
    let summary = collector.finish_at(Instant::now())?;
    MeasurementRecord::new(metadata.clone(), available_fixtures(), plan, summary)
}

async fn measure_operation(
    driver: &Driver,
    worker: usize,
    id: u64,
    submitted_at: Instant,
    deadline: Instant,
    payload_bytes: u64,
) -> LogicalOperation {
    let result = timeout_at(TokioInstant::from_std(deadline), driver.execute(worker)).await;
    let (outcome, corrupt_responses) = match result {
        Err(_) => (OperationOutcome::TimedOut, 0),
        Ok(Ok(())) => (OperationOutcome::Verified, 0),
        Ok(Err(DriverError::Refused)) => (OperationOutcome::Rejected, 0),
        Ok(Err(DriverError::Corrupt)) => (OperationOutcome::CorruptResponse, 1),
        Ok(Err(DriverError::Error)) => (OperationOutcome::Error, 0),
    };
    LogicalOperation {
        id,
        submitted_at,
        completed_at: Instant::now(),
        queue_delay: None,
        outcome,
        attempts: 1,
        retries: 0,
        duplicate_attempts: 0,
        corrupt_responses,
        attempted_wire_bytes: None,
        useful_bytes: if outcome == OperationOutcome::Verified {
            payload_bytes
        } else {
            0
        },
    }
}

fn cache_error(error: meshmallow_cache_distributed::redis::RedisError) -> DriverError {
    use meshmallow_cache_distributed::redis::{RedisError, TransportError};
    match error {
        RedisError::InvalidConfiguration
        | RedisError::KeyTooLarge
        | RedisError::ValueTooLarge
        | RedisError::TtlOutOfRange => DriverError::Refused,
        RedisError::UnexpectedReply => DriverError::Corrupt,
        RedisError::Transport(TransportError::NotDispatched) => DriverError::Refused,
        RedisError::Transport(TransportError::OutcomeUnknown | TransportError::Server(_)) => {
            DriverError::Error
        }
    }
}

fn coordination_error(error: BackendError) -> DriverError {
    match error.kind {
        BackendErrorKind::Capacity
        | BackendErrorKind::InvalidKey
        | BackendErrorKind::InvalidTtl => DriverError::Refused,
        BackendErrorKind::CorruptRecord | BackendErrorKind::OversizedValue => DriverError::Corrupt,
        BackendErrorKind::GenerationExhausted | BackendErrorKind::Unavailable => DriverError::Error,
    }
}

fn verify_publication(
    lease: &mesh_coordination::Lease,
    expected: &[u8],
    published: &PublishedValue,
) -> bool {
    published.token == lease.token
        && published.generation == lease.generation
        && matches!(
            &published.outcome,
            PublishedOutcome::Success(value) if verify_exact(expected, value.as_ref())
        )
}

fn verify_exact(expected: &[u8], actual: &[u8]) -> bool {
    actual.len() == expected.len() && actual == expected
}

fn fixed_payload(seed: u64, length: usize) -> Vec<u8> {
    let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    (0..length)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

fn known_size_negative_control(payload: &[u8]) -> Result<(), String> {
    if payload.is_empty() {
        return Err("known-size payload must not be empty".to_owned());
    }
    if !verify_exact(payload, payload) {
        return Err("known-size positive control failed".to_owned());
    }
    let mut corrupt = payload.to_vec();
    let corrupt_index = corrupt.len() / 2;
    corrupt[corrupt_index] ^= 1;
    if corrupt.len() != payload.len() || verify_exact(payload, &corrupt) {
        return Err("same-length corrupt negative control was not rejected".to_owned());
    }
    Ok(())
}

fn failed_fixture_record(
    metadata: &RunMetadata,
    plan: MeasurementPlan,
    reason: String,
) -> Result<MeasurementRecord, String> {
    let collector = MeasurementCollector::new(plan.clone())?;
    let summary = collector.finish()?;
    MeasurementRecord::new(
        metadata.clone(),
        vec![
            FixtureRecord {
                name: "dedicated_loopback_redis".to_owned(),
                required: true,
                status: FixtureAvailability::Unavailable,
                reason: Some(reason),
            },
            known_size_fixture(),
        ],
        plan,
        summary,
    )
}

fn available_fixtures() -> Vec<FixtureRecord> {
    vec![
        FixtureRecord {
            name: "dedicated_loopback_redis".to_owned(),
            required: true,
            status: FixtureAvailability::Available,
            reason: None,
        },
        known_size_fixture(),
    ]
}

fn known_size_fixture() -> FixtureRecord {
    FixtureRecord {
        name: "known_size_negative_control".to_owned(),
        required: true,
        status: FixtureAvailability::Available,
        reason: None,
    }
}

fn run_metadata(args: &Args, process_prefix: &str) -> RunMetadata {
    RunMetadata {
        seed: args.seed,
        revision: args.revision.clone(),
        toolchain: args.toolchain.clone(),
        features: vec!["coordination".to_owned(), "redis".to_owned()],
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
            ("redis_address".to_owned(), args.redis_address.to_string()),
            (
                "redis_keyspace".to_owned(),
                "mesh-cache-load-qualification".to_owned(),
            ),
            ("fixture_key_prefix".to_owned(), process_prefix.to_owned()),
        ]),
    }
}

fn parse_concurrency(value: &str) -> Result<Vec<u64>, String> {
    let mut values = Vec::new();
    for item in value.split(',') {
        let concurrency: u64 = parse_number(item, "--concurrency")?;
        if concurrency == 0 || concurrency > MAX_CONCURRENCY {
            return Err(format!("each concurrency must be in 1..={MAX_CONCURRENCY}"));
        }
        if values
            .last()
            .is_some_and(|previous| *previous >= concurrency)
        {
            return Err("--concurrency values must be strictly increasing".to_owned());
        }
        values.push(concurrency);
    }
    if values.is_empty() || values.len() > MAX_SWEEP_VALUES {
        return Err(format!("--concurrency needs 1..={MAX_SWEEP_VALUES} values"));
    }
    Ok(values)
}

fn parse_number<T: std::str::FromStr>(value: &str, name: &str) -> Result<T, String> {
    value
        .parse()
        .map_err(|_| format!("{name} must be an unsigned integer"))
}

fn write_output(path: Option<&std::path::Path>, output: &[u8]) -> Result<(), String> {
    if let Some(path) = path {
        std::fs::write(path, output).map_err(|error| {
            format!(
                "could not write measurement JSONL to {}: {error}",
                path.display()
            )
        })
    } else {
        std::io::stdout()
            .write_all(output)
            .map_err(|error| format!("could not write measurement JSONL: {error}"))
    }
}

fn print_help() {
    println!(
        "cache_coordination_load [--redis-addr IP:PORT] [--workload all|cache|coordination] \\
         [--seed N] [--revision TEXT] [--toolchain TEXT] [--concurrency 1,4,16] \\
         [--connections N] [--queue-commands N] [--queue-bytes N] \\
         [--max-operations N] [--payload-bytes N] [--warmup-ms N] \\
         [--duration-ms N] [--timeout-ms N] [--minimum-samples N] \\
         [--repeats N] [--output PATH]"
    );
}

#[cfg(test)]
mod tests {
    use super::{
        Args, MAX_PAYLOAD_BYTES, fixed_payload, known_size_negative_control, parse_concurrency,
        verify_exact,
    };

    #[test]
    fn concurrency_sweep_is_ordered_and_bounded() {
        assert_eq!(parse_concurrency("1,4,16").unwrap(), vec![1, 4, 16]);
        assert!(parse_concurrency("4,1").is_err());
        assert!(parse_concurrency("1,1").is_err());
        assert!(parse_concurrency("0").is_err());
        assert!(parse_concurrency("").is_err());
    }

    #[test]
    fn seeded_payload_has_exact_size_and_same_size_corruption_fails() {
        let expected = fixed_payload(741, 257);
        assert_eq!(expected.len(), 257);
        assert_ne!(expected, fixed_payload(742, 257));
        assert!(known_size_negative_control(&expected).is_ok());
        assert!(verify_exact(&expected, &expected));
        let mut corrupt = expected.clone();
        corrupt[128] ^= 1;
        assert_eq!(corrupt.len(), expected.len());
        assert!(!verify_exact(&expected, &corrupt));
        assert!(!verify_exact(&expected, &expected[..expected.len() - 1]));
    }

    #[test]
    fn workload_caps_are_part_of_validated_inputs() {
        let parsed = Args::parse_values([
            "--redis-addr".to_owned(),
            "127.0.0.1:16379".to_owned(),
            "--workload".to_owned(),
            "cache".to_owned(),
            "--payload-bytes".to_owned(),
            MAX_PAYLOAD_BYTES.to_string(),
        ]);
        assert!(parsed.is_ok());
        let rejected = Args::parse_values([
            "--redis-addr".to_owned(),
            "127.0.0.1:16379".to_owned(),
            "--payload-bytes".to_owned(),
            (MAX_PAYLOAD_BYTES + 1).to_string(),
        ]);
        assert!(rejected.is_err());
    }
}
