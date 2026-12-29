//! Allocation probes for shared mesh APIs. The allocator is linked only into
//! this standalone measurement binary, never into a product library.

#[path = "../../../redis-twin/measure/src/meter.rs"]
mod meter;

use bytes::Bytes;
use mesh_cache_distributed::{MemoryStore, Store};
use mesh_coordination::{
    AcquireOutcome, InMemoryBackend, LeaseBackend, LeaseKey, LeaseToken, MutationOutcome,
    PublishedOutcome,
};
use mesh_http::BodyBudget;
use mesh_test_support::qualification::{
    Counts, FixtureState, RunMetadata, Scenario, ScenarioContext, ScenarioDescriptor,
    ScenarioRecord, Verdict, run_scenario,
};
use std::{
    collections::BTreeMap,
    env,
    future::Future,
    hint::black_box,
    pin::{Pin, pin},
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::runtime::{Builder, Runtime};

const WARMUP: usize = 256;
const COUNT: usize = 16_384;
const REPEATS: usize = 3;
const BYTE: u8 = 0x57;
const CACHE_KEY: &[u8] = b"measure\0warm";
const RETAINED_AGE: Duration = Duration::from_secs(3600);
const CONTROL_BYTES: usize = 64;
const SCENARIO_TIMEOUT: Duration = Duration::from_secs(30);

fn poll<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

fn ready<F: Future>(future: F) -> F::Output {
    let Poll::Ready(value) = poll(pin!(future)) else {
        panic!("expected an immediate in-memory result");
    };
    value
}

fn verify_bytes(bytes: &[u8], size: usize) -> Result<(), String> {
    if bytes.len() != size || bytes.first() != Some(&BYTE) || bytes.last() != Some(&BYTE) {
        return Err(format!("expected a verified {size}-byte synthetic payload"));
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Probe {
    WarmCacheHit { size: usize },
    PeerBodyHandoff { size: usize },
    CoordinationRead { size: usize },
}

impl Probe {
    fn name(self) -> String {
        match self {
            Self::WarmCacheHit { size } => format!("warm_cache_hit_{size}"),
            Self::PeerBodyHandoff { size } => format!("peer_body_handoff_{size}"),
            Self::CoordinationRead { size } => format!("coordination_read_published_{size}"),
        }
    }

    fn size(self) -> usize {
        match self {
            Self::WarmCacheHit { size }
            | Self::PeerBodyHandoff { size }
            | Self::CoordinationRead { size } => size,
        }
    }

    fn allocation_limit(self) -> u64 {
        match self {
            Self::WarmCacheHit { .. } => 0,
            Self::PeerBodyHandoff { .. } => 2,
            // The in-memory actor sends one owned command and a oneshot reply.
            // Eight leaves room for the fixed-toolchain Tokio command details.
            Self::CoordinationRead { .. } => 8,
        }
    }

    fn has_negative_control(self) -> bool {
        matches!(self, Self::WarmCacheHit { size: 64 })
    }
}

enum Prepared {
    Cache {
        store: MemoryStore,
        size: usize,
    },
    Body {
        budget: Arc<BodyBudget>,
        input: Bytes,
        size: usize,
    },
    Coordination {
        runtime: Runtime,
        backend: InMemoryBackend,
        key: LeaseKey,
        generation: u64,
        size: usize,
    },
}

struct AllocationScenario {
    probe: Probe,
    negative_control: bool,
    prepared: Option<Prepared>,
    samples: Vec<meter::Sample>,
    completed: u64,
    retained_buffer_bytes: usize,
    operation_state_restored: bool,
    teardown_completed: bool,
}

impl AllocationScenario {
    fn new(probe: Probe, negative_control: bool) -> Self {
        Self {
            probe,
            negative_control,
            prepared: None,
            samples: Vec::new(),
            completed: 0,
            retained_buffer_bytes: probe.size(),
            operation_state_restored: true,
            teardown_completed: false,
        }
    }

    fn run_sync(&mut self, context: &ScenarioContext) -> Result<(), String> {
        for _ in 0..WARMUP {
            self.operation_once()?;
        }
        for repeat in 0..REPEATS {
            if context.remaining().is_zero() {
                return Err("scenario deadline elapsed before a measured repeat".to_owned());
            }
            let start = meter::Start::now();
            for _ in 0..COUNT {
                self.operation_once()?;
                self.completed += 1;
            }
            self.inject_control(repeat);
            self.samples.push(start.finish());
        }
        Ok(())
    }

    fn operation_once(&mut self) -> Result<(), String> {
        match self.prepared.as_mut() {
            Some(Prepared::Cache { store, size }) => {
                let hit = black_box(ready(store.get(black_box(CACHE_KEY))))
                    .map_err(|error| format!("cache lookup failed: {error:?}"))?
                    .ok_or_else(|| "expected a warm cache hit".to_owned())?;
                verify_bytes(&hit.value, *size)?;
                drop(black_box(hit));
                Ok(())
            }
            Some(Prepared::Body {
                budget,
                input,
                size,
            }) => {
                let received = budget
                    .receive_owned(black_box(input.clone()))
                    .map_err(|error| format!("peer body receive failed: {error:?}"))?;
                verify_bytes(received.as_ref(), *size)?;
                let handed_off = received.into_shared();
                verify_bytes(handed_off.as_ref(), *size)?;
                let bytes = handed_off.into_bytes();
                verify_bytes(&bytes, *size)?;
                drop(black_box(bytes));
                self.operation_state_restored &=
                    budget.stream_bytes() == 0 && budget.connection_bytes() == 0;
                Ok(())
            }
            Some(Prepared::Coordination { .. }) => {
                Err("coordination probes must run on the scenario's Tokio runtime".to_owned())
            }
            None => Err("scenario setup did not prepare an operation".to_owned()),
        }
    }

    fn inject_control(&self, repeat: usize) {
        if self.negative_control && self.probe.has_negative_control() && repeat == 0 {
            drop(black_box(vec![BYTE; CONTROL_BYTES]));
        }
    }

    fn run_coordination(&mut self, context: &ScenarioContext) -> Result<(), String> {
        let Some(Prepared::Coordination {
            runtime,
            backend,
            key,
            generation,
            size,
        }) = self.prepared.as_mut()
        else {
            return Err("coordination setup did not prepare an operation".to_owned());
        };

        let negative_control = self.negative_control;
        let probe = self.probe;
        let (samples, completed) = runtime.block_on(async {
            for _ in 0..WARMUP {
                read_publication(backend, key, *generation, *size).await?;
            }
            let mut samples = Vec::with_capacity(REPEATS);
            let mut completed = 0_u64;
            for repeat in 0..REPEATS {
                if context.remaining().is_zero() {
                    return Err("scenario deadline elapsed before a measured repeat".to_owned());
                }
                let start = meter::Start::now();
                for _ in 0..COUNT {
                    read_publication(backend, key, *generation, *size).await?;
                    completed += 1;
                }
                if negative_control && probe.has_negative_control() && repeat == 0 {
                    drop(black_box(vec![BYTE; CONTROL_BYTES]));
                }
                samples.push(start.finish());
            }
            Ok::<_, String>((samples, completed))
        })?;
        self.samples = samples;
        self.completed = completed;
        Ok(())
    }

    fn sample_median(&self, project: impl Fn(&meter::Sample) -> i128) -> i128 {
        let mut values = self.samples.iter().map(project).collect::<Vec<_>>();
        if values.is_empty() {
            return 0;
        }
        values.sort_unstable();
        values[values.len() / 2]
    }

    fn metrics_evidence(&self) -> BTreeMap<String, String> {
        let per_op = |value: i128| format!("{:.6}", value as f64 / COUNT as f64);
        let allocations = self.sample_median(|sample| i128::from(sample.allocations()));
        let reallocations = self.sample_median(|sample| i128::from(sample.reallocations()));
        let requested_bytes = self.sample_median(|sample| i128::from(sample.requested_bytes()));
        let net_live = self.sample_median(meter::Sample::net_live_bytes);
        let peak_extra = self.sample_median(|sample| i128::from(sample.peak_extra_live_bytes()));
        let mut evidence = BTreeMap::from([
            ("operations_per_repeat".to_owned(), COUNT.to_string()),
            ("repeats".to_owned(), REPEATS.to_string()),
            ("allocations_per_operation".to_owned(), per_op(allocations)),
            (
                "reallocations_per_operation".to_owned(),
                per_op(reallocations),
            ),
            (
                "requested_bytes_per_operation".to_owned(),
                per_op(requested_bytes),
            ),
            (
                "net_live_delta_bytes_per_operation".to_owned(),
                per_op(net_live),
            ),
            ("peak_extra_live_bytes".to_owned(), peak_extra.to_string()),
            (
                "retained_buffer_bytes".to_owned(),
                self.retained_buffer_bytes.to_string(),
            ),
            (
                "allocation_limit_per_operation".to_owned(),
                self.probe.allocation_limit().to_string(),
            ),
            (
                "allocations_by_repeat".to_owned(),
                self.samples
                    .iter()
                    .map(|sample| sample.allocations().to_string())
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            (
                "variant".to_owned(),
                env::var("AGENT_UPLINK_VARIANT").unwrap_or_else(|_| "unmatched".to_owned()),
            ),
            (
                "match_id".to_owned(),
                env::var("AGENT_UPLINK_MATCH_ID").unwrap_or_else(|_| "unmatched".to_owned()),
            ),
            (
                "negative_control".to_owned(),
                if self.negative_control && self.probe.has_negative_control() {
                    "one 64-byte allocation injected in repeat 1".to_owned()
                } else {
                    "none".to_owned()
                },
            ),
        ]);
        evidence.insert(
            "peak_extra_live_bytes_by_repeat".to_owned(),
            self.samples
                .iter()
                .map(|sample| sample.peak_extra_live_bytes().to_string())
                .collect::<Vec<_>>()
                .join(","),
        );
        evidence
    }
}

async fn read_publication(
    backend: &InMemoryBackend,
    key: &LeaseKey,
    generation: u64,
    size: usize,
) -> Result<(), String> {
    let published = backend
        .read_published(black_box(key))
        .await
        .map_err(|error| format!("coordination read failed: {error}"))?
        .ok_or_else(|| "expected a published coordination value".to_owned())?;
    if published.generation != generation {
        return Err("coordination read returned a different generation".to_owned());
    }
    verify_bytes(published.outcome.payload(), size)?;
    drop(black_box(published));
    Ok(())
}

impl Scenario for AllocationScenario {
    fn descriptor(&self) -> ScenarioDescriptor {
        ScenarioDescriptor::new(self.probe.name(), SCENARIO_TIMEOUT, "operation")
            .requires("synthetic_in_memory_mesh_apis")
    }

    fn setup(&mut self, _context: &ScenarioContext) -> Result<(), String> {
        let size = self.probe.size();
        self.prepared = Some(match self.probe {
            Probe::WarmCacheHit { .. } => {
                let store = MemoryStore::new(1, 8, 64 * 1024)
                    .map_err(|error| format!("cache fixture setup failed: {error:?}"))?;
                let payload = vec![BYTE; size];
                ready(store.put(CACHE_KEY, &payload, RETAINED_AGE))
                    .map_err(|error| format!("cache fixture setup failed: {error:?}"))?;
                drop(payload);
                Prepared::Cache { store, size }
            }
            Probe::PeerBodyHandoff { .. } => Prepared::Body {
                budget: BodyBudget::new(Arc::new(AtomicUsize::new(0)), size, size, size),
                input: Bytes::from(vec![BYTE; size]),
                size,
            },
            Probe::CoordinationRead { .. } => {
                let runtime = Builder::new_current_thread()
                    .enable_time()
                    .build()
                    .map_err(|error| format!("Tokio fixture runtime setup failed: {error}"))?;
                let (backend, key, generation) = runtime.block_on(async {
                    let backend = InMemoryBackend::new(8)
                        .map_err(|error| format!("coordination fixture setup failed: {error}"))?;
                    let key = LeaseKey::new("measure", "published-v1")
                        .map_err(|error| format!("coordination fixture setup failed: {error}"))?;
                    let lease = match backend
                        .acquire(&key, LeaseToken::new(), RETAINED_AGE)
                        .await
                        .map_err(|error| format!("coordination fixture setup failed: {error}"))?
                    {
                        AcquireOutcome::Acquired(lease) => lease,
                        AcquireOutcome::Busy(_) => {
                            return Err("coordination fixture key unexpectedly busy".to_owned());
                        }
                    };
                    let payload = Bytes::from(vec![BYTE; size]);
                    if backend
                        .complete(&lease, PublishedOutcome::Success(payload), RETAINED_AGE)
                        .await
                        .map_err(|error| format!("coordination fixture setup failed: {error}"))?
                        != MutationOutcome::Applied
                    {
                        return Err("coordination fixture publication was not applied".to_owned());
                    }
                    let generation = lease.generation();
                    read_publication(&backend, &key, generation, size).await?;
                    Ok::<_, String>((backend, key, generation))
                })?;
                Prepared::Coordination {
                    runtime,
                    backend,
                    key,
                    generation,
                    size,
                }
            }
        });
        Ok(())
    }

    fn run(
        &mut self,
        context: &ScenarioContext,
    ) -> Result<mesh_test_support::qualification::Load, String> {
        let started = Instant::now();
        if matches!(self.prepared.as_ref(), Some(Prepared::Coordination { .. })) {
            self.run_coordination(context)?;
        } else {
            self.run_sync(context)?;
        }
        Ok(mesh_test_support::qualification::Load {
            offered: (COUNT * REPEATS) as u64,
            completed: self.completed,
            concurrency: 1,
            duration_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        })
    }

    fn check(
        &mut self,
        _context: &ScenarioContext,
        load: &mesh_test_support::qualification::Load,
    ) -> Result<Counts, String> {
        let expected = (COUNT * REPEATS) as u64;
        if load.offered != expected || load.completed != expected || self.completed != expected {
            return Err(format!(
                "incomplete operation count: offered {}, completed {}, expected {expected}",
                load.offered, load.completed
            ));
        }
        if self.samples.len() != REPEATS {
            return Err(format!("expected {REPEATS} measured repeats"));
        }
        if self
            .samples
            .iter()
            .any(|sample| sample.net_live_bytes() != 0)
        {
            return Err("net live requested bytes changed after a complete repeat".to_owned());
        }
        if self
            .samples
            .iter()
            .any(|sample| sample.reallocations() != 0)
        {
            return Err("unexpected reallocations in the measured operation".to_owned());
        }
        let allocation_limit = self.probe.allocation_limit() * COUNT as u64;
        if self
            .samples
            .iter()
            .any(|sample| sample.allocations() > allocation_limit)
        {
            return Err(format!(
                "allocation limit {} per operation exceeded in at least one repeat",
                self.probe.allocation_limit()
            ));
        }
        if !self.operation_state_restored {
            return Err("the operation left its body budget charged".to_owned());
        }
        Ok(Counts {
            successes: expected,
            failures: 0,
        })
    }

    fn teardown(&mut self, _context: &ScenarioContext) -> Result<(), String> {
        match self.prepared.take() {
            Some(Prepared::Body { budget, .. }) => {
                self.operation_state_restored &=
                    budget.stream_bytes() == 0 && budget.connection_bytes() == 0;
            }
            Some(Prepared::Coordination {
                runtime, backend, ..
            }) => {
                // Drop the last sender before yielding so the actor observes
                // the closed command queue and releases its retained record.
                drop(backend);
                runtime.block_on(tokio::task::yield_now());
                drop(runtime);
            }
            Some(Prepared::Cache { .. }) | None => {}
        }
        self.teardown_completed = true;
        Ok(())
    }

    fn cleanup_checks(&self) -> BTreeMap<String, bool> {
        BTreeMap::from([
            (
                "operation_state_restored".to_owned(),
                self.operation_state_restored,
            ),
            ("fixture_dropped".to_owned(), self.prepared.is_none()),
        ])
    }

    fn evidence(&self) -> BTreeMap<String, String> {
        let mut evidence = self.metrics_evidence();
        evidence.insert(
            "completed_operations".to_owned(),
            self.completed.to_string(),
        );
        evidence.insert(
            "teardown_completed".to_owned(),
            self.teardown_completed.to_string(),
        );
        evidence
    }
}

fn metadata() -> Result<RunMetadata, String> {
    let revision = env::var("AGENT_UPLINK_REVISION")
        .map_err(|_| "set AGENT_UPLINK_REVISION to the measured source revision".to_owned())?;
    let toolchain = env::var("AGENT_UPLINK_TOOLCHAIN")
        .map_err(|_| "set AGENT_UPLINK_TOOLCHAIN to the exact rustc version".to_owned())?;
    let variant = env::var("AGENT_UPLINK_VARIANT")
        .map_err(|_| "set AGENT_UPLINK_VARIANT to baseline or candidate".to_owned())?;
    let match_id = env::var("AGENT_UPLINK_MATCH_ID")
        .map_err(|_| "set AGENT_UPLINK_MATCH_ID to the shared comparison name".to_owned())?;
    Ok(RunMetadata {
        seed: 741,
        revision,
        toolchain,
        features: vec!["peak-allocation".to_owned()],
        environment: BTreeMap::from([
            ("os".to_owned(), std::env::consts::OS.to_owned()),
            ("arch".to_owned(), std::env::consts::ARCH.to_owned()),
            (
                "available_parallelism".to_owned(),
                std::thread::available_parallelism()
                    .map_or(1, usize::from)
                    .to_string(),
            ),
            (
                "ci".to_owned(),
                env::var("CI").unwrap_or_else(|_| "false".to_owned()),
            ),
            (
                "build_profile".to_owned(),
                if cfg!(debug_assertions) {
                    "debug"
                } else {
                    "release"
                }
                .to_owned(),
            ),
            ("variant".to_owned(), variant),
            ("match_id".to_owned(), match_id),
        ]),
    })
}

fn run() -> Result<ExitCode, String> {
    if meter::CPU {
        return Err("the shared allocation report requires the allocator mode; --features cpu is unsupported".to_owned());
    }
    if !meter::PEAK {
        return Err("the shared allocation report requires --features peak-allocation".to_owned());
    }
    let args = env::args().skip(1).collect::<Vec<_>>();
    let negative_control = match args.as_slice() {
        [] => false,
        [flag] if flag == "--negative-control" => true,
        _ => return Err("usage: mesh-shared-budgets [--negative-control]".to_owned()),
    };
    let metadata = metadata()?;
    let fixture_states = [FixtureState::available("synthetic_in_memory_mesh_apis")];
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let scratch_root = env::temp_dir();
    let probes = [
        Probe::WarmCacheHit { size: 64 },
        Probe::WarmCacheHit { size: 16 * 1024 },
        Probe::PeerBodyHandoff { size: 64 },
        Probe::PeerBodyHandoff { size: 16 * 1024 },
        Probe::CoordinationRead { size: 64 },
    ];
    let mut records = Vec::with_capacity(probes.len());
    for (index, probe) in probes.into_iter().enumerate() {
        let mut scenario = AllocationScenario::new(probe, negative_control);
        let scratch = scratch_root.join(format!(
            "agentuplink-mesh-alloc-{}-{stamp}-{index}",
            std::process::id()
        ));
        records.push(run_scenario(
            &mut scenario,
            &metadata,
            &fixture_states,
            &scratch,
        ));
    }
    let expected_control_failure = negative_control
        && records.iter().any(|record| {
            record.scenario == "warm_cache_hit_64"
                && record.verdict == Verdict::Failed
                && record
                    .failure
                    .as_deref()
                    .is_some_and(|failure| failure.contains("allocation limit 0"))
        })
        && records
            .iter()
            .filter(|record| record.scenario != "warm_cache_hit_64")
            .all(|record| record.verdict == Verdict::Passed);
    for record in &records {
        println!("{}", record.to_json_line());
    }
    if negative_control {
        return Ok(if expected_control_failure {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(2)
        });
    }
    Ok(
        if records
            .iter()
            .all(|record: &ScenarioRecord| record.verdict == Verdict::Passed)
        {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(2)
        },
    )
}

fn main() -> ExitCode {
    run().unwrap_or_else(|error| {
        eprintln!("{error}");
        ExitCode::FAILURE
    })
}
