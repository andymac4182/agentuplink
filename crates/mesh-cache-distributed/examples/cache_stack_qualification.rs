//! Opt-in qualification of the composed cache stack over real loopback sockets.
//!
//! Build this example with `cache-stack-qualification`, then let
//! `scripts/mesh-qualify.py` supervise it as an external scenario binary. The
//! example uses synthetic values, a private disposable Redis process, two
//! independent managed Redis owners, production memory and disk stores, and a
//! challenge authenticated peer adapter.

#[path = "cache_stack_qualification/managed.rs"]
mod managed;
#[path = "cache_stack_qualification/peer.rs"]
mod peer;
#[path = "cache_stack_qualification/pressure.rs"]
mod pressure;
#[path = "cache_stack_qualification/reference.rs"]
mod reference;

use managed::{Outage, OutageOutcome, managed_owner, managed_store_round_trip};
use peer::{
    LoopbackPeers, PeerListener, PeerServerCounters, make_peer_backend, start_peer_listener, target,
};
use pressure::{DiskPressureOutcome, run_disk_pressure};
use reference::{LargeReferenceOutcome, run_large_reference};

use bytes::Bytes;
use mesh_cache::{
    admission::TierBudget,
    disk::{DiskStore, DiskStoreConfig},
    memory::{BudgetAdmission, MemoryStore},
};
use mesh_cache_distributed::{
    Hit, Observation, Store,
    coordination::{CacheCoordinator, ReplicaAdvertisementCoordinator},
    engine::{
        AdvertisementRegistration, Engine, EngineConfig, HolderDiscoveryConfig, PeerBackend,
        ReplicaObjectMetadata,
    },
    redis::RedisStore,
};
use mesh_coordination::{LeaseToken, redis::RedisBackend};
use mesh_test_support::{
    qualification::{
        Counts, FixtureState, Load, RunMetadata, Scenario, ScenarioContext, ScenarioDescriptor,
        Verdict, run_scenario,
    },
    redis_process::RedisProcess,
};
use redis_transport::Owner;
use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant as StdInstant},
};
use tokio::{
    net::TcpListener,
    runtime::Runtime,
    sync::{Barrier, watch},
    task::JoinHandle,
    time::{self, Instant},
};

tokio::task_local! {
    static COLD_READER_ID: usize;
}

const CASE_NAME: &str = "complete-cache-stack";
const READERS: usize = 100;
const KEY: &[u8] = b"tenant/example/catalogue/v7";
const VALUE: &[u8] = b"synthetic immutable catalogue bytes for the full cache stack";
const VALUE_TTL: Duration = Duration::from_secs(120);
const FILL_NAMESPACE: &str = "cache-stack-fill-v1";
const REPLICA_NAMESPACE: &str = "cache-stack-replicas-v1";
const MEMORY_BYTES: usize = 256 * 1024;
const MEMORY_ENTRIES: usize = 16;
const DISK_BYTES: usize = 2 * 1024 * 1024;
const DISK_ENTRIES: usize = 32;
type MemoryTier = Arc<CountedStore<MemoryStore<BudgetAdmission>>>;
type DiskTier = Arc<CountedStore<DiskStore>>;
type StackEngine =
    Engine<MemoryTier, DiskTier, Arc<CountedOrigin>, LoopbackPeers, CacheCoordinator<RedisBackend>>;

fn main() -> ExitCode {
    match arguments() {
        Ok(args) => run(args),
        Err(error) => {
            eprintln!("cache stack qualification arguments: {error}");
            ExitCode::from(2)
        }
    }
}

struct Arguments {
    case: String,
    seed: u64,
    revision: String,
    toolchain: String,
    features: Vec<String>,
    scratch_dir: PathBuf,
    loopback_unavailable: bool,
}

fn arguments() -> Result<Arguments, String> {
    let mut args = std::env::args().skip(1);
    let mut case = None;
    let mut seed = None;
    let mut revision = None;
    let mut toolchain = None;
    let mut features = Vec::new();
    let mut scratch_dir = None;
    let mut loopback_unavailable = false;
    while let Some(flag) = args.next() {
        if flag == "--loopback-unavailable" {
            loopback_unavailable = true;
            continue;
        }
        let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--case" => case = Some(value),
            "--seed" => {
                seed = Some(
                    value
                        .parse()
                        .map_err(|_| "--seed must be an unsigned integer")?,
                )
            }
            "--revision" => revision = Some(value),
            "--toolchain" => toolchain = Some(value),
            "--features" => {
                features = value
                    .split(',')
                    .filter(|feature| !feature.is_empty())
                    .map(str::to_owned)
                    .collect()
            }
            "--scratch-dir" => scratch_dir = Some(PathBuf::from(value)),
            _ => return Err(format!("unknown argument {flag}")),
        }
    }
    Ok(Arguments {
        case: case.ok_or_else(|| "missing --case".to_owned())?,
        seed: seed.ok_or_else(|| "missing --seed".to_owned())?,
        revision: revision.ok_or_else(|| "missing --revision".to_owned())?,
        toolchain: toolchain.ok_or_else(|| "missing --toolchain".to_owned())?,
        features,
        scratch_dir: scratch_dir.ok_or_else(|| "missing --scratch-dir".to_owned())?,
        loopback_unavailable,
    })
}

fn run(args: Arguments) -> ExitCode {
    if args.case != CASE_NAME {
        eprintln!("unsupported cache stack case: {}", args.case);
        return ExitCode::from(2);
    }
    let redis_state = if RedisProcess::available() {
        FixtureState::available("disposable loopback redis-server")
    } else {
        FixtureState::unavailable(
            "disposable loopback redis-server",
            "redis-server is not on PATH",
        )
    };
    let loopback_state = if args.loopback_unavailable {
        FixtureState::unavailable(
            "authenticated loopback TCP",
            "disabled by qualification supervisor",
        )
    } else {
        FixtureState::available("authenticated loopback TCP")
    };
    let fixture_states = [redis_state, loopback_state];
    let metadata = RunMetadata {
        seed: args.seed,
        revision: args.revision,
        toolchain: args.toolchain,
        features: args.features,
        environment: BTreeMap::from([
            ("fixture".to_owned(), "synthetic-cache-stack".to_owned()),
            (
                "redis_scope".to_owned(),
                "owned-loopback-process".to_owned(),
            ),
        ]),
    };
    let mut scenario = CacheStackScenario::default();
    let record = run_scenario(&mut scenario, &metadata, &fixture_states, &args.scratch_dir);
    println!("{}", record.to_json_line());
    if record.verdict == Verdict::Passed {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[derive(Default)]
struct CacheStackScenario {
    runtime: Option<Runtime>,
    redis: Option<RedisProcess>,
    owners: [Option<Owner>; 2],
    nodes: [Option<NodeRuntime>; 2],
    peer_servers: BTreeMap<Bytes, PeerListener>,
    peer_server_stats: BTreeMap<Bytes, Arc<PeerServerCounters>>,
    peer_addresses: BTreeMap<Bytes, SocketAddr>,
    holder_tokens: BTreeMap<Bytes, LeaseToken>,
    origin: Arc<OriginCounters>,
    origin_release: Option<watch::Sender<bool>>,
    replication_release: Option<watch::Sender<bool>>,
    outcomes: Option<StackOutcomes>,
    evidence: BTreeMap<String, String>,
    cleanup: BTreeMap<String, bool>,
    cold_read_coverage: Arc<ColdReadCoverage>,
}

impl Scenario for CacheStackScenario {
    fn descriptor(&self) -> ScenarioDescriptor {
        ScenarioDescriptor::new(
            CASE_NAME,
            Duration::from_secs(90),
            "verified cache reads, Redis outage recovery and cleanup checks",
        )
        .requires("disposable loopback redis-server")
        .requires("authenticated loopback TCP")
    }

    fn setup(&mut self, context: &ScenarioContext) -> Result<(), String> {
        let redis = RedisProcess::start_ephemeral()
            .map_err(|error| format!("could not start owned loopback Redis: {error}"))?;
        let address = redis.address();
        self.redis = Some(redis);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .map_err(|error| format!("could not start cache qualification runtime: {error}"))?;
        self.runtime = Some(runtime);

        let (owner_a, owner_b) = {
            let _entered = self
                .runtime
                .as_ref()
                .expect("qualification runtime")
                .enter();
            (managed_owner(address), managed_owner(address))
        };
        self.owners = [Some(owner_a.clone()), Some(owner_b.clone())];
        let (origin_release, _) = watch::channel(false);
        let (replication_release, _) = watch::channel(false);
        self.origin_release = Some(origin_release);
        self.replication_release = Some(replication_release);
        self.holder_tokens = BTreeMap::from([
            (Bytes::from_static(b"cache-node-a"), LeaseToken::new()),
            (Bytes::from_static(b"cache-node-b"), LeaseToken::new()),
        ]);

        let cold_read_coverage = Arc::clone(&self.cold_read_coverage);
        let storage_a = self.runtime.as_ref().unwrap().block_on(open_node_stores(
            context.scratch_dir.join("node-a"),
            Arc::clone(&cold_read_coverage),
        ))?;
        self.nodes[0] = Some(NodeRuntime {
            storage: Some(storage_a.clone()),
            engine: None,
            worker: None,
            peer_client: None,
        });
        let storage_b = self.runtime.as_ref().unwrap().block_on(open_node_stores(
            context.scratch_dir.join("node-b"),
            Arc::clone(&cold_read_coverage),
        ))?;
        self.nodes[1] = Some(NodeRuntime {
            storage: Some(storage_b.clone()),
            engine: None,
            worker: None,
            peer_client: None,
        });
        let server_a = self
            .runtime
            .as_ref()
            .unwrap()
            .block_on(start_peer_listener(
                Bytes::from_static(b"cache-node-a"),
                [0xa1; 32],
                stores_for_peer(&storage_a),
            ))?;
        self.peer_addresses
            .insert(server_a.peer.clone(), server_a.address);
        self.peer_server_stats
            .insert(server_a.peer.clone(), Arc::clone(&server_a.counters));
        self.peer_servers.insert(server_a.peer.clone(), server_a);
        let server_b = self
            .runtime
            .as_ref()
            .unwrap()
            .block_on(start_peer_listener(
                Bytes::from_static(b"cache-node-b"),
                [0xb2; 32],
                stores_for_peer(&storage_b),
            ))?;
        self.peer_addresses
            .insert(server_b.peer.clone(), server_b.address);
        self.peer_server_stats
            .insert(server_b.peer.clone(), Arc::clone(&server_b.counters));
        self.peer_servers.insert(server_b.peer.clone(), server_b);

        let origin_a = Arc::new(CountedOrigin::new(
            Bytes::from_static(b"cache-node-a"),
            Arc::clone(&self.origin),
            self.origin_release.as_ref().unwrap().subscribe(),
        ));
        let origin_b = Arc::new(CountedOrigin::new(
            Bytes::from_static(b"cache-node-b"),
            Arc::clone(&self.origin),
            self.origin_release.as_ref().unwrap().subscribe(),
        ));
        let gate_a = self.replication_release.as_ref().unwrap().subscribe();
        let gate_b = self.replication_release.as_ref().unwrap().subscribe();
        let backend_a = Arc::new(
            RedisBackend::with_managed_owner(owner_a.clone()).with_timeout(Duration::from_secs(4)),
        );
        let backend_b = Arc::new(
            RedisBackend::with_managed_owner(owner_b.clone()).with_timeout(Duration::from_secs(4)),
        );
        let peer_a = make_peer_backend(
            Bytes::from_static(b"cache-node-a"),
            vec![target(
                b"cache-node-b",
                *self.peer_addresses.get(&b"cache-node-b"[..]).unwrap(),
                [0xb2; 32],
            )],
            Arc::clone(&backend_a),
            self.holder_tokens.clone(),
            gate_a,
        )?;
        let peer_b = make_peer_backend(
            Bytes::from_static(b"cache-node-b"),
            vec![target(
                b"cache-node-a",
                *self.peer_addresses.get(&b"cache-node-a"[..]).unwrap(),
                [0xa1; 32],
            )],
            Arc::clone(&backend_b),
            self.holder_tokens.clone(),
            gate_b,
        )?;
        self.nodes[0] = Some(
            self.runtime
                .as_ref()
                .unwrap()
                .block_on(build_node(storage_a, origin_a, peer_a, backend_a))?,
        );
        self.nodes[1] = Some(
            self.runtime
                .as_ref()
                .unwrap()
                .block_on(build_node(storage_b, origin_b, peer_b, backend_b))?,
        );
        Ok(())
    }

    fn run(&mut self, context: &ScenarioContext) -> Result<Load, String> {
        let runtime = self
            .runtime
            .take()
            .ok_or_else(|| "qualification runtime was not initialized".to_owned())?;
        let result = runtime.block_on(self.run_stack(context));
        self.runtime = Some(runtime);
        result
    }

    fn check(&mut self, _context: &ScenarioContext, _load: &Load) -> Result<Counts, String> {
        let outcomes = self
            .outcomes
            .as_ref()
            .ok_or_else(|| "stack workload did not produce outcome counters".to_owned())?;
        let checks = [
            (
                "all_100_cold_reads_verified",
                outcomes.reader_successes == READERS,
            ),
            (
                "each_cold_reader_reached_both_local_tiers",
                self.cold_read_coverage.has_all_readers(READERS),
            ),
            ("one_origin_attempt", outcomes.origin_attempts == 1),
            ("one_healthy_origin_fill", outcomes.origin_fills == 1),
            ("managed_redis_store_round_trip", outcomes.managed_store_hit),
            (
                "managed_redis_store_invalidation",
                outcomes.managed_store_invalidated,
            ),
            (
                "managed_redis_store_round_tripped_through_both_owners",
                outcomes.managed_store_b_hit && outcomes.managed_store_b_invalidated,
            ),
            (
                "independent_managed_owners_opened_connections",
                outcomes
                    .managed_owner_connections
                    .iter()
                    .all(|count| *count > 0),
            ),
            ("bad_peer_proof_rejected", outcomes.auth_rejected),
            (
                "bad_peer_proof_rejection_counted_at_server",
                outcomes.bad_proof_rejections > 0,
            ),
            ("peer_replica_write_committed", outcomes.replica_writes > 0),
            (
                "peer_write_reached_both_production_tiers",
                outcomes.replica_memory_puts > 0 && outcomes.replica_disk_puts > 0,
            ),
            (
                "authenticated_peer_read_used_real_socket",
                outcomes.peer_reads > 0
                    && outcomes.authenticated_peer_reads > 0
                    && outcomes.peer_server_reads > 0
                    && outcomes.peer_server_authentications > 0,
            ),
            ("peer_hit_served_by_peer_tier", outcomes.peer_hit),
            (
                "peer_hit_missed_both_local_tiers",
                outcomes.peer_memory_misses > 0 && outcomes.peer_disk_misses > 0,
            ),
            (
                "peer_hit_attributed_to_peer_memory_or_disk",
                outcomes.peer_hits > 0 && outcomes.peer_serving_tier != "none",
            ),
            (
                "peer_hit_did_not_read_origin",
                outcomes.origin_unchanged_after_peer,
            ),
            (
                "bounded_holder_discovery_found_replica",
                outcomes.holder_hints > 0,
            ),
            (
                "bounded_holder_discovery_was_invoked",
                outcomes.holder_queries > 0,
            ),
            (
                "replica_advertisement_path_was_invoked",
                outcomes.advertisement_calls > 0,
            ),
            (
                "corrupt_replica_rejected_and_publication_reused",
                outcomes.corrupt_fallback,
            ),
            (
                "corrupt_peer_bytes_were_injected",
                outcomes.corrupt_replica_seen,
            ),
            (
                "corrupt_peer_socket_returned_a_hit",
                outcomes.corrupt_peer_reads > 0 && outcomes.corrupt_peer_hits > 0,
            ),
            (
                "corrupt_peer_fallback_missed_local_tiers",
                outcomes.corrupt_local_memory_misses > 0 && outcomes.corrupt_local_disk_misses > 0,
            ),
            (
                "corrupt_replica_did_not_trigger_origin",
                outcomes.origin_unchanged_after_corrupt,
            ),
            (
                "replica_restored_after_corruption_control",
                outcomes.advertisement_restored,
            ),
            (
                "corruption_control_invalidated_local_replica",
                outcomes.replica_invalidations > 0,
            ),
            (
                "replica_advertisement_withdrawn_on_worker_shutdown",
                outcomes.advertisement_withdrawn_on_shutdown,
            ),
            (
                "large_reference_path_verified",
                outcomes.large_reference.verified,
            ),
            (
                "large_reference_source_filled_once",
                outcomes.large_reference.source_reads == 1,
            ),
            (
                "large_reference_stage_budget_released",
                outcomes.large_reference.stage_budget_available,
            ),
            (
                "concurrent_disk_budget_rejects_and_recovers",
                outcomes.disk_pressure.passed,
            ),
            (
                "disk_pressure_observed_one_admission_and_one_rejection",
                outcomes.disk_pressure.first_admissions == 1
                    && outcomes.disk_pressure.rejections == 1,
            ),
            (
                "disk_pressure_admitted_value_was_read",
                outcomes.disk_pressure.admitted_value_hit,
            ),
            (
                "disk_pressure_rejected_value_succeeded_after_release",
                outcomes.disk_pressure.recovered_admission
                    && outcomes.disk_pressure.recovered_value_hit,
            ),
            (
                "disk_pressure_budget_released_after_close",
                outcomes.disk_pressure.budget_released,
            ),
            (
                "redis_command_failed_within_outage_deadline",
                outcomes.disk_restart.outage.reads_failed && outcomes.disk_restart.outage.bounded,
            ),
            (
                "owned_redis_restarted_after_outage",
                outcomes.disk_restart.outage.restarted,
            ),
            (
                "both_owners_reconnected_after_redis_restart",
                outcomes.disk_restart.outage.both_recovered(),
            ),
            (
                "managed_redis_store_round_trip_recovered",
                outcomes.disk_restart.outage.round_trips,
            ),
            (
                "disk_hit_after_disk_store_reopen",
                outcomes.disk_restart.disk_hit,
            ),
            (
                "disk_hit_succeeded_with_redis_unavailable",
                outcomes.disk_restart.outage.unavailable && outcomes.disk_restart.hit_returned,
            ),
            (
                "disk_hit_missed_reopened_memory",
                outcomes.disk_restart.memory_misses > 0,
            ),
            (
                "disk_hit_skipped_peer_and_origin",
                outcomes.disk_restart.peer_reads == 0 && outcomes.disk_restart.origin_unchanged,
            ),
            (
                "composed_tier_budgets_remained_bounded",
                outcomes.disk_restart.tier_budgets_bounded,
            ),
        ];
        let failed = checks
            .iter()
            .filter_map(|(name, passed)| (!passed).then_some(*name))
            .collect::<Vec<_>>();
        let failures = failed.len() as u64;
        if !failed.is_empty() {
            self.evidence
                .insert("failed_checks".to_owned(), failed.join(","));
        }
        Ok(Counts {
            successes: checks.len() as u64 - failures,
            failures,
        })
    }

    fn teardown(&mut self, _context: &ScenarioContext) -> Result<(), String> {
        let Some(runtime) = self.runtime.take() else {
            if let Some(redis) = self.redis.as_mut() {
                redis.stop().map_err(|error| error.to_string())?;
            }
            return Ok(());
        };
        let cleanup = runtime.block_on(async { self.cleanup_runtime().await });
        drop(runtime);
        cleanup
    }

    fn cleanup_checks(&self) -> BTreeMap<String, bool> {
        self.cleanup.clone()
    }

    fn evidence(&self) -> BTreeMap<String, String> {
        self.evidence.clone()
    }
}

impl CacheStackScenario {
    fn managed_owners(&self) -> Result<[Owner; 2], String> {
        Ok([
            self.owners[0]
                .as_ref()
                .ok_or_else(|| "node A Redis owner is missing".to_owned())?
                .clone(),
            self.owners[1]
                .as_ref()
                .ok_or_else(|| "node B Redis owner is missing".to_owned())?
                .clone(),
        ])
    }

    async fn run_stack(&mut self, context: &ScenarioContext) -> Result<Load, String> {
        let owners = self.managed_owners()?;
        let engines = [
            Arc::clone(
                self.nodes[0]
                    .as_ref()
                    .and_then(|node| node.engine.as_ref())
                    .ok_or_else(|| "node A engine is missing".to_owned())?,
            ),
            Arc::clone(
                self.nodes[1]
                    .as_ref()
                    .and_then(|node| node.engine.as_ref())
                    .ok_or_else(|| "node B engine is missing".to_owned())?,
            ),
        ];
        let peer_clients = [
            self.nodes[0]
                .as_ref()
                .and_then(|node| node.peer_client.as_ref())
                .cloned()
                .ok_or_else(|| "node A peer adapter is missing".to_owned())?,
            self.nodes[1]
                .as_ref()
                .and_then(|node| node.peer_client.as_ref())
                .cloned()
                .ok_or_else(|| "node B peer adapter is missing".to_owned())?,
        ];
        let storages = [
            self.nodes[0]
                .as_ref()
                .and_then(|node| node.storage.as_ref())
                .cloned()
                .ok_or_else(|| "node A stores are missing".to_owned())?,
            self.nodes[1]
                .as_ref()
                .and_then(|node| node.storage.as_ref())
                .cloned()
                .ok_or_else(|| "node B stores are missing".to_owned())?,
        ];
        let origin = Arc::clone(&self.origin);
        let cold_read_coverage = Arc::clone(&self.cold_read_coverage);
        let origin_release = self.origin_release.as_ref().unwrap().clone();
        let replication_release = self.replication_release.as_ref().unwrap().clone();
        let server_stats = self.peer_server_stats.clone();
        let addresses = self.peer_addresses.clone();
        let tokens = self.holder_tokens.clone();
        let scratch = context.scratch_dir.clone();
        let started = StdInstant::now();
        let outcomes = async move {
            let auth_target = target(
                b"cache-node-b",
                *addresses
                    .get(&b"cache-node-b"[..])
                    .ok_or("node B address missing")?,
                [0xb2; 32],
            );
            let auth_server = server_stats
                .get(&Bytes::from_static(b"cache-node-b"))
                .ok_or("node B peer server counters missing")?;
            let rejected_before = auth_server.rejected.load(Ordering::Acquire);
            let auth_rejected = peer_clients[0]
                .rejects_bad_proof(&auth_target)
                .await
                .map_err(|error| error.to_string())?;
            let bad_proof_rejections = auth_server
                .rejected
                .load(Ordering::Acquire)
                .saturating_sub(rejected_before);

            let managed_store_a = RedisStore::with_owner(
                owners[0].clone(),
                b"cache-stack-managed-store-a",
                128,
                1024,
            )
            .map_err(|error| error.to_string())?;
            let managed_store_b = RedisStore::with_owner(
                owners[1].clone(),
                b"cache-stack-managed-store-b",
                128,
                1024,
            )
            .map_err(|error| error.to_string())?;
            let (store_a_result, store_b_result) = tokio::join!(
                managed_store_round_trip(
                    &managed_store_a,
                    b"managed-store-probe-a",
                    b"synthetic redis store owner a",
                ),
                managed_store_round_trip(
                    &managed_store_b,
                    b"managed-store-probe-b",
                    b"synthetic redis store owner b",
                ),
            );
            let (managed_store_hit, managed_store_invalidated) = store_a_result?;
            let (managed_store_b_hit, managed_store_b_invalidated) = store_b_result?;
            let managed_owner_connections =
                [owners[0].stats().connections, owners[1].stats().connections];

            let barrier = Arc::new(Barrier::new(READERS + 1));
            let mut readers = Vec::with_capacity(READERS);
            for index in 0..READERS {
                let barrier = Arc::clone(&barrier);
                let engine = Arc::clone(&engines[index % 2]);
                readers.push(tokio::spawn(async move {
                    COLD_READER_ID
                        .scope(index, async move {
                            barrier.wait().await;
                            engine
                                .get_verified_with_metadata(
                                    KEY,
                                    ReplicaObjectMetadata::from_value(VALUE),
                                    |value| value == VALUE,
                                )
                                .await
                                .map(|hit| hit.is_some_and(|hit| hit.value == VALUE))
                                .map_err(|error| error.to_string())
                        })
                        .await
                }));
            }
            barrier.wait().await;
            wait_for_count(&origin.attempts, 1, Duration::from_secs(5)).await?;
            wait_for_cold_tier_misses(&cold_read_coverage, READERS, Duration::from_secs(10))
                .await?;
            let _ = origin_release.send(true);
            let mut reader_successes = 0usize;
            for reader in readers {
                let result = time::timeout(Duration::from_secs(20), reader)
                    .await
                    .map_err(|_| "cold reader exceeded its bounded deadline".to_owned())?
                    .map_err(|error| format!("cold reader task failed: {error}"))??;
                reader_successes += usize::from(result);
            }

            let _ = replication_release.send(true);
            wait_for_replica(&server_stats, Duration::from_secs(10)).await?;
            let origin_owner = if origin.node_a.load(Ordering::Acquire) == 1 {
                0
            } else if origin.node_b.load(Ordering::Acquire) == 1 {
                1
            } else {
                return Err("exactly one cache engine must own the synthetic origin fill".into());
            };
            let replica_node = 1 - origin_owner;
            let replica_id = if replica_node == 0 {
                Bytes::from_static(b"cache-node-a")
            } else {
                Bytes::from_static(b"cache-node-b")
            };
            let replica_writes = server_stats
                .get(&replica_id)
                .ok_or("replica server counters missing")?
                .writes
                .load(Ordering::Acquire);
            let source_peer_stats = Arc::clone(&peer_clients[origin_owner].counters);
            let holder_matches_before = source_peer_stats.holder_matches.load(Ordering::Acquire);

            let replica_token = *tokens
                .get(&replica_id)
                .ok_or("replica holder token missing")?;
            wait_for_advertisement(
                &peer_clients[origin_owner].advertisements,
                KEY,
                ReplicaObjectMetadata::from_value(VALUE),
                replica_token,
                Duration::from_secs(5),
            )
            .await?;

            let leader_stores = &storages[origin_owner];
            leader_stores
                .memory
                .invalidate(KEY)
                .await
                .map_err(|error| error.to_string())?;
            leader_stores
                .disk
                .invalidate(KEY)
                .await
                .map_err(|error| error.to_string())?;
            let memory_misses_before = leader_stores.memory.counters.misses.load(Ordering::Acquire);
            let disk_misses_before = leader_stores.disk.counters.misses.load(Ordering::Acquire);
            let peer_hits_before = source_peer_stats.hits.load(Ordering::Acquire);
            let peer_reads_before = source_peer_stats.reads.load(Ordering::Acquire);
            let authenticated_before = source_peer_stats
                .authenticated_requests
                .load(Ordering::Acquire);
            let peer_memory_hits_before = source_peer_stats.memory_hits.load(Ordering::Acquire);
            let peer_disk_hits_before = source_peer_stats.disk_hits.load(Ordering::Acquire);
            let origin_before_peer = origin.attempts.load(Ordering::Acquire);
            let peer_hit = engines[origin_owner]
                .get_verified_with_metadata(
                    KEY,
                    ReplicaObjectMetadata::from_value(VALUE),
                    |value| value == VALUE,
                )
                .await
                .map_err(|error| error.to_string())?
                .is_some_and(|hit| hit.value == VALUE);
            let peer_memory_misses = leader_stores
                .memory
                .counters
                .misses
                .load(Ordering::Acquire)
                .saturating_sub(memory_misses_before);
            let peer_disk_misses = leader_stores
                .disk
                .counters
                .misses
                .load(Ordering::Acquire)
                .saturating_sub(disk_misses_before);
            let peer_hits = source_peer_stats
                .hits
                .load(Ordering::Acquire)
                .saturating_sub(peer_hits_before);
            let authenticated_peer_reads = source_peer_stats
                .authenticated_requests
                .load(Ordering::Acquire)
                .saturating_sub(authenticated_before);
            let peer_reads = source_peer_stats
                .reads
                .load(Ordering::Acquire)
                .saturating_sub(peer_reads_before);
            let peer_memory_hits = source_peer_stats
                .memory_hits
                .load(Ordering::Acquire)
                .saturating_sub(peer_memory_hits_before);
            let peer_disk_hits = source_peer_stats
                .disk_hits
                .load(Ordering::Acquire)
                .saturating_sub(peer_disk_hits_before);
            let peer_serving_tier = if peer_memory_hits > 0 {
                "peer-memory"
            } else if peer_disk_hits > 0 {
                "peer-disk"
            } else {
                "none"
            };
            let origin_unchanged_after_peer =
                origin.attempts.load(Ordering::Acquire) == origin_before_peer;
            let holder_hints = source_peer_stats
                .holder_matches
                .load(Ordering::Acquire)
                .saturating_sub(holder_matches_before);

            // Replace the replica with deliberately invalid bytes while its
            // exact-object hint still names the committed value. The engine
            // must reject the peer response and recover the verified Redis
            // publication without asking the origin again.
            let replica_stores = &storages[replica_node];
            replica_stores
                .memory
                .invalidate(KEY)
                .await
                .map_err(|error| error.to_string())?;
            replica_stores
                .disk
                .invalidate(KEY)
                .await
                .map_err(|error| error.to_string())?;
            replica_stores
                .memory
                .put(KEY, b"bad synthetic peer bytes", VALUE_TTL)
                .await
                .map_err(|error| error.to_string())?;
            let corrupt_replica_seen = replica_stores
                .memory
                .get(KEY)
                .await
                .map_err(|error| error.to_string())?
                .is_some_and(|hit| hit.value == b"bad synthetic peer bytes"[..]);
            leader_stores
                .memory
                .invalidate(KEY)
                .await
                .map_err(|error| error.to_string())?;
            leader_stores
                .disk
                .invalidate(KEY)
                .await
                .map_err(|error| error.to_string())?;
            let corrupt_peer_reads_before = source_peer_stats.reads.load(Ordering::Acquire);
            let corrupt_peer_hits_before = source_peer_stats.hits.load(Ordering::Acquire);
            let corrupt_memory_misses_before =
                leader_stores.memory.counters.misses.load(Ordering::Acquire);
            let corrupt_disk_misses_before =
                leader_stores.disk.counters.misses.load(Ordering::Acquire);
            let origin_before_corrupt = origin.attempts.load(Ordering::Acquire);
            let corrupt_fallback = engines[origin_owner]
                .get_verified_with_metadata(
                    KEY,
                    ReplicaObjectMetadata::from_value(VALUE),
                    |value| value == VALUE,
                )
                .await
                .map_err(|error| error.to_string())?
                .is_some_and(|hit| hit.value == VALUE);
            let origin_unchanged_after_corrupt =
                origin.attempts.load(Ordering::Acquire) == origin_before_corrupt;
            let corrupt_peer_reads = source_peer_stats
                .reads
                .load(Ordering::Acquire)
                .saturating_sub(corrupt_peer_reads_before);
            let corrupt_peer_hits = source_peer_stats
                .hits
                .load(Ordering::Acquire)
                .saturating_sub(corrupt_peer_hits_before);
            let corrupt_local_memory_misses = leader_stores
                .memory
                .counters
                .misses
                .load(Ordering::Acquire)
                .saturating_sub(corrupt_memory_misses_before);
            let corrupt_local_disk_misses = leader_stores
                .disk
                .counters
                .misses
                .load(Ordering::Acquire)
                .saturating_sub(corrupt_disk_misses_before);
            let good_hit = Hit {
                value: Bytes::from_static(VALUE),
                expires_at: Instant::now() + VALUE_TTL,
            };
            peer_clients[origin_owner]
                .put(&replica_id, KEY, good_hit.clone())
                .await
                .map_err(|error| error.to_string())?;
            let token = *tokens
                .get(&replica_id)
                .ok_or("replica holder token missing")?;
            let advertisement_registered = matches!(
                peer_clients[origin_owner]
                    .advertisements
                    .advertise(KEY, &good_hit, token)
                    .await
                    .map_err(|error| error.to_string())?,
                AdvertisementRegistration::ExactLease(_) | AdvertisementRegistration::ExpiryOnly
            );
            let restored_memory = replica_stores
                .memory
                .get(KEY)
                .await
                .map_err(|error| error.to_string())?
                .is_some_and(|hit| hit.value == VALUE);
            let restored_disk = replica_stores
                .disk
                .get(KEY)
                .await
                .map_err(|error| error.to_string())?
                .is_some_and(|hit| hit.value == VALUE);
            let advertisement_present = peer_clients[origin_owner]
                .advertisements
                .read_metadata(KEY, ReplicaObjectMetadata::from_value(VALUE), token)
                .await
                .map_err(|error| error.to_string())?
                .is_some();
            let advertisement_restored = advertisement_registered
                && restored_memory
                && restored_disk
                && advertisement_present;

            let peer_server_authentications: usize = server_stats
                .values()
                .map(|counters| counters.authenticated.load(Ordering::Acquire))
                .sum();
            let peer_server_reads: usize = server_stats
                .values()
                .map(|counters| counters.reads.load(Ordering::Acquire))
                .sum();
            let replica_memory_puts = replica_stores.memory.counters.puts.load(Ordering::Acquire);
            let replica_disk_puts = replica_stores.disk.counters.puts.load(Ordering::Acquire);
            let replica_invalidations = replica_stores
                .memory
                .counters
                .invalidations
                .load(Ordering::Acquire)
                + replica_stores
                    .disk
                    .counters
                    .invalidations
                    .load(Ordering::Acquire);
            let holder_queries = source_peer_stats.holder_lookups.load(Ordering::Acquire);
            let advertisement_calls = source_peer_stats.advertisements.load(Ordering::Acquire);

            let large_reference = run_large_reference(&owners).await?;
            let disk_pressure = run_disk_pressure(&scratch.join("pressure")).await?;

            Ok::<_, String>(StackOutcomes {
                reader_successes,
                managed_store_hit,
                managed_store_invalidated,
                managed_store_b_hit,
                managed_store_b_invalidated,
                managed_owner_connections,
                auth_rejected,
                bad_proof_rejections,
                origin_owner,
                origin_attempts: origin.attempts.load(Ordering::Acquire),
                origin_fills: origin.successful_fills.load(Ordering::Acquire),
                replica_writes,
                peer_hit,
                peer_memory_misses,
                peer_disk_misses,
                peer_hits,
                peer_reads,
                authenticated_peer_reads,
                peer_serving_tier: peer_serving_tier.to_owned(),
                origin_unchanged_after_peer,
                holder_hints,
                corrupt_fallback,
                origin_unchanged_after_corrupt,
                corrupt_replica_seen,
                corrupt_peer_reads,
                corrupt_peer_hits,
                corrupt_local_memory_misses,
                corrupt_local_disk_misses,
                advertisement_restored,
                advertisement_withdrawn_on_shutdown: false,
                peer_server_authentications,
                peer_server_reads,
                replica_memory_puts,
                replica_disk_puts,
                replica_invalidations,
                holder_queries,
                advertisement_calls,
                large_reference,
                disk_pressure,
                disk_restart: DiskRestartOutcome::default(),
            })
        }
        .await;
        let mut outcomes = outcomes?;
        outcomes.advertisement_withdrawn_on_shutdown = self
            .stop_advertising_engine_and_check_withdrawal(
                outcomes.origin_owner,
                1 - outcomes.origin_owner,
            )
            .await?;
        let disk_restart = self
            .reopen_replica_and_qualify_redis_outage(
                outcomes.origin_owner,
                1 - outcomes.origin_owner,
            )
            .await?;
        outcomes.disk_restart = disk_restart;
        let elapsed = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        self.evidence.extend(
            [
                (
                    "cold_reader_tier_coverage",
                    format!(
                        "{}/{}",
                        self.cold_read_coverage.covered_readers(READERS),
                        READERS
                    ),
                ),
                ("cold_readers", outcomes.reader_successes.to_string()),
                ("origin_attempts", outcomes.origin_attempts.to_string()),
                ("origin_successful_fills", outcomes.origin_fills.to_string()),
                ("origin_owner", outcomes.origin_owner.to_string()),
                (
                    "managed_owner_a_connections",
                    outcomes.managed_owner_connections[0].to_string(),
                ),
                (
                    "managed_owner_b_connections",
                    outcomes.managed_owner_connections[1].to_string(),
                ),
                ("replica_write_commits", outcomes.replica_writes.to_string()),
                ("peer_read_tier", outcomes.peer_serving_tier.clone()),
                ("holder_hints", outcomes.holder_hints.to_string()),
                (
                    "corrupt_replica_seen_before_peer_read",
                    outcomes.corrupt_replica_seen.to_string(),
                ),
                (
                    "corrupt_peer_reads",
                    outcomes.corrupt_peer_reads.to_string(),
                ),
                ("corrupt_peer_hits", outcomes.corrupt_peer_hits.to_string()),
                (
                    "corrupt_fallback_local_memory_misses",
                    outcomes.corrupt_local_memory_misses.to_string(),
                ),
                (
                    "corrupt_fallback_local_disk_misses",
                    outcomes.corrupt_local_disk_misses.to_string(),
                ),
                (
                    "large_reference_source_reads",
                    outcomes.large_reference.source_reads.to_string(),
                ),
                (
                    "large_reference_stage_budget_available",
                    outcomes.large_reference.stage_budget_available.to_string(),
                ),
                (
                    "pressure_first_admissions",
                    outcomes.disk_pressure.first_admissions.to_string(),
                ),
                (
                    "pressure_rejections",
                    outcomes.disk_pressure.rejections.to_string(),
                ),
                (
                    "pressure_winning_store",
                    outcomes.disk_pressure.winning_store.clone(),
                ),
                (
                    "pressure_admitted_value_hit",
                    outcomes.disk_pressure.admitted_value_hit.to_string(),
                ),
                (
                    "pressure_recovered_admission",
                    outcomes.disk_pressure.recovered_admission.to_string(),
                ),
                (
                    "pressure_recovered_value_hit",
                    outcomes.disk_pressure.recovered_value_hit.to_string(),
                ),
                (
                    "pressure_budget_released",
                    outcomes.disk_pressure.budget_released.to_string(),
                ),
                (
                    "disk_hit_after_store_restart",
                    disk_restart.disk_hit.to_string(),
                ),
                (
                    "redis_unavailable_during_disk_hit",
                    disk_restart.outage.unavailable.to_string(),
                ),
                (
                    "managed_redis_outage_read_failed",
                    disk_restart.outage.reads_failed.to_string(),
                ),
                (
                    "managed_redis_outage_read_bounded",
                    disk_restart.outage.bounded.to_string(),
                ),
                (
                    "managed_redis_outage_read_ms",
                    disk_restart.outage.read_ms.to_string(),
                ),
                (
                    "owned_redis_restarted",
                    disk_restart.outage.restarted.to_string(),
                ),
                (
                    "managed_owner_recovered",
                    disk_restart.outage.both_recovered().to_string(),
                ),
                (
                    "owned_redis_outage_ms",
                    disk_restart.outage.outage_ms.to_string(),
                ),
                (
                    "managed_store_round_trip_after_restart",
                    disk_restart.outage.round_trips.to_string(),
                ),
                (
                    "tier_budgets_within_limits",
                    disk_restart.tier_budgets_bounded.to_string(),
                ),
                (
                    "reopened_memory_misses",
                    disk_restart.memory_misses.to_string(),
                ),
            ]
            .map(|(k, v)| (k.to_owned(), v)),
        );
        for (i, name) in ["a", "b"].into_iter().enumerate() {
            self.evidence.insert(
                format!("managed_owner_{name}_recoveries"),
                disk_restart.outage.recoveries[i].to_string(),
            );
            self.evidence.insert(
                format!("managed_owner_{name}_new_connections"),
                disk_restart.outage.new_connections[i].to_string(),
            );
        }
        let completed = outcomes.reader_successes as u64;
        self.outcomes = Some(outcomes);
        Ok(Load {
            offered: READERS as u64,
            completed,
            concurrency: READERS as u64,
            duration_ms: elapsed,
        })
    }

    async fn reopen_replica_and_qualify_redis_outage(
        &mut self,
        origin_owner: usize,
        replica_node: usize,
    ) -> Result<DiskRestartOutcome, String> {
        let peer_id = if replica_node == 0 {
            Bytes::from_static(b"cache-node-a")
        } else {
            Bytes::from_static(b"cache-node-b")
        };
        let origin_id = if origin_owner == 0 {
            Bytes::from_static(b"cache-node-a")
        } else {
            Bytes::from_static(b"cache-node-b")
        };

        if let Some(node) = self.nodes[replica_node].as_mut() {
            node.engine.take();
            if let Some(worker) = node.worker.take() {
                time::timeout(Duration::from_secs(5), worker)
                    .await
                    .map_err(|_| {
                        "replica maintenance worker did not stop before reopen".to_owned()
                    })?
                    .map_err(|error| {
                        format!("replica maintenance worker failed before reopen: {error}")
                    })?;
            }
            node.peer_client.take();
        } else {
            return Err("replica node disappeared before disk restart".to_owned());
        }

        let old_listener = self
            .peer_servers
            .remove(&peer_id)
            .ok_or_else(|| "replica peer listener disappeared before disk restart".to_owned())?;
        let old_peer_address = old_listener.stop().await?;
        let old_peer_port_reusable = TcpListener::bind(old_peer_address).await.is_ok();
        self.cleanup.insert(
            "replaced_peer_listener_port_reusable".to_owned(),
            old_peer_port_reusable,
        );
        if !old_peer_port_reusable {
            return Err("replaced peer listener port did not become reusable".to_owned());
        }
        let old_storage = self.nodes[replica_node]
            .as_mut()
            .and_then(|node| node.storage.take())
            .ok_or_else(|| "replica stores disappeared before disk restart".to_owned())?;
        let root = old_storage.root.clone();
        let cold_read_coverage = Arc::clone(&old_storage.cold_read_coverage);
        drop(old_storage.memory);
        close_disk(old_storage.disk).await?;

        let storage = open_node_stores(root, cold_read_coverage).await?;
        let server = start_peer_listener(
            peer_id.clone(),
            if replica_node == 0 {
                [0xa1; 32]
            } else {
                [0xb2; 32]
            },
            stores_for_peer(&storage),
        )
        .await?;
        let peer_address = server.address;
        self.peer_addresses.insert(peer_id.clone(), peer_address);
        self.peer_server_stats
            .insert(peer_id.clone(), Arc::clone(&server.counters));
        self.peer_servers.insert(peer_id.clone(), server);
        self.nodes[replica_node] = Some(NodeRuntime {
            storage: Some(storage.clone()),
            engine: None,
            worker: None,
            peer_client: None,
        });

        let owner = self.owners[replica_node]
            .as_ref()
            .ok_or_else(|| "replica Redis owner is missing".to_owned())?
            .clone();
        let backend = Arc::new(
            RedisBackend::with_managed_owner(owner.clone()).with_timeout(Duration::from_secs(4)),
        );
        let peer_address = *self
            .peer_addresses
            .get(&origin_id)
            .ok_or_else(|| "origin owner peer address is missing".to_owned())?;
        let peer_secret = if origin_owner == 0 {
            [0xa1; 32]
        } else {
            [0xb2; 32]
        };
        let peer = make_peer_backend(
            peer_id,
            vec![target(&origin_id, peer_address, peer_secret)],
            Arc::clone(&backend),
            self.holder_tokens.clone(),
            self.replication_release
                .as_ref()
                .ok_or_else(|| "replication gate is missing".to_owned())?
                .subscribe(),
        )?;
        let origin = Arc::new(CountedOrigin::new(
            if replica_node == 0 {
                Bytes::from_static(b"cache-node-a")
            } else {
                Bytes::from_static(b"cache-node-b")
            },
            Arc::clone(&self.origin),
            self.origin_release
                .as_ref()
                .ok_or_else(|| "origin gate is missing".to_owned())?
                .subscribe(),
        ));
        let node = build_node(storage.clone(), origin, peer, backend).await?;
        let stores = node
            .storage
            .as_ref()
            .ok_or_else(|| "reopened replica stores are missing".to_owned())?;
        let tier_budgets_bounded =
            budget_has_limits(&stores.memory_budget, MEMORY_BYTES, MEMORY_ENTRIES)
                && budget_has_limits(&stores.disk_budget, DISK_BYTES, DISK_ENTRIES);
        let memory_misses_before = stores.memory.counters.misses.load(Ordering::Acquire);
        let disk_hits_before = stores.disk.counters.hits.load(Ordering::Acquire);
        let peer_reads_before = node
            .peer_client
            .as_ref()
            .ok_or_else(|| "reopened peer adapter is missing".to_owned())?
            .counters
            .reads
            .load(Ordering::Acquire);
        let origin_before = self.origin.attempts.load(Ordering::Acquire);

        self.nodes[replica_node] = Some(node);
        let owners = self.managed_owners()?;
        let outage = Outage::begin(
            self.redis
                .as_mut()
                .ok_or("owned Redis process is missing")?,
            &owners,
        )
        .await?;

        let engine = Arc::clone(
            self.nodes[replica_node]
                .as_ref()
                .and_then(|node| node.engine.as_ref())
                .ok_or_else(|| "reopened replica engine is missing".to_owned())?,
        );
        let hit_returned = engine
            .get_verified_with_metadata(KEY, ReplicaObjectMetadata::from_value(VALUE), |value| {
                value == VALUE
            })
            .await
            .map_err(|error| error.to_string())?
            .is_some_and(|hit| hit.value == VALUE);
        let stores = self.nodes[replica_node]
            .as_ref()
            .and_then(|node| node.storage.as_ref())
            .ok_or_else(|| "reopened replica stores disappeared".to_owned())?;
        let memory_misses = stores
            .memory
            .counters
            .misses
            .load(Ordering::Acquire)
            .saturating_sub(memory_misses_before);
        let disk_hits = stores
            .disk
            .counters
            .hits
            .load(Ordering::Acquire)
            .saturating_sub(disk_hits_before);
        let peer_reads = self.nodes[replica_node]
            .as_ref()
            .and_then(|node| node.peer_client.as_ref())
            .ok_or_else(|| "reopened peer adapter disappeared".to_owned())?
            .counters
            .reads
            .load(Ordering::Acquire)
            .saturating_sub(peer_reads_before);
        let origin_unchanged = self.origin.attempts.load(Ordering::Acquire) == origin_before;

        Ok(DiskRestartOutcome {
            disk_hit: disk_hits > 0,
            hit_returned,
            outage: outage.recover().await?,
            memory_misses,
            peer_reads,
            origin_unchanged,
            tier_budgets_bounded,
        })
    }

    async fn stop_advertising_engine_and_check_withdrawal(
        &mut self,
        origin_owner: usize,
        replica_node: usize,
    ) -> Result<bool, String> {
        let node = self.nodes[origin_owner].as_mut().ok_or_else(|| {
            "origin owner node disappeared before advertisement withdrawal".to_owned()
        })?;
        node.engine.take();
        if let Some(worker) = node.worker.take() {
            time::timeout(Duration::from_secs(5), worker)
                .await
                .map_err(|_| {
                    "origin owner maintenance worker did not stop before withdrawal check"
                        .to_owned()
                })?
                .map_err(|error| format!("origin owner maintenance worker failed: {error}"))?;
        }
        let peer_client = node.peer_client.as_ref().cloned().ok_or_else(|| {
            "origin owner peer adapter is missing during withdrawal check".to_owned()
        })?;
        let holder = if replica_node == 0 {
            Bytes::from_static(b"cache-node-a")
        } else {
            Bytes::from_static(b"cache-node-b")
        };
        let token = *self
            .holder_tokens
            .get(&holder)
            .ok_or_else(|| "replica holder token is missing during withdrawal check".to_owned())?;
        Ok(matches!(
            peer_client
                .advertisements
                .read_metadata(KEY, ReplicaObjectMetadata::from_value(VALUE), token)
                .await,
            Ok(None)
        ))
    }

    async fn cleanup_runtime(&mut self) -> Result<(), String> {
        let mut errors = Vec::new();
        let mut workers_joined = true;
        for node in self.nodes.iter_mut().flatten() {
            node.engine.take();
            if let Some(worker) = node.worker.take() {
                match time::timeout(Duration::from_secs(5), worker).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        workers_joined = false;
                        errors.push(format!("maintenance worker failed: {error}"));
                    }
                    Err(_) => {
                        workers_joined = false;
                        errors
                            .push("maintenance worker did not stop before its deadline".to_owned());
                    }
                }
            }
        }
        self.cleanup
            .insert("maintenance_workers_joined".to_owned(), workers_joined);

        let mut peer_ports_reusable = true;
        let servers = std::mem::take(&mut self.peer_servers);
        for (_, server) in servers {
            match server.stop().await {
                Ok(address) => {
                    let reusable = TcpListener::bind(address).await.is_ok();
                    peer_ports_reusable &= reusable;
                    self.cleanup
                        .insert(format!("peer_port_{}_reusable", address.port()), reusable);
                }
                Err(error) => {
                    peer_ports_reusable = false;
                    errors.push(error);
                }
            }
        }
        self.cleanup.insert(
            "peer_listener_ports_reusable".to_owned(),
            peer_ports_reusable,
        );

        let mut disk_workers_joined = true;
        for node in self.nodes.iter_mut().flatten() {
            node.peer_client.take();
            if let Some(storage) = node.storage.take() {
                drop(storage.memory);
                match close_disk(storage.disk).await {
                    Ok(()) => {}
                    Err(error) => {
                        disk_workers_joined = false;
                        errors.push(error);
                    }
                }
            }
        }
        self.cleanup
            .insert("disk_store_workers_joined".to_owned(), disk_workers_joined);

        let mut owners_shutdown = true;
        for owner in self.owners.iter_mut().filter_map(Option::take) {
            let stopped = owner
                .shutdown(Instant::now() + Duration::from_secs(3))
                .await
                .is_ok()
                && owner.is_shutdown();
            owners_shutdown &= stopped;
            if !stopped {
                errors.push("managed Redis connection owner did not shut down".to_owned());
            }
        }
        self.cleanup
            .insert("managed_redis_owners_shutdown".to_owned(), owners_shutdown);

        let mut redis_stopped = true;
        let mut redis_port_reusable = false;
        if let Some(mut redis) = self.redis.take() {
            let address = redis.address();
            redis_stopped = redis.stop().is_ok() && redis.pid().is_none();
            redis_port_reusable = TcpListener::bind(address).await.is_ok();
            if !redis_stopped {
                errors.push("owned Redis process did not stop and reap".to_owned());
            }
        }
        self.cleanup
            .insert("owned_redis_process_reaped".to_owned(), redis_stopped);
        self.cleanup
            .insert("owned_redis_port_reusable".to_owned(), redis_port_reusable);
        if !redis_port_reusable {
            errors.push("owned Redis loopback port did not become reusable".to_owned());
        }

        let all_clean = workers_joined
            && peer_ports_reusable
            && disk_workers_joined
            && owners_shutdown
            && redis_stopped
            && redis_port_reusable;
        self.cleanup
            .insert("all_owned_resources_released".to_owned(), all_clean);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }
}

struct StackOutcomes {
    reader_successes: usize,
    managed_store_hit: bool,
    managed_store_invalidated: bool,
    managed_store_b_hit: bool,
    managed_store_b_invalidated: bool,
    managed_owner_connections: [u64; 2],
    auth_rejected: bool,
    bad_proof_rejections: usize,
    origin_owner: usize,
    origin_attempts: usize,
    origin_fills: usize,
    replica_writes: usize,
    peer_hit: bool,
    peer_memory_misses: usize,
    peer_disk_misses: usize,
    peer_hits: usize,
    peer_reads: usize,
    authenticated_peer_reads: usize,
    peer_serving_tier: String,
    origin_unchanged_after_peer: bool,
    holder_hints: usize,
    corrupt_fallback: bool,
    origin_unchanged_after_corrupt: bool,
    corrupt_replica_seen: bool,
    corrupt_peer_reads: usize,
    corrupt_peer_hits: usize,
    corrupt_local_memory_misses: usize,
    corrupt_local_disk_misses: usize,
    advertisement_restored: bool,
    advertisement_withdrawn_on_shutdown: bool,
    peer_server_authentications: usize,
    peer_server_reads: usize,
    replica_memory_puts: usize,
    replica_disk_puts: usize,
    replica_invalidations: usize,
    holder_queries: usize,
    advertisement_calls: usize,
    large_reference: LargeReferenceOutcome,
    disk_pressure: DiskPressureOutcome,
    disk_restart: DiskRestartOutcome,
}

#[derive(Clone, Copy, Default)]
struct DiskRestartOutcome {
    disk_hit: bool,
    hit_returned: bool,
    outage: OutageOutcome,
    memory_misses: usize,
    peer_reads: usize,
    origin_unchanged: bool,
    tier_budgets_bounded: bool,
}

struct NodeRuntime {
    storage: Option<NodeStorage>,
    engine: Option<Arc<StackEngine>>,
    worker: Option<JoinHandle<()>>,
    peer_client: Option<LoopbackPeers>,
}

#[derive(Clone)]
struct NodeStorage {
    root: PathBuf,
    memory: MemoryTier,
    disk: DiskTier,
    memory_budget: Arc<TierBudget>,
    disk_budget: Arc<TierBudget>,
    cold_read_coverage: Arc<ColdReadCoverage>,
}

#[derive(Clone, Copy)]
enum StoreTier {
    Memory,
    Disk,
}

struct ColdReadCoverage {
    memory: [AtomicU64; 2],
    disk: [AtomicU64; 2],
}

impl Default for ColdReadCoverage {
    fn default() -> Self {
        Self {
            memory: std::array::from_fn(|_| AtomicU64::new(0)),
            disk: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

impl ColdReadCoverage {
    fn mark(&self, tier: StoreTier, reader_id: usize) {
        let word_index = reader_id / u64::BITS as usize;
        let Some(word) = (match tier {
            StoreTier::Memory => self.memory.get(word_index),
            StoreTier::Disk => self.disk.get(word_index),
        }) else {
            return;
        };
        let bit = 1u64 << (reader_id % u64::BITS as usize);
        word.fetch_or(bit, Ordering::Release);
    }

    fn has_all_readers(&self, readers: usize) -> bool {
        Self::has_all(&self.memory, readers) && Self::has_all(&self.disk, readers)
    }

    fn covered_readers(&self, readers: usize) -> usize {
        (0..readers)
            .filter(|reader_id| {
                Self::reader_seen(&self.memory, *reader_id)
                    && Self::reader_seen(&self.disk, *reader_id)
            })
            .count()
    }

    fn reader_seen(words: &[AtomicU64; 2], reader_id: usize) -> bool {
        words
            .get(reader_id / u64::BITS as usize)
            .is_some_and(|word| {
                word.load(Ordering::Acquire) & (1u64 << (reader_id % u64::BITS as usize)) != 0
            })
    }

    fn has_all(words: &[AtomicU64; 2], readers: usize) -> bool {
        let first = reader_mask(readers.min(u64::BITS as usize));
        let second = reader_mask(
            readers
                .saturating_sub(u64::BITS as usize)
                .min(u64::BITS as usize),
        );
        words[0].load(Ordering::Acquire) & first == first
            && words[1].load(Ordering::Acquire) & second == second
    }
}

fn reader_mask(readers: usize) -> u64 {
    match readers {
        0 => 0,
        count if count >= u64::BITS as usize => u64::MAX,
        count => (1u64 << count) - 1,
    }
}

struct StoreCounters {
    hits: AtomicUsize,
    misses: AtomicUsize,
    puts: AtomicUsize,
    invalidations: AtomicUsize,
}

impl Default for StoreCounters {
    fn default() -> Self {
        Self {
            hits: AtomicUsize::new(0),
            misses: AtomicUsize::new(0),
            puts: AtomicUsize::new(0),
            invalidations: AtomicUsize::new(0),
        }
    }
}

struct CountedStore<S: Store> {
    inner: S,
    counters: Arc<StoreCounters>,
    tier: StoreTier,
    cold_read_coverage: Arc<ColdReadCoverage>,
}

impl<S: Store> CountedStore<S> {
    fn new(inner: S, tier: StoreTier, cold_read_coverage: Arc<ColdReadCoverage>) -> Self {
        Self {
            inner,
            counters: Arc::new(StoreCounters::default()),
            tier,
            cold_read_coverage,
        }
    }

    fn mark_cold_reader(&self) {
        let _ = COLD_READER_ID
            .try_with(|reader_id| self.cold_read_coverage.mark(self.tier, *reader_id));
    }
}

impl<S: Store> Store for CountedStore<S> {
    type Error = S::Error;
    const COMPACT_HITS: bool = S::COMPACT_HITS;

    async fn get(&self, key: &[u8]) -> Result<Option<Hit>, Self::Error> {
        self.mark_cold_reader();
        let hit = self.inner.get(key).await?;
        if hit.is_some() {
            self.counters.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.counters.misses.fetch_add(1, Ordering::Relaxed);
        }
        Ok(hit)
    }

    async fn put(&self, key: &[u8], value: &[u8], ttl: Duration) -> Result<(), Self::Error> {
        self.counters.puts.fetch_add(1, Ordering::Relaxed);
        self.inner.put(key, value, ttl).await
    }

    async fn invalidate(&self, key: &[u8]) -> Result<(), Self::Error> {
        self.counters.invalidations.fetch_add(1, Ordering::Relaxed);
        self.inner.invalidate(key).await
    }

    async fn observe(&self, key: &[u8]) -> Result<Option<Observation>, Self::Error> {
        self.mark_cold_reader();
        let observed = self.inner.observe(key).await?;
        if observed.is_some() {
            self.counters.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.counters.misses.fetch_add(1, Ordering::Relaxed);
        }
        Ok(observed)
    }

    async fn invalidate_observed(
        &self,
        key: &[u8],
        observed: &Observation,
    ) -> Result<(), Self::Error> {
        self.counters.invalidations.fetch_add(1, Ordering::Relaxed);
        self.inner.invalidate_observed(key, observed).await
    }
}

struct OriginCounters {
    attempts: AtomicUsize,
    successful_fills: AtomicUsize,
    node_a: AtomicUsize,
    node_b: AtomicUsize,
}

impl Default for OriginCounters {
    fn default() -> Self {
        Self {
            attempts: AtomicUsize::new(0),
            successful_fills: AtomicUsize::new(0),
            node_a: AtomicUsize::new(0),
            node_b: AtomicUsize::new(0),
        }
    }
}

struct CountedOrigin {
    node: Bytes,
    counters: Arc<OriginCounters>,
    release: watch::Receiver<bool>,
}

impl CountedOrigin {
    fn new(node: Bytes, counters: Arc<OriginCounters>, release: watch::Receiver<bool>) -> Self {
        Self {
            node,
            counters,
            release,
        }
    }
}

impl Store for CountedOrigin {
    type Error = io::Error;
    const COMPACT_HITS: bool = true;

    async fn get(&self, key: &[u8]) -> Result<Option<Hit>, Self::Error> {
        if key != KEY {
            return Ok(None);
        }
        self.counters.attempts.fetch_add(1, Ordering::AcqRel);
        if self.node.as_ref() == b"cache-node-a" {
            self.counters.node_a.fetch_add(1, Ordering::AcqRel);
        } else {
            self.counters.node_b.fetch_add(1, Ordering::AcqRel);
        }
        let mut release = self.release.clone();
        while !*release.borrow() {
            release
                .changed()
                .await
                .map_err(|_| io::Error::other("synthetic origin release channel closed"))?;
        }
        self.counters
            .successful_fills
            .fetch_add(1, Ordering::AcqRel);
        Ok(Some(Hit {
            value: Bytes::from_static(VALUE),
            expires_at: Instant::now() + VALUE_TTL,
        }))
    }

    async fn put(&self, _key: &[u8], _value: &[u8], _ttl: Duration) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn invalidate(&self, _key: &[u8]) -> Result<(), Self::Error> {
        Ok(())
    }
}

struct NodeStores {
    memory: MemoryTier,
    disk: DiskTier,
}

fn stores_for_peer(storage: &NodeStorage) -> NodeStores {
    NodeStores {
        memory: Arc::clone(&storage.memory),
        disk: Arc::clone(&storage.disk),
    }
}

async fn open_node_stores(
    root: PathBuf,
    cold_read_coverage: Arc<ColdReadCoverage>,
) -> Result<NodeStorage, String> {
    let memory_budget = Arc::new(TierBudget::new(MEMORY_BYTES, MEMORY_ENTRIES));
    let memory = MemoryStore::with_admission(16, 8, MEMORY_BYTES / 2, Arc::clone(&memory_budget))
        .map_err(|error| error.to_string())?;
    let memory = Arc::new(CountedStore::new(
        memory,
        StoreTier::Memory,
        Arc::clone(&cold_read_coverage),
    ));
    let disk_budget = Arc::new(TierBudget::new(DISK_BYTES, DISK_ENTRIES));
    let disk_read_budget = Arc::new(TierBudget::new(MEMORY_BYTES, MEMORY_ENTRIES));
    let disk = DiskStore::open(DiskStoreConfig::new(
        root.clone(),
        disk_budget.clone(),
        disk_read_budget,
    ))
    .await
    .map_err(|error| error.to_string())?;
    Ok(NodeStorage {
        root,
        memory,
        disk: Arc::new(CountedStore::new(
            disk,
            StoreTier::Disk,
            Arc::clone(&cold_read_coverage),
        )),
        memory_budget,
        disk_budget,
        cold_read_coverage,
    })
}

async fn close_disk(disk: DiskTier) -> Result<(), String> {
    let counted = Arc::try_unwrap(disk)
        .map_err(|_| "disk store still has live engine or peer references".to_owned())?;
    counted
        .inner
        .close()
        .await
        .map_err(|error| error.to_string())
}

async fn build_node(
    storage: NodeStorage,
    origin: Arc<CountedOrigin>,
    peer_client: LoopbackPeers,
    redis: Arc<RedisBackend>,
) -> Result<NodeRuntime, String> {
    let config = EngineConfig {
        read_timeout: Duration::from_secs(20),
        peer_timeout: Duration::from_secs(2),
        replication_factor: 1,
        placement_seed: 0x6373_7461_636b_7631,
        lease_ttl: Duration::from_secs(8),
        renew_every: Duration::from_secs(2),
        replication_queue_capacity: 8,
        max_replication_value_bytes: 4096,
        replication_concurrency: 2,
        advertisement_concurrency: 8,
        advertisement_period: Duration::from_millis(100),
        operation_timeout: Duration::from_secs(5),
        ..EngineConfig::default()
    };
    let (engine, maintenance) = Engine::new(
        config,
        Arc::clone(&storage.memory),
        Arc::clone(&storage.disk),
        origin,
        peer_client.clone(),
    )
    .map_err(|error| error.to_string())?;
    let engine = engine
        .with_coordinator(CacheCoordinator::new(redis, FILL_NAMESPACE))
        .with_holder_discovery(HolderDiscoveryConfig {
            timeout: Duration::from_millis(100),
            max_lookups: 4,
            max_candidates: 4,
            max_reply_bytes: 1024,
        })
        .map_err(|error| error.to_string())?;
    let worker = tokio::spawn(maintenance.run());
    Ok(NodeRuntime {
        storage: Some(storage),
        engine: Some(Arc::new(engine)),
        worker: Some(worker),
        peer_client: Some(peer_client),
    })
}

async fn wait_for_count(
    counter: &AtomicUsize,
    expected: usize,
    timeout: Duration,
) -> Result<(), String> {
    time::timeout(timeout, async {
        while counter.load(Ordering::Acquire) < expected {
            time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .map_err(|_| "synthetic origin did not receive a read before its deadline".to_owned())
}

async fn wait_for_cold_tier_misses(
    coverage: &ColdReadCoverage,
    expected: usize,
    timeout: Duration,
) -> Result<(), String> {
    time::timeout(timeout, async {
        loop {
            if coverage.has_all_readers(expected) {
                return;
            }
            time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .map_err(|_| {
        "not every distinct cold reader reached both local tiers before origin release".to_owned()
    })
}

async fn wait_for_advertisement(
    advertisements: &ReplicaAdvertisementCoordinator<RedisBackend>,
    key: &[u8],
    metadata: ReplicaObjectMetadata,
    holder: LeaseToken,
    timeout: Duration,
) -> Result<(), String> {
    time::timeout(timeout, async {
        loop {
            if matches!(
                advertisements.read_metadata(key, metadata, holder).await,
                Ok(Some(_))
            ) {
                return;
            }
            time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .map_err(|_| "committed replica did not publish its exact holder advertisement".to_owned())
}

fn budget_has_limits(budget: &TierBudget, bytes: usize, entries: usize) -> bool {
    budget.byte_limit() == bytes
        && budget.entry_limit() == entries
        && budget.available_bytes() <= budget.byte_limit()
        && budget.available_entries() <= budget.entry_limit()
}

async fn wait_for_replica(
    counters: &BTreeMap<Bytes, Arc<PeerServerCounters>>,
    timeout: Duration,
) -> Result<(), String> {
    time::timeout(timeout, async {
        loop {
            if counters
                .values()
                .any(|counter| counter.writes.load(Ordering::Acquire) > 0)
            {
                return;
            }
            time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .map_err(|_| "replica maintenance did not commit a loopback peer write".to_owned())
}
