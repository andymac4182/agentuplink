//! Opt-in qualification of the composed cache stack over real loopback sockets.
//!
//! Build this example with `cache-stack-qualification`, then let
//! `scripts/mesh-qualify.py` supervise it as an external scenario binary. The
//! example uses synthetic values, a private disposable Redis process, two
//! independent managed Redis owners, production memory and disk stores, and a
//! challenge authenticated peer adapter.

use bytes::Bytes;
use mesh_cache::{
    admission::TierBudget,
    disk::{DiskError, DiskStore, DiskStoreConfig},
    memory::{BudgetAdmission, MemoryStore},
};
use mesh_cache_distributed::{
    Hit, Observation, Store,
    coordination::{CacheCoordinator, ReplicaAdvertisementCoordinator},
    engine::{
        AdvertisementRegistration, Engine, EngineConfig, HolderDiscoveryConfig,
        HolderDiscoveryRequest, PeerBackend, ReplicaObjectMetadata,
    },
    redis::RedisStore,
    reference::{ReferenceConfig, ReferenceCoordinator, ReferenceMutationError, ReferenceStore},
    stream::{Verified, Verifier},
};
use mesh_coordination::{LeaseToken, redis::RedisBackend};
use mesh_test_support::{
    qualification::{
        Counts, FixtureState, Load, RunMetadata, Scenario, ScenarioContext, ScenarioDescriptor,
        Verdict, run_scenario,
    },
    redis_process::RedisProcess,
};
use redis_transport::{
    ConnectConfig, Dial, Error as RedisTransportError, Factory, Fresh, Login, Owner, OwnerConfig,
    Request, Value, Verify,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    pin::Pin,
    process::ExitCode,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant as StdInstant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    runtime::Runtime,
    sync::{Barrier, oneshot, watch},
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
const AUTH_PROTOCOL: &[u8; 4] = b"MC01";
const MAX_PEER_KEY_BYTES: usize = 4096;
const MAX_PEER_VALUE_BYTES: usize = 1 << 20;
const MAX_PEER_CONNECTIONS: usize = 32;
const PEER_OPERATION_TIMEOUT: Duration = Duration::from_secs(3);
const MEMORY_BYTES: usize = 256 * 1024;
const MEMORY_ENTRIES: usize = 16;
const DISK_BYTES: usize = 2 * 1024 * 1024;
const DISK_ENTRIES: usize = 32;
const LARGE_OBJECT_BYTES: usize = 128 * 1024;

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
        let mut checks = BTreeMap::new();
        checks.insert(
            "all_100_cold_reads_verified".to_owned(),
            outcomes.reader_successes == READERS,
        );
        checks.insert(
            "each_cold_reader_reached_both_local_tiers".to_owned(),
            self.cold_read_coverage.has_all_readers(READERS),
        );
        checks.insert(
            "one_origin_attempt".to_owned(),
            outcomes.origin_attempts == 1,
        );
        checks.insert(
            "one_healthy_origin_fill".to_owned(),
            outcomes.origin_fills == 1,
        );
        checks.insert(
            "managed_redis_store_round_trip".to_owned(),
            outcomes.managed_store_hit,
        );
        checks.insert(
            "managed_redis_store_invalidation".to_owned(),
            outcomes.managed_store_invalidated,
        );
        checks.insert(
            "managed_redis_store_round_tripped_through_both_owners".to_owned(),
            outcomes.managed_store_b_hit && outcomes.managed_store_b_invalidated,
        );
        checks.insert(
            "independent_managed_owners_opened_connections".to_owned(),
            outcomes
                .managed_owner_connections
                .iter()
                .all(|count| *count > 0),
        );
        checks.insert("bad_peer_proof_rejected".to_owned(), outcomes.auth_rejected);
        checks.insert(
            "bad_peer_proof_rejection_counted_at_server".to_owned(),
            outcomes.bad_proof_rejections > 0,
        );
        checks.insert(
            "peer_replica_write_committed".to_owned(),
            outcomes.replica_writes > 0,
        );
        checks.insert(
            "peer_write_reached_both_production_tiers".to_owned(),
            outcomes.replica_memory_puts > 0 && outcomes.replica_disk_puts > 0,
        );
        checks.insert(
            "authenticated_peer_read_used_real_socket".to_owned(),
            outcomes.peer_reads > 0
                && outcomes.authenticated_peer_reads > 0
                && outcomes.peer_server_reads > 0
                && outcomes.peer_server_authentications > 0,
        );
        checks.insert("peer_hit_served_by_peer_tier".to_owned(), outcomes.peer_hit);
        checks.insert(
            "peer_hit_missed_both_local_tiers".to_owned(),
            outcomes.peer_memory_misses > 0 && outcomes.peer_disk_misses > 0,
        );
        checks.insert(
            "peer_hit_attributed_to_peer_memory_or_disk".to_owned(),
            outcomes.peer_hits > 0 && outcomes.peer_serving_tier != "none",
        );
        checks.insert(
            "peer_hit_did_not_read_origin".to_owned(),
            outcomes.origin_unchanged_after_peer,
        );
        checks.insert(
            "bounded_holder_discovery_found_replica".to_owned(),
            outcomes.holder_hints > 0,
        );
        checks.insert(
            "bounded_holder_discovery_was_invoked".to_owned(),
            outcomes.holder_queries > 0,
        );
        checks.insert(
            "replica_advertisement_path_was_invoked".to_owned(),
            outcomes.advertisement_calls > 0,
        );
        checks.insert(
            "corrupt_replica_rejected_and_publication_reused".to_owned(),
            outcomes.corrupt_fallback,
        );
        checks.insert(
            "corrupt_peer_bytes_were_injected".to_owned(),
            outcomes.corrupt_replica_seen,
        );
        checks.insert(
            "corrupt_peer_socket_returned_a_hit".to_owned(),
            outcomes.corrupt_peer_reads > 0 && outcomes.corrupt_peer_hits > 0,
        );
        checks.insert(
            "corrupt_peer_fallback_missed_local_tiers".to_owned(),
            outcomes.corrupt_local_memory_misses > 0 && outcomes.corrupt_local_disk_misses > 0,
        );
        checks.insert(
            "corrupt_replica_did_not_trigger_origin".to_owned(),
            outcomes.origin_unchanged_after_corrupt,
        );
        checks.insert(
            "replica_restored_after_corruption_control".to_owned(),
            outcomes.advertisement_restored,
        );
        checks.insert(
            "corruption_control_invalidated_local_replica".to_owned(),
            outcomes.replica_invalidations > 0,
        );
        checks.insert(
            "replica_advertisement_withdrawn_on_worker_shutdown".to_owned(),
            outcomes.advertisement_withdrawn_on_shutdown,
        );
        checks.insert(
            "large_reference_path_verified".to_owned(),
            outcomes.large_reference.verified,
        );
        checks.insert(
            "large_reference_source_filled_once".to_owned(),
            outcomes.large_reference.source_reads == 1,
        );
        checks.insert(
            "large_reference_stage_budget_released".to_owned(),
            outcomes.large_reference.stage_budget_available,
        );
        checks.insert(
            "concurrent_disk_budget_rejects_and_recovers".to_owned(),
            outcomes.disk_pressure.passed,
        );
        checks.insert(
            "disk_pressure_observed_one_admission_and_one_rejection".to_owned(),
            outcomes.disk_pressure.first_admissions == 1 && outcomes.disk_pressure.rejections == 1,
        );
        checks.insert(
            "disk_pressure_admitted_value_was_read".to_owned(),
            outcomes.disk_pressure.admitted_value_hit,
        );
        checks.insert(
            "disk_pressure_rejected_value_succeeded_after_release".to_owned(),
            outcomes.disk_pressure.recovered_admission
                && outcomes.disk_pressure.recovered_value_hit,
        );
        checks.insert(
            "disk_pressure_budget_released_after_close".to_owned(),
            outcomes.disk_pressure.budget_released,
        );
        checks.insert(
            "redis_command_failed_within_outage_deadline".to_owned(),
            outcomes.disk_restart.redis_outage_read_failed
                && outcomes.disk_restart.redis_outage_read_bounded,
        );
        checks.insert(
            "owned_redis_restarted_after_outage".to_owned(),
            outcomes.disk_restart.redis_restarted,
        );
        checks.insert(
            "managed_owner_reconnected_after_redis_restart".to_owned(),
            outcomes.disk_restart.managed_owner_recovered,
        );
        checks.insert(
            "managed_redis_store_round_trip_recovered".to_owned(),
            outcomes.disk_restart.recovery_store_round_trip,
        );
        checks.insert(
            "disk_hit_after_disk_store_reopen".to_owned(),
            outcomes.disk_restart.disk_hit,
        );
        checks.insert(
            "disk_hit_succeeded_with_redis_unavailable".to_owned(),
            outcomes.disk_restart.redis_unavailable && outcomes.disk_restart.hit_returned,
        );
        checks.insert(
            "disk_hit_missed_reopened_memory".to_owned(),
            outcomes.disk_restart.memory_misses > 0,
        );
        checks.insert(
            "disk_hit_skipped_peer_and_origin".to_owned(),
            outcomes.disk_restart.peer_reads == 0 && outcomes.disk_restart.origin_unchanged,
        );
        checks.insert(
            "composed_tier_budgets_remained_bounded".to_owned(),
            outcomes.disk_restart.tier_budgets_bounded,
        );
        let failures = checks.values().filter(|passed| !**passed).count() as u64;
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
    async fn run_stack(&mut self, context: &ScenarioContext) -> Result<Load, String> {
        let owners = [
            self.owners[0]
                .as_ref()
                .ok_or_else(|| "node A Redis owner is missing".to_owned())?
                .clone(),
            self.owners[1]
                .as_ref()
                .ok_or_else(|| "node B Redis owner is missing".to_owned())?
                .clone(),
        ];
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
                reader_successes += bool_count(result);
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

            let large_reference = run_large_reference(&owners[0]).await?;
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
        self.evidence.insert(
            "cold_reader_tier_coverage".to_owned(),
            format!(
                "{}/{}",
                self.cold_read_coverage.covered_readers(READERS),
                READERS
            ),
        );
        self.evidence.insert(
            "cold_readers".to_owned(),
            outcomes.reader_successes.to_string(),
        );
        self.evidence.insert(
            "origin_attempts".to_owned(),
            outcomes.origin_attempts.to_string(),
        );
        self.evidence.insert(
            "origin_successful_fills".to_owned(),
            outcomes.origin_fills.to_string(),
        );
        self.evidence
            .insert("origin_owner".to_owned(), outcomes.origin_owner.to_string());
        self.evidence.insert(
            "managed_owner_a_connections".to_owned(),
            outcomes.managed_owner_connections[0].to_string(),
        );
        self.evidence.insert(
            "managed_owner_b_connections".to_owned(),
            outcomes.managed_owner_connections[1].to_string(),
        );
        self.evidence.insert(
            "replica_write_commits".to_owned(),
            outcomes.replica_writes.to_string(),
        );
        self.evidence.insert(
            "peer_read_tier".to_owned(),
            outcomes.peer_serving_tier.clone(),
        );
        self.evidence
            .insert("holder_hints".to_owned(), outcomes.holder_hints.to_string());
        self.evidence.insert(
            "corrupt_replica_seen_before_peer_read".to_owned(),
            outcomes.corrupt_replica_seen.to_string(),
        );
        self.evidence.insert(
            "corrupt_peer_reads".to_owned(),
            outcomes.corrupt_peer_reads.to_string(),
        );
        self.evidence.insert(
            "corrupt_peer_hits".to_owned(),
            outcomes.corrupt_peer_hits.to_string(),
        );
        self.evidence.insert(
            "corrupt_fallback_local_memory_misses".to_owned(),
            outcomes.corrupt_local_memory_misses.to_string(),
        );
        self.evidence.insert(
            "corrupt_fallback_local_disk_misses".to_owned(),
            outcomes.corrupt_local_disk_misses.to_string(),
        );
        self.evidence.insert(
            "large_reference_source_reads".to_owned(),
            outcomes.large_reference.source_reads.to_string(),
        );
        self.evidence.insert(
            "large_reference_stage_budget_available".to_owned(),
            outcomes.large_reference.stage_budget_available.to_string(),
        );
        self.evidence.insert(
            "pressure_first_admissions".to_owned(),
            outcomes.disk_pressure.first_admissions.to_string(),
        );
        self.evidence.insert(
            "pressure_rejections".to_owned(),
            outcomes.disk_pressure.rejections.to_string(),
        );
        self.evidence.insert(
            "pressure_winning_store".to_owned(),
            outcomes.disk_pressure.winning_store.clone(),
        );
        self.evidence.insert(
            "pressure_admitted_value_hit".to_owned(),
            outcomes.disk_pressure.admitted_value_hit.to_string(),
        );
        self.evidence.insert(
            "pressure_recovered_admission".to_owned(),
            outcomes.disk_pressure.recovered_admission.to_string(),
        );
        self.evidence.insert(
            "pressure_recovered_value_hit".to_owned(),
            outcomes.disk_pressure.recovered_value_hit.to_string(),
        );
        self.evidence.insert(
            "pressure_budget_released".to_owned(),
            outcomes.disk_pressure.budget_released.to_string(),
        );
        self.evidence.insert(
            "disk_hit_after_store_restart".to_owned(),
            disk_restart.disk_hit.to_string(),
        );
        self.evidence.insert(
            "redis_unavailable_during_disk_hit".to_owned(),
            disk_restart.redis_unavailable.to_string(),
        );
        self.evidence.insert(
            "managed_redis_outage_read_failed".to_owned(),
            disk_restart.redis_outage_read_failed.to_string(),
        );
        self.evidence.insert(
            "managed_redis_outage_read_bounded".to_owned(),
            disk_restart.redis_outage_read_bounded.to_string(),
        );
        self.evidence.insert(
            "managed_redis_outage_read_ms".to_owned(),
            disk_restart.outage_read_ms.to_string(),
        );
        self.evidence.insert(
            "owned_redis_restarted".to_owned(),
            disk_restart.redis_restarted.to_string(),
        );
        self.evidence.insert(
            "managed_owner_recovered".to_owned(),
            disk_restart.managed_owner_recovered.to_string(),
        );
        self.evidence.insert(
            "owned_redis_restart_ms".to_owned(),
            disk_restart.redis_restart_ms.to_string(),
        );
        self.evidence.insert(
            "managed_owner_recoveries".to_owned(),
            disk_restart.redis_recoveries.to_string(),
        );
        self.evidence.insert(
            "managed_owner_connections_after_recovery".to_owned(),
            disk_restart.redis_connections_after_recovery.to_string(),
        );
        self.evidence.insert(
            "managed_store_round_trip_after_restart".to_owned(),
            disk_restart.recovery_store_round_trip.to_string(),
        );
        self.evidence.insert(
            "tier_budgets_within_limits".to_owned(),
            disk_restart.tier_budgets_bounded.to_string(),
        );
        self.evidence.insert(
            "reopened_memory_misses".to_owned(),
            disk_restart.memory_misses.to_string(),
        );
        self.outcomes = Some(outcomes);
        Ok(Load {
            offered: READERS as u64,
            completed: self
                .outcomes
                .as_ref()
                .unwrap()
                .reader_successes
                .min(READERS) as u64,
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
        let outage_store =
            RedisStore::with_owner(owner.clone(), b"cache-stack-outage-recovery-v1", 128, 1024)
                .map_err(|error| error.to_string())?;
        let recoveries_before_outage = owner.stats().recoveries;
        let connections_before_outage = owner.stats().connections;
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
        let address = self
            .redis
            .as_ref()
            .ok_or_else(|| "owned Redis process is missing".to_owned())?
            .address();
        self.redis
            .as_mut()
            .ok_or_else(|| "owned Redis process is missing".to_owned())?
            .stop()
            .map_err(|error| format!("could not stop owned Redis for outage control: {error}"))?;
        let redis_reaped = self
            .redis
            .as_ref()
            .is_some_and(|redis| redis.pid().is_none());
        let redis_connection_refused =
            time::timeout(Duration::from_millis(250), TcpStream::connect(address))
                .await
                .is_ok_and(|result| result.is_err());
        let redis_unavailable = redis_reaped && redis_connection_refused;
        let outage_read_started = StdInstant::now();
        let outage_read = time::timeout(
            Duration::from_secs(3),
            outage_store.get(b"managed-read-during-outage"),
        )
        .await;
        let outage_read_ms = outage_read_started
            .elapsed()
            .as_millis()
            .min(u64::MAX as u128) as u64;
        let redis_outage_read_bounded = outage_read.is_ok();
        let redis_outage_read_failed = matches!(outage_read, Ok(Err(_)));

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

        let restart = self
            .redis
            .as_mut()
            .ok_or_else(|| "owned Redis process is missing after outage".to_owned())?
            .restart()
            .map_err(|error| format!("could not restart owned loopback Redis: {error}"))?;
        let redis_restart_ms = restart.outage.as_millis().min(u64::MAX as u128) as u64;
        let redis_restarted = restart.pid_before != restart.pid_after
            && self
                .redis
                .as_ref()
                .is_some_and(|redis| redis.pid() == Some(restart.pid_after));
        let recovered_missing_key = time::timeout(
            Duration::from_secs(5),
            outage_store.get(b"managed-read-after-restart"),
        )
        .await;
        let recovery_read_succeeded = matches!(recovered_missing_key, Ok(Ok(None)));
        let recovery_store_round_trip = if recovery_read_succeeded {
            time::timeout(Duration::from_secs(8), async {
                let (hit, invalidated) = managed_store_round_trip(
                    &outage_store,
                    b"managed-write-after-restart",
                    b"healthy after owned redis restart",
                )
                .await?;
                Ok::<_, String>(hit && invalidated)
            })
            .await
            .is_ok_and(|result| result.unwrap_or(false))
        } else {
            false
        };
        let recovered_stats = owner.stats();
        let redis_recoveries = recovered_stats
            .recoveries
            .saturating_sub(recoveries_before_outage);
        let redis_connections_after_recovery = recovered_stats.connections;
        let managed_owner_recovered = recovery_read_succeeded
            && redis_restarted
            && redis_recoveries > 0
            && recovered_stats.connections > connections_before_outage;

        Ok(DiskRestartOutcome {
            disk_hit: disk_hits > 0,
            hit_returned,
            redis_unavailable,
            redis_outage_read_failed,
            redis_outage_read_bounded,
            redis_restarted,
            managed_owner_recovered,
            recovery_store_round_trip,
            redis_recoveries,
            redis_connections_after_recovery,
            outage_read_ms,
            redis_restart_ms,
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
    redis_unavailable: bool,
    redis_outage_read_failed: bool,
    redis_outage_read_bounded: bool,
    redis_restarted: bool,
    managed_owner_recovered: bool,
    recovery_store_round_trip: bool,
    redis_recoveries: u64,
    redis_connections_after_recovery: u64,
    outage_read_ms: u64,
    redis_restart_ms: u64,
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

fn managed_owner(address: SocketAddr) -> Owner {
    let factory = Arc::new(Factory::new(
        RedisDialer { address },
        Login::default(),
        RedisPing,
        ConnectConfig::default(),
    ));
    Owner::new(
        factory,
        OwnerConfig {
            lanes: 1,
            waiting: READERS,
            ..OwnerConfig::default()
        },
    )
}

async fn managed_store_round_trip(
    store: &RedisStore,
    key: &[u8],
    value: &[u8],
) -> Result<(bool, bool), String> {
    store
        .put(key, value, Duration::from_secs(30))
        .await
        .map_err(|error| error.to_string())?;
    let hit = store
        .get(key)
        .await
        .map_err(|error| error.to_string())?
        .is_some_and(|hit| hit.value.as_ref() == value);
    store
        .invalidate(key)
        .await
        .map_err(|error| error.to_string())?;
    let invalidated = store
        .get(key)
        .await
        .map_err(|error| error.to_string())?
        .is_none();
    Ok((hit, invalidated))
}

struct RedisDialer {
    address: SocketAddr,
}

impl Dial for RedisDialer {
    type Stream = TcpStream;

    async fn dial(&self, deadline: Instant) -> Result<Self::Stream, RedisTransportError> {
        time::timeout_at(deadline, TcpStream::connect(self.address))
            .await
            .map_err(|_| RedisTransportError::refused("loopback Redis dial deadline elapsed"))?
            .map_err(|_| RedisTransportError::refused("loopback Redis dial failed"))
    }
}

struct RedisPing;

impl Verify for RedisPing {
    type Identity = ();

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<(), RedisTransportError> {
        match connection.run(Request::new("PING")).await?.value() {
            Value::Status(b"PONG") => Ok(()),
            _ => Err(RedisTransportError::refused(
                "loopback Redis did not answer PONG",
            )),
        }
    }
}

fn make_peer_backend(
    local: Bytes,
    targets: Vec<PeerTarget>,
    redis: Arc<RedisBackend>,
    holder_tokens: BTreeMap<Bytes, LeaseToken>,
    replication_release: watch::Receiver<bool>,
) -> Result<LoopbackPeers, String> {
    let advertisements = ReplicaAdvertisementCoordinator::new(redis, REPLICA_NAMESPACE)
        .map_err(|error| error.to_string())?;
    Ok(LoopbackPeers {
        local,
        targets,
        advertisements,
        holder_tokens,
        replication_release,
        counters: Arc::new(PeerCounters::default()),
    })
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

#[derive(Clone)]
struct PeerTarget {
    id: Bytes,
    address: SocketAddr,
    secret: [u8; 32],
}

fn target(id: &[u8], address: SocketAddr, secret: [u8; 32]) -> PeerTarget {
    PeerTarget {
        id: Bytes::copy_from_slice(id),
        address,
        secret,
    }
}

#[derive(Default)]
struct PeerCounters {
    reads: AtomicUsize,
    hits: AtomicUsize,
    advertisements: AtomicUsize,
    holder_lookups: AtomicUsize,
    holder_matches: AtomicUsize,
    authenticated_requests: AtomicUsize,
    memory_hits: AtomicUsize,
    disk_hits: AtomicUsize,
}

#[derive(Clone)]
struct LoopbackPeers {
    local: Bytes,
    targets: Vec<PeerTarget>,
    advertisements: ReplicaAdvertisementCoordinator<RedisBackend>,
    holder_tokens: BTreeMap<Bytes, LeaseToken>,
    replication_release: watch::Receiver<bool>,
    counters: Arc<PeerCounters>,
}

impl LoopbackPeers {
    fn find(&self, peer: &Bytes) -> io::Result<&PeerTarget> {
        self.targets
            .iter()
            .find(|target| target.id == peer)
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "peer is not approved"))
    }

    async fn connect(&self, target: &PeerTarget) -> io::Result<TcpStream> {
        let mut stream = time::timeout(PEER_OPERATION_TIMEOUT, TcpStream::connect(target.address))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "peer dial timed out"))??;
        stream.write_all(AUTH_PROTOCOL).await?;
        let mut nonce = [0u8; 16];
        stream.read_exact(&mut nonce).await?;
        stream.write_all(&proof(&target.secret, &nonce)).await?;
        if stream.read_u8().await? != 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "peer rejected the loopback key proof",
            ));
        }
        self.counters
            .authenticated_requests
            .fetch_add(1, Ordering::Relaxed);
        Ok(stream)
    }

    async fn rejects_bad_proof(&self, target: &PeerTarget) -> io::Result<bool> {
        let bad = [0u8; 32];
        let mut stream = time::timeout(PEER_OPERATION_TIMEOUT, TcpStream::connect(target.address))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "peer auth probe timed out"))??;
        stream.write_all(AUTH_PROTOCOL).await?;
        let mut nonce = [0u8; 16];
        stream.read_exact(&mut nonce).await?;
        stream.write_all(&proof(&bad, &nonce)).await?;
        Ok(stream.read_u8().await? == 0)
    }
}

impl PeerBackend for LoopbackPeers {
    type Peer = Bytes;
    type Error = io::Error;

    async fn candidates(&self, _key: &[u8]) -> Result<Vec<Self::Peer>, Self::Error> {
        Ok(self
            .targets
            .iter()
            .filter(|target| target.id != self.local)
            .map(|target| target.id.clone())
            .collect())
    }

    async fn discover_holders(
        &self,
        request: HolderDiscoveryRequest<'_, Self::Peer>,
    ) -> Result<Vec<Self::Peer>, Self::Error> {
        self.counters.holder_lookups.fetch_add(1, Ordering::Relaxed);
        let mut holders = Vec::new();
        let mut reply_bytes = 0usize;
        for peer in request.approved_peers.iter().take(request.max_lookups) {
            let Some(token) = self.holder_tokens.get(peer).copied() else {
                continue;
            };
            let found = time::timeout_at(
                request.deadline,
                self.advertisements
                    .read_metadata(request.key, request.metadata, token),
            )
            .await;
            if !matches!(found, Ok(Ok(Some(_)))) {
                continue;
            }
            let next = reply_bytes.saturating_add(peer.len());
            if next > request.max_reply_bytes || holders.len() >= request.max_candidates {
                break;
            }
            reply_bytes = next;
            holders.push(peer.clone());
            self.counters.holder_matches.fetch_add(1, Ordering::Relaxed);
        }
        Ok(holders)
    }

    async fn get(&self, peer: Self::Peer, key: Bytes) -> Result<Option<Hit>, Self::Error> {
        let target = self.find(&peer)?;
        self.counters.reads.fetch_add(1, Ordering::Relaxed);
        let mut stream = self.connect(target).await?;
        stream.write_u8(1).await?;
        write_bytes(&mut stream, &key).await?;
        let status = stream.read_u8().await?;
        if status == 0 {
            return Ok(None);
        }
        if status == 2 {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "peer read admission is exhausted",
            ));
        }
        if status != 1 {
            return Err(io::Error::other("peer rejected a bounded read request"));
        }
        let tier = stream.read_u8().await?;
        let ttl_ms = stream.read_u64().await?;
        let value_len = read_len(&mut stream, MAX_PEER_VALUE_BYTES).await?;
        let mut value = vec![0; value_len];
        stream.read_exact(&mut value).await?;
        let expires_at = Instant::now()
            .checked_add(Duration::from_millis(ttl_ms))
            .ok_or_else(|| io::Error::other("peer expiry exceeded monotonic clock range"))?;
        self.counters.hits.fetch_add(1, Ordering::Relaxed);
        match tier {
            1 => {
                self.counters.memory_hits.fetch_add(1, Ordering::Relaxed);
            }
            2 => {
                self.counters.disk_hits.fetch_add(1, Ordering::Relaxed);
            }
            _ => return Err(io::Error::other("peer returned an unknown serving tier")),
        }
        Ok(Some(Hit {
            value: Bytes::from(value),
            expires_at,
        }))
    }

    async fn put(&self, peer: &Self::Peer, key: &[u8], hit: Hit) -> Result<(), Self::Error> {
        let target = self.find(peer)?;
        let mut release = self.replication_release.clone();
        while !*release.borrow() {
            release
                .changed()
                .await
                .map_err(|_| io::Error::other("replication release channel closed"))?;
        }
        let mut stream = self.connect(target).await?;
        stream.write_u8(2).await?;
        write_bytes(&mut stream, key).await?;
        let ttl = hit.expires_at.saturating_duration_since(Instant::now());
        stream
            .write_u64(ttl.as_millis().min(u64::MAX as u128) as u64)
            .await?;
        write_bytes(&mut stream, &hit.value).await?;
        if stream.read_u8().await? != 1 {
            return Err(io::Error::other("peer did not commit the complete replica"));
        }
        Ok(())
    }

    async fn advertise(
        &self,
        _peer: &Self::Peer,
        _key: &[u8],
        _expires_at: Instant,
    ) -> Result<(), Self::Error> {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "exact committed bytes are required for a holder advertisement",
        ))
    }

    async fn advertise_committed(
        &self,
        peer: &Self::Peer,
        key: &[u8],
        hit: &Hit,
    ) -> Result<AdvertisementRegistration, Self::Error> {
        let token = self
            .holder_tokens
            .get(peer)
            .copied()
            .ok_or_else(|| io::Error::other("peer holder token is missing"))?;
        let registration = self
            .advertisements
            .advertise(key, hit, token)
            .await
            .map_err(io::Error::other)?;
        self.counters.advertisements.fetch_add(1, Ordering::Relaxed);
        Ok(registration)
    }
}

#[derive(Default)]
struct PeerServerCounters {
    authenticated: AtomicUsize,
    rejected: AtomicUsize,
    reads: AtomicUsize,
    writes: AtomicUsize,
}

struct PeerListener {
    peer: Bytes,
    address: SocketAddr,
    counters: Arc<PeerServerCounters>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<Result<(), String>>>,
}

impl PeerListener {
    async fn stop(mut self) -> Result<SocketAddr, String> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let Some(mut task) = self.task.take() else {
            return Ok(self.address);
        };
        match time::timeout(Duration::from_secs(5), &mut task).await {
            Ok(Ok(Ok(()))) => Ok(self.address),
            Ok(Ok(Err(error))) => Err(error),
            Ok(Err(error)) => Err(format!("peer listener task failed: {error}")),
            Err(_) => {
                task.abort();
                let _ = task.await;
                Err("peer listener did not stop before its deadline".to_owned())
            }
        }
    }
}

async fn start_peer_listener(
    peer: Bytes,
    secret: [u8; 32],
    stores: NodeStores,
) -> Result<PeerListener, String> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|error| error.to_string())?;
    let address = listener.local_addr().map_err(|error| error.to_string())?;
    let counters = Arc::new(PeerServerCounters::default());
    let server_counters = Arc::clone(&counters);
    let (stop_sender, stop_receiver) = oneshot::channel();
    let task = tokio::spawn(async move {
        run_peer_listener(listener, secret, stores, server_counters, stop_receiver).await
    });
    Ok(PeerListener {
        peer,
        address,
        counters,
        stop: Some(stop_sender),
        task: Some(task),
    })
}

static NEXT_NONCE: AtomicU64 = AtomicU64::new(1);

async fn run_peer_listener(
    listener: TcpListener,
    secret: [u8; 32],
    stores: NodeStores,
    counters: Arc<PeerServerCounters>,
    mut stop: oneshot::Receiver<()>,
) -> Result<(), String> {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        if connections.len() >= MAX_PEER_CONNECTIONS {
            let _ = connections.join_next().await;
        }
        tokio::select! {
            biased;
            _ = &mut stop => break,
            accepted = listener.accept() => {
                let (stream, _) = accepted.map_err(|error| error.to_string())?;
                let stores = NodeStores {
                    memory: Arc::clone(&stores.memory),
                    disk: Arc::clone(&stores.disk),
                };
                let counters = Arc::clone(&counters);
                connections.spawn(async move {
                    time::timeout(
                        PEER_OPERATION_TIMEOUT,
                        serve_peer_connection(stream, secret, stores, counters),
                    )
                    .await
                    .map_err(|_| "peer connection exceeded its operation bound".to_owned())?
                    .map_err(|error| error.to_string())
                });
            }
        }
    }
    let mut failure = None;
    while let Some(result) = connections.join_next().await {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                failure.get_or_insert(error);
            }
            Err(error) => {
                failure.get_or_insert_with(|| error.to_string());
            }
        }
    }
    failure.map_or(Ok(()), Err)
}

async fn serve_peer_connection(
    mut stream: TcpStream,
    secret: [u8; 32],
    stores: NodeStores,
    counters: Arc<PeerServerCounters>,
) -> io::Result<()> {
    let mut magic = [0u8; 4];
    stream.read_exact(&mut magic).await?;
    if &magic != AUTH_PROTOCOL {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown peer protocol",
        ));
    }
    let serial = NEXT_NONCE.fetch_add(1, Ordering::Relaxed);
    let mut nonce = [0u8; 16];
    nonce[..8].copy_from_slice(&serial.to_be_bytes());
    nonce[8..].copy_from_slice(&(std::process::id() as u64).to_be_bytes());
    stream.write_all(&nonce).await?;
    let mut received = [0u8; 32];
    stream.read_exact(&mut received).await?;
    if !constant_time_eq(&proof(&secret, &nonce), &received) {
        counters.rejected.fetch_add(1, Ordering::Relaxed);
        stream.write_u8(0).await?;
        return Ok(());
    }
    counters.authenticated.fetch_add(1, Ordering::Relaxed);
    stream.write_u8(1).await?;
    match stream.read_u8().await? {
        1 => {
            counters.reads.fetch_add(1, Ordering::Relaxed);
            let key = read_bytes(&mut stream, MAX_PEER_KEY_BYTES).await?;
            match peer_get(&stores, &key).await {
                Ok(None) => {
                    stream.write_u8(0).await?;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    stream.write_u8(2).await?;
                }
                Err(error) => return Err(error),
                Ok(Some((tier, hit))) => {
                    stream.write_u8(1).await?;
                    stream.write_u8(tier).await?;
                    let ttl_ms = hit
                        .expires_at
                        .saturating_duration_since(Instant::now())
                        .as_millis()
                        .min(u64::MAX as u128) as u64;
                    stream.write_u64(ttl_ms).await?;
                    write_bytes(&mut stream, &hit.value).await?;
                }
            }
        }
        2 => {
            let key = read_bytes(&mut stream, MAX_PEER_KEY_BYTES).await?;
            let ttl = Duration::from_millis(stream.read_u64().await?);
            let value = read_bytes(&mut stream, MAX_PEER_VALUE_BYTES).await?;
            if ttl.is_zero() {
                stream.write_u8(0).await?;
                return Ok(());
            }
            match stores.disk.put(&key, &value, ttl).await {
                Ok(()) => {}
                Err(DiskError::Capacity) => {
                    stream.write_u8(0).await?;
                    return Ok(());
                }
                Err(error) => return Err(io::Error::other(error)),
            }
            stores
                .memory
                .put(&key, &value, ttl)
                .await
                .map_err(io::Error::other)?;
            counters.writes.fetch_add(1, Ordering::Relaxed);
            stream.write_u8(1).await?;
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown peer operation",
            ));
        }
    }
    Ok(())
}

async fn peer_get(stores: &NodeStores, key: &[u8]) -> io::Result<Option<(u8, Hit)>> {
    if let Some(hit) = stores
        .memory
        .observe(key)
        .await
        .map_err(|error| io::Error::other(error.to_string()))?
    {
        return Ok(Some((1, hit.into_hit())));
    }
    match stores.disk.observe(key).await {
        Ok(hit) => Ok(hit.map(|hit| (2, hit.into_hit()))),
        Err(DiskError::Capacity) => Err(io::Error::from(io::ErrorKind::WouldBlock)),
        Err(error) => Err(io::Error::other(error)),
    }
}

async fn write_bytes<W: AsyncWriteExt + Unpin>(stream: &mut W, bytes: &[u8]) -> io::Result<()> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "peer value is too large"))?;
    stream.write_u32(len).await?;
    stream.write_all(bytes).await
}

async fn read_bytes<R: AsyncReadExt + Unpin>(stream: &mut R, limit: usize) -> io::Result<Vec<u8>> {
    let len = read_len(stream, limit).await?;
    let mut value = vec![0; len];
    stream.read_exact(&mut value).await?;
    Ok(value)
}

async fn read_len<R: AsyncReadExt + Unpin>(stream: &mut R, limit: usize) -> io::Result<usize> {
    let len = usize::try_from(stream.read_u32().await?)
        .map_err(|_| io::Error::other("peer length conversion failed"))?;
    if len > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "peer frame exceeds its limit",
        ));
    }
    Ok(len)
}

fn proof(secret: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(secret);
    digest.update(nonce);
    digest.finalize().into()
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |difference, (left, right)| difference | (left ^ right))
        == 0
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

fn bool_count(value: bool) -> usize {
    usize::from(u8::from(value))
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

#[derive(Clone)]
struct ImmutableReference {
    key: Bytes,
    version: Bytes,
}

struct MemoryStage {
    bytes: Vec<u8>,
    position: usize,
}

impl MemoryStage {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(capacity),
            position: 0,
        }
    }
}

impl AsyncRead for MemoryStage {
    fn poll_read(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stage = self.get_mut();
        let start = stage.position;
        let end = start
            .saturating_add(buffer.remaining())
            .min(stage.bytes.len());
        buffer.put_slice(&stage.bytes[start..end]);
        stage.position = end;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MemoryStage {
    fn poll_write(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stage = self.get_mut();
        if stage.bytes.try_reserve(bytes.len()).is_err() {
            return Poll::Ready(Err(io::Error::other("memory stage could not grow")));
        }
        stage.bytes.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct CommittedObject {
    reference: ImmutableReference,
    value: Bytes,
    expires_at: Instant,
}

#[derive(Default)]
struct MemoryReferenceStore {
    committed: OnceLock<CommittedObject>,
}

impl ReferenceStore for MemoryReferenceStore {
    type Reference = ImmutableReference;
    type Stage = MemoryStage;
    type Reader = std::io::Cursor<Vec<u8>>;
    type Error = io::Error;

    fn reference_for(&self, key: &[u8], version: &[u8]) -> Result<Self::Reference, Self::Error> {
        if key.is_empty() || version.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "reference identity is empty",
            ));
        }
        Ok(ImmutableReference {
            key: Bytes::copy_from_slice(key),
            version: Bytes::copy_from_slice(version),
        })
    }

    fn encode_reference(&self, reference: &Self::Reference) -> Result<Bytes, Self::Error> {
        let key_len = u32::try_from(reference.key.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "reference key is too large")
        })?;
        let version_len = u32::try_from(reference.version.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "reference version is too large",
            )
        })?;
        let mut encoded = Vec::with_capacity(8 + reference.key.len() + reference.version.len());
        encoded.extend_from_slice(&key_len.to_be_bytes());
        encoded.extend_from_slice(&reference.key);
        encoded.extend_from_slice(&version_len.to_be_bytes());
        encoded.extend_from_slice(&reference.version);
        Ok(Bytes::from(encoded))
    }

    fn decode_reference(&self, encoded: &[u8]) -> Result<Self::Reference, Self::Error> {
        if encoded.len() < 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reference is truncated",
            ));
        }
        let key_len = u32::from_be_bytes(encoded[..4].try_into().unwrap()) as usize;
        let key_end = 4usize
            .checked_add(key_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "reference key overflows"))?;
        if key_end + 4 > encoded.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reference key is truncated",
            ));
        }
        let version_len =
            u32::from_be_bytes(encoded[key_end..key_end + 4].try_into().unwrap()) as usize;
        let version_start = key_end + 4;
        if version_start.checked_add(version_len) != Some(encoded.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reference version is truncated",
            ));
        }
        Ok(ImmutableReference {
            key: Bytes::copy_from_slice(&encoded[4..key_end]),
            version: Bytes::copy_from_slice(&encoded[version_start..]),
        })
    }

    fn validate_reference(
        &self,
        reference: &Self::Reference,
        key: &[u8],
        version: &[u8],
    ) -> Result<bool, Self::Error> {
        Ok(reference.key.as_ref() == key && reference.version.as_ref() == version)
    }

    async fn create_stage(
        &self,
        _key: &[u8],
        _version: &[u8],
        expected_len: u64,
        deadline: Instant,
    ) -> Result<Self::Stage, Self::Error> {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "stage deadline elapsed",
            ));
        }
        let capacity = usize::try_from(expected_len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "stage is too large"))?;
        Ok(MemoryStage::with_capacity(capacity))
    }

    async fn open_reference(
        &self,
        reference: &Self::Reference,
        deadline: Instant,
    ) -> Result<Self::Reader, Self::Error> {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "reference read deadline elapsed",
            ));
        }
        let object = self
            .committed
            .get()
            .filter(|object| {
                object.reference.key == reference.key
                    && object.reference.version == reference.version
            })
            .filter(|object| object.expires_at > Instant::now())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "immutable reference is absent")
            })?;
        Ok(std::io::Cursor::new(object.value.to_vec()))
    }

    async fn commit_verified(
        &self,
        reference: &Self::Reference,
        stage: &mut Verified<mesh_cache_distributed::reference::AdmittedStage<Self::Stage>>,
        expires_at: Instant,
        deadline: Instant,
    ) -> Result<(), ReferenceMutationError<Self::Error>> {
        if Instant::now() >= deadline {
            return Err(ReferenceMutationError::new(
                mesh_cache_distributed::engine::FailureCertainty::NotApplied,
                io::Error::new(io::ErrorKind::TimedOut, "reference commit deadline elapsed"),
            ));
        }
        let value = Bytes::copy_from_slice(&stage.as_inner().as_inner().bytes);
        let candidate = CommittedObject {
            reference: reference.clone(),
            value,
            expires_at,
        };
        if let Err(candidate) = self.committed.set(candidate) {
            if let Some(current) = self.committed.get()
                && current.reference.key == candidate.reference.key
                && current.reference.version == candidate.reference.version
                && current.value == candidate.value
            {
                return Ok(());
            }
            return Err(ReferenceMutationError::new(
                mesh_cache_distributed::engine::FailureCertainty::NotApplied,
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "reference version already differs",
                ),
            ));
        }
        Ok(())
    }
}

struct DigestVerifier {
    digest: Sha256,
    expected: [u8; 32],
}

impl DigestVerifier {
    fn new(value: &[u8]) -> Self {
        Self {
            digest: Sha256::new(),
            expected: Sha256::digest(value).into(),
        }
    }
}

impl Verifier for DigestVerifier {
    fn update(&mut self, chunk: &[u8]) {
        self.digest.update(chunk);
    }

    fn finish(self) -> bool {
        self.digest.finalize()[..] == self.expected
    }
}

struct LargeReferenceOutcome {
    verified: bool,
    source_reads: usize,
    stage_budget_available: bool,
}

async fn run_large_reference(owner: &Owner) -> Result<LargeReferenceOutcome, String> {
    let bytes: Vec<u8> = (0..LARGE_OBJECT_BYTES)
        .map(|index| ((index.wrapping_mul(31).wrapping_add(7)) % 251) as u8)
        .collect();
    let source_reads = Arc::new(AtomicUsize::new(0));
    let budget = Arc::new(TierBudget::new(2 * LARGE_OBJECT_BYTES, 4));
    let backend = Arc::new(
        RedisBackend::with_managed_owner(owner.clone()).with_timeout(Duration::from_secs(4)),
    );
    let coordinator = ReferenceCoordinator::new(
        backend,
        "cache-stack-large-reference-v1",
        Arc::clone(&budget),
        ReferenceConfig {
            max_object_bytes: 1024 * 1024,
            ..ReferenceConfig::default()
        },
    )
    .map_err(|error| error.to_string())?;
    let store = MemoryReferenceStore::default();
    let source = bytes.clone();
    let calls = Arc::clone(&source_reads);
    let first = coordinator
        .get_or_fill(
            &store,
            b"large-object",
            b"v1",
            bytes.len() as u64,
            mesh_coordination::MAX_TTL,
            Instant::now() + Duration::from_secs(10),
            || DigestVerifier::new(&bytes),
            move || async move {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok::<_, io::Error>(Some(std::io::Cursor::new(source)))
            },
        )
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "large reference fill returned a miss".to_owned())?;
    let first_ok = first.bytes_written() == bytes.len() as u64
        && first.stage().as_inner().bytes.as_slice() == bytes.as_slice();
    drop(first);
    let second_bytes = bytes.clone();
    let second_calls = Arc::clone(&source_reads);
    let second = coordinator
        .get_or_fill(
            &store,
            b"large-object",
            b"v1",
            bytes.len() as u64,
            mesh_coordination::MAX_TTL,
            Instant::now() + Duration::from_secs(10),
            || DigestVerifier::new(&second_bytes),
            move || async move {
                second_calls.fetch_add(1, Ordering::Relaxed);
                Ok::<_, io::Error>(None)
            },
        )
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "large reference follower returned a miss".to_owned())?;
    let second_ok = second.bytes_written() == bytes.len() as u64
        && second.stage().as_inner().bytes.as_slice() == bytes.as_slice();
    drop(second);
    Ok(LargeReferenceOutcome {
        verified: first_ok && second_ok,
        source_reads: source_reads.load(Ordering::Acquire),
        stage_budget_available: budget.available_bytes() == budget.byte_limit(),
    })
}

struct DiskPressureOutcome {
    passed: bool,
    first_admissions: usize,
    rejections: usize,
    winning_store: String,
    admitted_value_hit: bool,
    recovered_admission: bool,
    recovered_value_hit: bool,
    budget_released: bool,
}

async fn run_disk_pressure(root: &Path) -> Result<DiskPressureOutcome, String> {
    let disk_budget = Arc::new(TierBudget::new(64 * 1024, 1));
    let left = DiskStore::open(DiskStoreConfig::new(
        root.join("left"),
        Arc::clone(&disk_budget),
        Arc::new(TierBudget::new(64 * 1024, 4)),
    ))
    .await
    .map_err(|error| error.to_string())?;
    let right = match DiskStore::open(DiskStoreConfig::new(
        root.join("right"),
        Arc::clone(&disk_budget),
        Arc::new(TierBudget::new(64 * 1024, 4)),
    ))
    .await
    {
        Ok(right) => right,
        Err(error) => {
            left.close()
                .await
                .map_err(|close_error| close_error.to_string())?;
            return Err(error.to_string());
        }
    };
    let start = Arc::new(Barrier::new(3));
    let left_start = Arc::clone(&start);
    let right_start = Arc::clone(&start);
    let (left_result, right_result, _) = tokio::join!(
        async {
            left_start.wait().await;
            time::timeout(
                Duration::from_secs(3),
                left.put(b"pressure-left", b"bounded", VALUE_TTL),
            )
            .await
        },
        async {
            right_start.wait().await;
            time::timeout(
                Duration::from_secs(3),
                right.put(b"pressure-right", b"bounded", VALUE_TTL),
            )
            .await
        },
        start.wait(),
    );
    let left_admitted = matches!(&left_result, Ok(Ok(())));
    let right_admitted = matches!(&right_result, Ok(Ok(())));
    let first_admissions = bool_count(left_admitted) + bool_count(right_admitted);
    let left_rejected = matches!(&left_result, Ok(Err(DiskError::Capacity)));
    let right_rejected = matches!(&right_result, Ok(Err(DiskError::Capacity)));
    let rejections = bool_count(left_rejected) + bool_count(right_rejected);
    let (
        winning_store,
        admitted_value_hit,
        released_winner,
        recovered_admission,
        recovered_value_hit,
    ) = if left_admitted && right_rejected {
        let admitted_value_hit = time::timeout(Duration::from_secs(3), left.get(b"pressure-left"))
            .await
            .is_ok_and(|result| {
                result.is_ok_and(|hit| hit.is_some_and(|hit| hit.value == b"bounded"[..]))
            });
        let released_winner =
            time::timeout(Duration::from_secs(3), left.invalidate(b"pressure-left"))
                .await
                .is_ok_and(|result| result.is_ok());
        let recovered_admission = released_winner
            && time::timeout(
                Duration::from_secs(3),
                right.put(b"pressure-right", b"bounded", VALUE_TTL),
            )
            .await
            .is_ok_and(|result| result.is_ok());
        let recovered_value_hit = recovered_admission
            && time::timeout(Duration::from_secs(3), right.get(b"pressure-right"))
                .await
                .is_ok_and(|result| {
                    result.is_ok_and(|hit| hit.is_some_and(|hit| hit.value == b"bounded"[..]))
                });
        (
            "left".to_owned(),
            admitted_value_hit,
            released_winner,
            recovered_admission,
            recovered_value_hit,
        )
    } else if right_admitted && left_rejected {
        let admitted_value_hit =
            time::timeout(Duration::from_secs(3), right.get(b"pressure-right"))
                .await
                .is_ok_and(|result| {
                    result.is_ok_and(|hit| hit.is_some_and(|hit| hit.value == b"bounded"[..]))
                });
        let released_winner =
            time::timeout(Duration::from_secs(3), right.invalidate(b"pressure-right"))
                .await
                .is_ok_and(|result| result.is_ok());
        let recovered_admission = released_winner
            && time::timeout(
                Duration::from_secs(3),
                left.put(b"pressure-left", b"bounded", VALUE_TTL),
            )
            .await
            .is_ok_and(|result| result.is_ok());
        let recovered_value_hit = recovered_admission
            && time::timeout(Duration::from_secs(3), left.get(b"pressure-left"))
                .await
                .is_ok_and(|result| {
                    result.is_ok_and(|hit| hit.is_some_and(|hit| hit.value == b"bounded"[..]))
                });
        (
            "right".to_owned(),
            admitted_value_hit,
            released_winner,
            recovered_admission,
            recovered_value_hit,
        )
    } else {
        ("none".to_owned(), false, false, false, false)
    };
    let one_entry_still_charged = recovered_admission && disk_budget.available_entries() == 0;
    let left_close = left.close().await;
    let right_close = right.close().await;
    left_close.map_err(|error| error.to_string())?;
    right_close.map_err(|error| error.to_string())?;
    let budget_released = disk_budget.available_bytes() == disk_budget.byte_limit()
        && disk_budget.available_entries() == disk_budget.entry_limit();
    Ok(DiskPressureOutcome {
        passed: first_admissions == 1
            && rejections == 1
            && admitted_value_hit
            && released_winner
            && recovered_admission
            && recovered_value_hit
            && one_entry_still_charged
            && budget_released,
        first_admissions,
        rejections,
        winning_store,
        admitted_value_hit,
        recovered_admission,
        recovered_value_hit,
        budget_released,
    })
}
