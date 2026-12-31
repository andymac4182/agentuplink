#![cfg(feature = "coordination")]

use std::{
    collections::BTreeMap,
    convert::Infallible,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant as StdInstant},
};

use bytes::Bytes;
use mesh_coordination::{
    AcquireOutcome, BackendError, BackendErrorKind, BackendFuture, BackendOperation,
    HolderAdvertisement, Lease, LeaseBackend, LeaseKey, LeaseToken, MutationOutcome,
    OperationCertainty, PublishedOutcome, PublishedValue,
};
use mesh_test_support::{
    qualification::{
        Counts, FixtureState, Load, RunMetadata, Scenario, ScenarioContext, ScenarioDescriptor,
        ScenarioRecord, Verdict, run_scenario,
    },
    resp::parse_command,
};
use meshmallow_cache_distributed::{
    Hit, MemoryStore, Store,
    coordination::CacheCoordinator,
    engine::{Engine, EngineConfig, EngineError, FailureCertainty, PeerBackend},
};
use redis_transport::{
    ConnectConfig, Dial, Error as RedisError, Factory, Fresh, Kind, Login, Owner, OwnerConfig,
    Request, RetryPolicy, Sent, SharedConfig, Value, Verify,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::{JoinHandle, JoinSet},
    time::{Instant, timeout, timeout_at},
};

const CACHE_KEY: &[u8] = b"qualification/object-v1";
const CACHE_VALUE: &[u8] = b"verified-local-value";
const READERS: usize = 8;
const QUALIFICATION_CHECKS: u64 = 11;
const OWNER_WAITING: usize = 2;
const SAFE_READ_RETRIES: usize = 1;
const SAFE_READ_BUDGET: Duration = Duration::from_millis(600);
const REFUSED_BUDGET: Duration = Duration::from_millis(150);
const TIMER_SLACK: Duration = Duration::from_millis(50);
const SILENCE: Duration = Duration::from_millis(180);
const SHARED_SILENCE: Duration = Duration::from_millis(60);
const MAX_REQUEST_BYTES: usize = 8 * 1024;

#[derive(Default)]
struct AuthorityCounts {
    published_reads: AtomicUsize,
    acquire_requests: AtomicUsize,
    committed_acquires: AtomicUsize,
    renewals: AtomicUsize,
    publishes: AtomicUsize,
    completes: AtomicUsize,
    releases: AtomicUsize,
}

/// Synthetic backend that commits a lease but loses its acquire reply.
/// CacheCoordinator must preserve the unknown result and withhold ownership.
#[derive(Default)]
struct LostAcquireBackend {
    counts: AuthorityCounts,
}

fn unavailable(operation: BackendOperation, certainty: OperationCertainty) -> BackendError {
    BackendError::new(operation, certainty, BackendErrorKind::Unavailable)
}

impl LeaseBackend for LostAcquireBackend {
    fn acquire<'a>(
        &'a self,
        _key: &'a LeaseKey,
        _token: LeaseToken,
        _ttl: Duration,
    ) -> BackendFuture<'a, AcquireOutcome> {
        self.counts.acquire_requests.fetch_add(1, Ordering::SeqCst);
        self.counts
            .committed_acquires
            .fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Err(unavailable(
                BackendOperation::Acquire,
                OperationCertainty::Unknown,
            ))
        })
    }

    fn renew<'a>(
        &'a self,
        _lease: &'a Lease,
        _ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome> {
        self.counts.renewals.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Err(unavailable(
                BackendOperation::Renew,
                OperationCertainty::NotApplied,
            ))
        })
    }

    fn publish<'a>(
        &'a self,
        _lease: &'a Lease,
        _outcome: PublishedOutcome,
        _ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome> {
        self.counts.publishes.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Err(unavailable(
                BackendOperation::Publish,
                OperationCertainty::NotApplied,
            ))
        })
    }

    fn complete<'a>(
        &'a self,
        _lease: &'a Lease,
        _outcome: PublishedOutcome,
        _ttl: Duration,
    ) -> BackendFuture<'a, MutationOutcome> {
        self.counts.completes.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Err(unavailable(
                BackendOperation::Complete,
                OperationCertainty::NotApplied,
            ))
        })
    }

    fn holder_advertisement<'a>(
        &'a self,
        _key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<HolderAdvertisement>> {
        Box::pin(async { Ok(None) })
    }

    fn read_published<'a>(
        &'a self,
        _key: &'a LeaseKey,
    ) -> BackendFuture<'a, Option<PublishedValue>> {
        self.counts.published_reads.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(None) })
    }

    fn release<'a>(&'a self, _lease: &'a Lease) -> BackendFuture<'a, MutationOutcome> {
        self.counts.releases.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Err(unavailable(
                BackendOperation::Release,
                OperationCertainty::NotApplied,
            ))
        })
    }
}

#[derive(Clone, Default)]
struct CountedOrigin {
    reads: Arc<AtomicUsize>,
}

impl Store for CountedOrigin {
    type Error = Infallible;

    async fn get(&self, _key: &[u8]) -> Result<Option<Hit>, Self::Error> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(None)
    }

    async fn put(&self, _key: &[u8], _value: &[u8], _ttl: Duration) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn invalidate(&self, _key: &[u8]) -> Result<(), Self::Error> {
        Ok(())
    }
}

struct NoPeers;

impl PeerBackend for NoPeers {
    type Peer = Bytes;
    type Error = Infallible;

    async fn candidates(&self, _key: &[u8]) -> Result<Vec<Self::Peer>, Self::Error> {
        Ok(Vec::new())
    }

    async fn get(&self, _peer: Self::Peer, _key: Bytes) -> Result<Option<Hit>, Self::Error> {
        Ok(None)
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

#[derive(Default)]
struct RespCounts {
    accepted: AtomicUsize,
    pings: AtomicUsize,
    silent_requests: AtomicUsize,
    outage_reads: AtomicUsize,
    recovery_reads: AtomicUsize,
    counter_reads: AtomicUsize,
    commits: AtomicUsize,
    dropped_replies: AtomicUsize,
}

struct RespState {
    counts: RespCounts,
    value: AtomicUsize,
    silent_once: AtomicBool,
    drop_mutation_reply_once: AtomicBool,
}

impl Default for RespState {
    fn default() -> Self {
        Self {
            counts: RespCounts::default(),
            value: AtomicUsize::new(0),
            silent_once: AtomicBool::new(true),
            drop_mutation_reply_once: AtomicBool::new(true),
        }
    }
}

struct RespFixture {
    address: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
    state: Arc<RespState>,
}

impl RespFixture {
    async fn start() -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let state = Arc::new(RespState::default());
        let task_state = Arc::clone(&state);
        let (stop, mut stopped) = oneshot::channel();
        let task = tokio::spawn(async move {
            let mut handlers = JoinSet::new();
            loop {
                tokio::select! {
                    _ = &mut stopped => break,
                    accepted = listener.accept() => match accepted {
                        Ok((stream, _)) => {
                            task_state.counts.accepted.fetch_add(1, Ordering::SeqCst);
                            let state = Arc::clone(&task_state);
                            handlers.spawn(async move {
                                let _ = serve_connection(stream, state).await;
                            });
                        }
                        Err(_) => break,
                    },
                }
            }
            handlers.abort_all();
            while handlers.join_next().await.is_some() {}
        });
        Ok(Self {
            address,
            stop: Some(stop),
            task: Some(task),
            state,
        })
    }

    async fn shutdown(mut self) -> (bool, bool) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let joined = match self.task.take() {
            Some(task) => timeout(Duration::from_secs(1), task)
                .await
                .is_ok_and(|result| result.is_ok()),
            None => false,
        };
        let reusable =
            match timeout(Duration::from_millis(200), TcpListener::bind(self.address)).await {
                Ok(Ok(listener)) => {
                    drop(listener);
                    true
                }
                _ => false,
            };
        (joined, reusable)
    }
}

async fn serve_connection(mut stream: TcpStream, state: Arc<RespState>) -> io::Result<()> {
    let mut pending = Vec::new();
    loop {
        let Some(command) = next_command(&mut stream, &mut pending).await? else {
            return Ok(());
        };
        match command.name.as_str() {
            "PING" => {
                state.counts.pings.fetch_add(1, Ordering::SeqCst);
                stream.write_all(b"+PONG\r\n").await?;
            }
            "GET" => match command.args.first().map(Vec::as_slice) {
                Some(b"outage") => {
                    state.counts.outage_reads.fetch_add(1, Ordering::SeqCst);
                    if state.silent_once.swap(false, Ordering::SeqCst) {
                        state.counts.silent_requests.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(SILENCE).await;
                        return Ok(());
                    }
                    stream.write_all(b"$1\r\n0\r\n").await?;
                }
                Some(b"recovery") => {
                    state.counts.recovery_reads.fetch_add(1, Ordering::SeqCst);
                    stream.write_all(b"$1\r\n0\r\n").await?;
                }
                Some(b"counter") => {
                    state.counts.counter_reads.fetch_add(1, Ordering::SeqCst);
                    let value = state.value.load(Ordering::SeqCst);
                    stream
                        .write_all(
                            format!("${}\r\n{value}\r\n", value.to_string().len()).as_bytes(),
                        )
                        .await?;
                }
                _ => stream.write_all(b"-ERR unsupported key\r\n").await?,
            },
            "INCR" => {
                let value = state.value.fetch_add(1, Ordering::SeqCst) + 1;
                state.counts.commits.fetch_add(1, Ordering::SeqCst);
                if state.drop_mutation_reply_once.swap(false, Ordering::SeqCst) {
                    state.counts.dropped_replies.fetch_add(1, Ordering::SeqCst);
                    return Ok(());
                }
                stream.write_all(format!(":{value}\r\n").as_bytes()).await?;
            }
            _ => stream.write_all(b"-ERR unsupported command\r\n").await?,
        }
    }
}

async fn next_command(
    stream: &mut TcpStream,
    pending: &mut Vec<u8>,
) -> io::Result<Option<mesh_test_support::resp::ParsedCommand>> {
    let mut chunk = [0_u8; 1024];
    loop {
        if let Some((command, used)) = parse_command(pending) {
            pending.drain(..used);
            return Ok(Some(command));
        }
        if pending.len() > MAX_REQUEST_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "synthetic RESP command exceeds its fixture limit",
            ));
        }
        let count = stream.read(&mut chunk).await?;
        if count == 0 {
            return Ok(None);
        }
        pending.extend_from_slice(&chunk[..count]);
    }
}

#[derive(Default)]
struct DialCounts {
    attempts: AtomicUsize,
    refused: AtomicUsize,
}

#[derive(Clone)]
struct TcpDialer {
    address: SocketAddr,
    counts: Arc<DialCounts>,
}

impl Dial for TcpDialer {
    type Stream = TcpStream;

    async fn dial(&self, deadline: Instant) -> Result<Self::Stream, RedisError> {
        self.counts.attempts.fetch_add(1, Ordering::SeqCst);
        match timeout_at(deadline, TcpStream::connect(self.address)).await {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused => {
                self.counts.refused.fetch_add(1, Ordering::SeqCst);
                Err(RedisError::refused("loopback connect refused"))
            }
            Ok(Err(_)) => Err(RedisError::refused("loopback connect failed")),
            Err(_) => Err(RedisError::refused("loopback connect timed out")),
        }
    }
}

struct PingVerify;

impl Verify for PingVerify {
    type Identity = ();

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<(), RedisError> {
        match connection.run(Request::new("PING")).await?.value() {
            Value::Status(b"PONG") => Ok(()),
            _ => Err(RedisError::refused("unexpected synthetic PING reply")),
        }
    }
}

fn make_owner(address: SocketAddr, config: OwnerConfig) -> (Owner, Arc<DialCounts>) {
    let counts = Arc::new(DialCounts::default());
    let factory = Arc::new(Factory::new(
        TcpDialer {
            address,
            counts: Arc::clone(&counts),
        },
        Login::default(),
        PingVerify,
        ConnectConfig::default(),
    ));
    (Owner::new(factory, config), counts)
}

fn owner_config(waiting: usize, backoff: Duration) -> OwnerConfig {
    OwnerConfig {
        waiting,
        retries: SAFE_READ_RETRIES,
        backoff,
        max_backoff: backoff,
        shared: SharedConfig {
            batches: 1,
            far_batches: 1,
            batch_commands: waiting,
            queue_commands: waiting,
            queue_bytes: 1024,
            retained_replies: waiting,
            retained_bytes: 1024,
            silence: SHARED_SILENCE,
            handover: Duration::from_millis(5),
            ..SharedConfig::default()
        },
        ..OwnerConfig::default()
    }
}

#[derive(Default)]
struct OutageEvidence {
    refused_seen: bool,
    refused_sent_no: bool,
    refused_deadline_expired: bool,
    refused_attempts: usize,
    refused_elapsed_ms: u64,
    offered: usize,
    joined: usize,
    succeeded: usize,
    queue_refused: usize,
    reads_within_deadline: bool,
    safe_read_attempts: usize,
    safe_read_attempt_limit: usize,
    transport_dials: usize,
    transport_dial_limit: usize,
    safe_read_elapsed_ms: u64,
    recovered_read: bool,
    recovery_elapsed_ms: u64,
    server_connections: usize,
    silent_requests: usize,
    pings: usize,
    owner_recoveries: u64,
    mutation_unknown: bool,
    mutation_elapsed_ms: u64,
    mutation_commits: usize,
    dropped_replies: usize,
    mutation_recovery_ms: u64,
    recovered_counter: bool,
    active_peak: usize,
    active_limit: usize,
    queued_peak: usize,
    queued_limit: usize,
    bytes_peak: usize,
    bytes_limit: usize,
    active_current: usize,
    queued_current: usize,
    bytes_current: usize,
    batches_current: usize,
    owner_shutdown: bool,
    server_joined: bool,
    port_reusable: bool,
    cleanup_ms: u64,
    local_hit_served: bool,
    local_authority_reads: usize,
    authority_unknown: bool,
    authority_committed: usize,
    origin_reads: usize,
    fenced_publish_calls: usize,
}

struct RedisOutageScenario {
    evidence: Option<OutageEvidence>,
}

impl Scenario for RedisOutageScenario {
    fn descriptor(&self) -> ScenarioDescriptor {
        ScenarioDescriptor::new(
            "redis-owner-outage",
            Duration::from_secs(8),
            "synthetic outage and ownership checks",
        )
        .requires("loopback_tcp")
        .requires("synthetic_resp_state")
        .requires("local_cache_and_fencing")
    }

    fn setup(&mut self, _context: &ScenarioContext) -> Result<(), String> {
        Ok(())
    }

    fn run(&mut self, context: &ScenarioContext) -> Result<Load, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|error| format!("could not start Tokio runtime: {error}"))?;
        let started = StdInstant::now();
        let deadline = Instant::from_std(context.deadline);
        let evidence = runtime.block_on(async {
            let mut evidence = run_owner_faults(deadline).await?;
            run_cache_authority_checks(&mut evidence).await?;
            Ok::<_, String>(evidence)
        })?;
        self.evidence = Some(evidence);
        Ok(Load {
            offered: QUALIFICATION_CHECKS,
            completed: QUALIFICATION_CHECKS,
            concurrency: READERS as u64,
            duration_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        })
    }

    fn check(&mut self, _context: &ScenarioContext, load: &Load) -> Result<Counts, String> {
        let evidence = self
            .evidence
            .as_ref()
            .ok_or_else(|| "Redis outage evidence was not recorded".to_owned())?;
        let checks = [
            evidence.refused_seen
                && evidence.refused_sent_no
                && evidence.refused_deadline_expired
                && evidence.refused_attempts == 1
                && evidence.refused_elapsed_ms <= (REFUSED_BUDGET + TIMER_SLACK).as_millis() as u64,
            evidence.joined == evidence.offered
                && evidence.queue_refused > 0
                && evidence.succeeded > 0,
            evidence.reads_within_deadline
                && evidence.safe_read_attempts <= evidence.safe_read_attempt_limit
                && evidence.transport_dials <= evidence.transport_dial_limit
                && evidence.safe_read_elapsed_ms <= SAFE_READ_BUDGET.as_millis() as u64,
            evidence.server_connections > 0 && evidence.silent_requests == 1 && evidence.pings > 0,
            evidence.owner_recoveries >= 2
                && evidence.recovered_read
                && evidence.recovery_elapsed_ms <= 500,
            evidence.mutation_unknown && evidence.mutation_elapsed_ms <= 500,
            evidence.mutation_commits == 1 && evidence.dropped_replies == 1,
            evidence.recovered_counter && evidence.mutation_recovery_ms <= 500,
            evidence.active_peak <= evidence.active_limit
                && evidence.queued_peak <= evidence.queued_limit
                && evidence.bytes_peak <= evidence.bytes_limit
                && evidence.active_current == 0
                && evidence.queued_current == 0
                && evidence.bytes_current == 0
                && evidence.batches_current == 0,
            evidence.owner_shutdown
                && evidence.server_joined
                && evidence.port_reusable
                && evidence.cleanup_ms <= 1_000,
            evidence.local_hit_served
                && evidence.local_authority_reads == 0
                && evidence.authority_unknown
                && evidence.authority_committed == 1
                && evidence.origin_reads == 0
                && evidence.fenced_publish_calls == 0,
        ];
        debug_assert_eq!(checks.len() as u64, QUALIFICATION_CHECKS);
        let failures = checks.iter().filter(|passed| !**passed).count() as u64;
        Ok(Counts {
            successes: load.completed.saturating_sub(failures),
            failures,
        })
    }

    fn teardown(&mut self, _context: &ScenarioContext) -> Result<(), String> {
        Ok(())
    }

    fn cleanup_checks(&self) -> BTreeMap<String, bool> {
        let Some(evidence) = &self.evidence else {
            return BTreeMap::from([("scenario_resources_released".to_owned(), false)]);
        };
        BTreeMap::from([
            (
                "owner_counters_returned_to_zero".to_owned(),
                evidence.active_current == 0
                    && evidence.queued_current == 0
                    && evidence.bytes_current == 0
                    && evidence.batches_current == 0,
            ),
            (
                "owner_and_server_joined".to_owned(),
                evidence.owner_shutdown && evidence.server_joined,
            ),
            ("fixture_port_reusable".to_owned(), evidence.port_reusable),
        ])
    }

    fn evidence(&self) -> BTreeMap<String, String> {
        let Some(evidence) = &self.evidence else {
            return BTreeMap::new();
        };
        BTreeMap::from([
            (
                "refusal".to_owned(),
                format!(
                    "seen={},sent_no={},caller_deadline_expired={},dials={},elapsed_ms={},budget_ms={},timer_slack_ms={}",
                    evidence.refused_seen,
                    evidence.refused_sent_no,
                    evidence.refused_deadline_expired,
                    evidence.refused_attempts,
                    evidence.refused_elapsed_ms,
                    REFUSED_BUDGET.as_millis(),
                    TIMER_SLACK.as_millis()
                ),
            ),
            (
                "silent_read".to_owned(),
                format!(
                    "connections={},silent_requests={},pings={},offered={},joined={},succeeded={},queue_refused={},within_deadline={}",
                    evidence.server_connections,
                    evidence.silent_requests,
                    evidence.pings,
                    evidence.offered,
                    evidence.joined,
                    evidence.succeeded,
                    evidence.queue_refused,
                    evidence.reads_within_deadline
                ),
            ),
            (
                "retry_bound".to_owned(),
                format!(
                    "read_commands={},max_commands={},dials={},dial_limit={},recoveries={},elapsed_ms={}/{},recovery_ms={}",
                    evidence.safe_read_attempts,
                    evidence.safe_read_attempt_limit,
                    evidence.transport_dials,
                    evidence.transport_dial_limit,
                    evidence.owner_recoveries,
                    evidence.safe_read_elapsed_ms,
                    SAFE_READ_BUDGET.as_millis(),
                    evidence.recovery_elapsed_ms
                ),
            ),
            (
                "mutation".to_owned(),
                format!(
                    "unknown={},elapsed_ms={}/500,commits={},dropped_replies={},recovered_counter={},recovery_ms={}",
                    evidence.mutation_unknown,
                    evidence.mutation_elapsed_ms,
                    evidence.mutation_commits,
                    evidence.dropped_replies,
                    evidence.recovered_counter,
                    evidence.mutation_recovery_ms
                ),
            ),
            (
                "queue_peaks".to_owned(),
                format!(
                    "active={}/{},commands={}/{},bytes={}/{}",
                    evidence.active_peak,
                    evidence.active_limit,
                    evidence.queued_peak,
                    evidence.queued_limit,
                    evidence.bytes_peak,
                    evidence.bytes_limit
                ),
            ),
            (
                "queue_after_recovery".to_owned(),
                format!(
                    "active={},commands={},bytes={},batches={}",
                    evidence.active_current,
                    evidence.queued_current,
                    evidence.bytes_current,
                    evidence.batches_current
                ),
            ),
            (
                "cache_policy".to_owned(),
                format!(
                    "verified_local_hit={},authority_reads={}",
                    evidence.local_hit_served, evidence.local_authority_reads
                ),
            ),
            (
                "authority".to_owned(),
                format!(
                    "unknown={},committed_acquires={},origin_reads={},fenced_publish_calls={}",
                    evidence.authority_unknown,
                    evidence.authority_committed,
                    evidence.origin_reads,
                    evidence.fenced_publish_calls
                ),
            ),
            (
                "cleanup".to_owned(),
                format!(
                    "owner_shutdown={},server_joined={},port_reusable={},cleanup_ms={}",
                    evidence.owner_shutdown,
                    evidence.server_joined,
                    evidence.port_reusable,
                    evidence.cleanup_ms
                ),
            ),
        ])
    }
}

async fn run_owner_faults(deadline: Instant) -> Result<OutageEvidence, String> {
    let mut evidence = OutageEvidence::default();

    let reservation = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| format!("could not reserve refused loopback endpoint: {error}"))?;
    let refused_address = reservation
        .local_addr()
        .map_err(|error| format!("could not read refused endpoint: {error}"))?;
    drop(reservation);
    let (refused_owner, refused_attempts) =
        make_owner(refused_address, owner_config(1, Duration::from_secs(1)));
    let refused_started = Instant::now();
    let refused_deadline = refused_started + REFUSED_BUDGET;
    let refused = timeout_at(
        refused_deadline + TIMER_SLACK,
        refused_owner.run(Request::new("PING"), refused_deadline),
    )
    .await
    .map_err(|_| "owner did not return after the refused dial's deadline".to_owned())?
    .err()
    .ok_or("request succeeded through a refused connection")?;
    evidence.refused_seen = refused_attempts.refused.load(Ordering::SeqCst) == 1;
    evidence.refused_deadline_expired = refused.timed_out();
    evidence.refused_sent_no = refused.sent() == Sent::No;
    evidence.refused_elapsed_ms = refused_started.elapsed().as_millis() as u64;
    evidence.refused_attempts = refused_attempts.attempts.load(Ordering::SeqCst);
    let refused_shutdown =
        refused_owner.shutdown(deadline).await.is_ok() && refused_owner.is_shutdown();

    let fixture = RespFixture::start()
        .await
        .map_err(|error| format!("could not start loopback RESP fixture: {error}"))?;
    let state = Arc::clone(&fixture.state);
    let address = fixture.address;
    let (owner, dial_attempts) = make_owner(
        address,
        owner_config(OWNER_WAITING, Duration::from_millis(5)),
    );
    let diagnostics = owner.diagnostics();

    let read_started = Instant::now();
    let read_deadline = read_started + SAFE_READ_BUDGET;
    let mut reads = JoinSet::new();
    let lead_owner = owner.clone();
    reads.spawn(async move {
        lead_owner
            .run_with(
                Request::new("GET").arg("outage"),
                read_deadline,
                RetryPolicy::SafeRead,
            )
            .await
    });
    let silent_seen = timeout(Duration::from_millis(250), async {
        while state.counts.outage_reads.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .is_ok();

    for _ in 1..READERS {
        let read_owner = owner.clone();
        reads.spawn(async move {
            read_owner
                .run_with(
                    Request::new("GET").arg("outage"),
                    read_deadline,
                    RetryPolicy::SafeRead,
                )
                .await
        });
    }

    let mut joined = 0;
    let mut succeeded = 0;
    let mut queue_refused = 0;
    let mut all_within_deadline = silent_seen;
    while let Some(result) =
        timeout_at(read_deadline + Duration::from_millis(50), reads.join_next())
            .await
            .map_err(|_| "safe-read task exceeded its original deadline".to_owned())?
    {
        joined += 1;
        let result = result.map_err(|error| format!("safe-read task failed to join: {error}"))?;
        match result {
            Ok(reply) if matches!(reply.value(), Value::Bulk(b"0")) => succeeded += 1,
            Ok(_) => all_within_deadline = false,
            Err(error) if error.sent() == Sent::No && matches!(error.kind(), Kind::Refused(_)) => {
                queue_refused += 1;
            }
            Err(error) => all_within_deadline &= error.timed_out() || error.sent() == Sent::Unknown,
        }
    }
    evidence.offered = READERS;
    evidence.joined = joined;
    evidence.succeeded = succeeded;
    evidence.queue_refused = queue_refused;
    evidence.reads_within_deadline = all_within_deadline && Instant::now() <= read_deadline;
    evidence.safe_read_attempts = state.counts.outage_reads.load(Ordering::SeqCst);
    evidence.safe_read_attempt_limit = (READERS - queue_refused) * (SAFE_READ_RETRIES + 1);
    evidence.transport_dials = dial_attempts.attempts.load(Ordering::SeqCst);
    evidence.transport_dial_limit = 3;
    evidence.safe_read_elapsed_ms = read_started.elapsed().as_millis() as u64;
    evidence.server_connections = state.counts.accepted.load(Ordering::SeqCst);
    evidence.silent_requests = state.counts.silent_requests.load(Ordering::SeqCst);
    evidence.pings = state.counts.pings.load(Ordering::SeqCst);

    let recovery_started = Instant::now();
    let recovery_deadline = recovery_started + Duration::from_millis(500);
    let recovery = owner
        .run_with(
            Request::new("GET").arg("recovery"),
            recovery_deadline,
            RetryPolicy::SafeRead,
        )
        .await;
    evidence.recovered_read =
        matches!(recovery, Ok(ref reply) if matches!(reply.value(), Value::Bulk(b"0")));
    evidence.recovery_elapsed_ms = recovery_started.elapsed().as_millis() as u64;

    let mutation_started = Instant::now();
    let mutation_deadline = mutation_started + Duration::from_millis(500);
    let mutation = owner
        .run(Request::new("INCR").arg("counter"), mutation_deadline)
        .await;
    evidence.mutation_unknown = matches!(mutation, Err(ref error) if error.sent() == Sent::Unknown);
    evidence.mutation_elapsed_ms = mutation_started.elapsed().as_millis() as u64;
    evidence.mutation_commits = state.counts.commits.load(Ordering::SeqCst);
    evidence.dropped_replies = state.counts.dropped_replies.load(Ordering::SeqCst);

    let mutation_recovery_started = Instant::now();
    let counter_deadline = mutation_recovery_started + Duration::from_millis(500);
    let counter = owner
        .run_with(
            Request::new("GET").arg("counter"),
            counter_deadline,
            RetryPolicy::SafeRead,
        )
        .await;
    evidence.recovered_counter = matches!(counter, Ok(ref reply) if matches!(reply.value(), Value::Bulk(b"1")))
        && state.value.load(Ordering::SeqCst) == 1;
    evidence.mutation_recovery_ms = mutation_recovery_started.elapsed().as_millis() as u64;

    evidence.owner_recoveries = owner.stats().recoveries;
    let snapshot = diagnostics.snapshot();
    evidence.active_peak = snapshot.active_requests.peak;
    evidence.active_limit = snapshot.active_requests.limit;
    evidence.queued_peak = snapshot.queued_commands.peak;
    evidence.queued_limit = snapshot.queued_commands.limit;
    evidence.bytes_peak = snapshot.queued_bytes.peak;
    evidence.bytes_limit = snapshot.queued_bytes.limit;
    evidence.active_current = snapshot.active_requests.current;
    evidence.queued_current = snapshot.queued_commands.current;
    evidence.bytes_current = snapshot.queued_bytes.current;
    evidence.batches_current = snapshot.in_flight_batches.current;
    let cleanup_started = Instant::now();
    let owner_shutdown = owner.shutdown(deadline).await.is_ok() && owner.is_shutdown();
    evidence.owner_shutdown = owner_shutdown && refused_shutdown;
    let (server_joined, port_reusable) = fixture.shutdown().await;
    evidence.server_joined = server_joined;
    evidence.port_reusable = port_reusable;
    evidence.cleanup_ms = cleanup_started.elapsed().as_millis() as u64;

    if Instant::now() > deadline {
        return Err("Redis owner outage scenario exceeded its runner deadline".to_owned());
    }
    Ok(evidence)
}

async fn run_cache_authority_checks(evidence: &mut OutageEvidence) -> Result<(), String> {
    let backend = Arc::new(LostAcquireBackend::default());
    let origin = CountedOrigin::default();
    let local = memory_store()?;
    local
        .put(CACHE_KEY, CACHE_VALUE, Duration::from_secs(5))
        .await
        .map_err(|error| format!("could not seed the verified local cache hit: {error}"))?;
    let (engine, _maintenance) = Engine::new(
        EngineConfig::default(),
        local,
        memory_store()?,
        origin.clone(),
        NoPeers,
    )
    .map_err(|error| format!("could not create local-hit engine: {error}"))?;
    let engine = engine.with_coordinator(CacheCoordinator::new(
        Arc::clone(&backend),
        "qualification-tenant",
    ));
    let local_hit = engine
        .get_verified(CACHE_KEY, |value| value == CACHE_VALUE)
        .await
        .map_err(|error| format!("verified local hit failed during authority outage: {error}"))?;
    evidence.local_hit_served =
        matches!(local_hit, Some(ref hit) if hit.value.as_ref() == CACHE_VALUE);
    evidence.local_authority_reads = backend.counts.published_reads.load(Ordering::SeqCst)
        + backend.counts.acquire_requests.load(Ordering::SeqCst);

    let (cold, _maintenance) = Engine::new(
        EngineConfig::default(),
        memory_store()?,
        memory_store()?,
        origin.clone(),
        NoPeers,
    )
    .map_err(|error| format!("could not create cold-cache engine: {error}"))?;
    let cold = cold.with_coordinator(CacheCoordinator::new(
        Arc::clone(&backend),
        "qualification-tenant",
    ));
    let authority = cold
        .get_verified(CACHE_KEY, |value| value == CACHE_VALUE)
        .await;
    evidence.authority_unknown = matches!(
        authority,
        Err(EngineError::Coordination(ref error))
            if error.certainty() == FailureCertainty::Unknown
    );
    evidence.authority_committed = backend.counts.committed_acquires.load(Ordering::SeqCst);
    evidence.origin_reads = origin.reads.load(Ordering::SeqCst);
    evidence.fenced_publish_calls = backend.counts.completes.load(Ordering::SeqCst)
        + backend.counts.publishes.load(Ordering::SeqCst);
    Ok(())
}

fn memory_store() -> Result<MemoryStore, String> {
    MemoryStore::new(16, 8, 64 * 1024).map_err(|error| error.to_string())
}

fn run_qualification() -> ScenarioRecord {
    let mut scenario = RedisOutageScenario { evidence: None };
    let metadata = RunMetadata {
        seed: 355,
        revision: std::env::var("AGENT_UPLINK_REVISION")
            .unwrap_or_else(|_| "unreported".to_owned()),
        toolchain: std::env::var("AGENT_UPLINK_TOOLCHAIN")
            .unwrap_or_else(|_| "unreported".to_owned()),
        features: vec!["coordination".to_owned()],
        environment: BTreeMap::from([
            ("os".to_owned(), std::env::consts::OS.to_owned()),
            ("arch".to_owned(), std::env::consts::ARCH.to_owned()),
            (
                "redis_fixture".to_owned(),
                "synthetic_loopback_resp".to_owned(),
            ),
        ]),
    };
    let fixtures = vec![
        FixtureState::available("loopback_tcp"),
        FixtureState::available("synthetic_resp_state"),
        FixtureState::available("local_cache_and_fencing"),
    ];
    let scratch_root = tempfile::tempdir().expect("qualification scratch root");
    let scratch = scratch_root.path().join("redis-owner-outage");
    run_scenario(&mut scenario, &metadata, &fixtures, &scratch)
}

#[test]
fn redis_owner_outage_qualification_reports_bounded_recovery() {
    let record = run_qualification();
    println!("{}", record.to_json_line());
    assert_eq!(record.verdict, Verdict::Passed, "{:?}", record.failure);
    assert!(record.cleanup.scratch_removed);
    assert!(record.cleanup.teardown_completed);
}
