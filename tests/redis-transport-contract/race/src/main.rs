#![forbid(unsafe_code)]
mod paired_order;

#[path = "../../../../crates/tunnel-catalog/src/redis/batch.rs"]
#[allow(dead_code)]
mod batch;
#[cfg(test)]
#[path = "../../../../crates/tunnel-catalog/src/redis/carriers.rs"]
mod carriers;
#[allow(dead_code)]
#[path = "../../../../crates/tunnel-catalog/src/redis/transport.rs"]
mod transport;
const REDIS_OPERATION_TIMEOUT: Duration = Duration::from_secs(2);
mod lane {
    pub(super) fn lane_lost(e: &redis::RedisError) -> bool {
        e.is_io_error() || e.is_connection_dropped() || e.kind() == redis::ErrorKind::Parse
    }
}
fn redis_timeout() -> redis::RedisError {
    std::io::Error::from(std::io::ErrorKind::TimedOut).into()
}

use bytes::{Buf, BytesMut};
use paired_order::{paired_start, reverse_paired_round};
use redis::{RedisError, aio::MultiplexedConnection};
use redis_transport::{Request, Sent, Shared, SharedConfig, share_verified};
use redis_twin::{
    Config as TwinConfig, Error as TwinError, Lane, Session, Value as TwinValue,
    wire::Frame as TwinFrame,
};
use std::{
    collections::{HashSet, VecDeque},
    env,
    hint::black_box,
    io,
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Barrier, mpsc, watch},
    task::JoinSet,
    time::{Instant, sleep_until, timeout, timeout_at},
};

const BODY: usize = 256;
const EVAL_KEYS: usize = 3;
const MGET_KEYS: usize = 128;
const MAX_CALLERS: usize = 1024;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
const SYNTHETIC_SHA: &[u8] = b"0123456789012345678901234567890123456789";
const SCRIPT: &str =
    "return {redis.call('GET',KEYS[1]),redis.call('GET',KEYS[2]),redis.call('GET',KEYS[3])}";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BackendKind {
    Uplink,
    Twin,
    Transport,
}
impl BackendKind {
    fn label(self) -> &'static str {
        match self {
            Self::Uplink => "uplink",
            Self::Twin => "twin",
            Self::Transport => "transport",
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Workload {
    Get,
    Evalsha,
    Mget,
}
impl Workload {
    fn label(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Evalsha => "evalsha_3x256",
            Self::Mget => "mget_128x256",
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReplyMode {
    Owned,
    View,
}
impl ReplyMode {
    fn label(self) -> &'static str {
        match self {
            Self::Owned => "owned",
            Self::View => "view",
        }
    }
}

struct Options {
    backend: Option<BackendKind>,
    workloads: Vec<Workload>,
    concurrency: Vec<usize>,
    delays: Vec<u64>,
    seconds: u64,
    timeout: Duration,
    real: bool,
    owned: bool,
    fresh: bool,
    paired: bool,
    matched: bool,
    warmup: Duration,
    rounds: usize,
    batches: usize,
}

fn usage() -> ! {
    eprintln!(
        "usage: redis-contract-race [--real] [--owned] [--fresh] [--paired] [--matched] [--warmup-ms N] [--backend all|uplink|twin|transport] [--workloads get,evalsha,mget] [--concurrency 1,8,64,256,512,1024] [--delays 0,2,5] [--seconds N] [--rounds N] [--batches 1..16] [--timeout-ms N]"
    );
    std::process::exit(2)
}
fn list<T: std::str::FromStr>(s: &str) -> Vec<T> {
    let out: Option<Vec<_>> = s
        .split(',')
        .filter(|x| !x.is_empty())
        .map(|x| x.parse().ok())
        .collect();
    out.filter(|x: &Vec<T>| !x.is_empty())
        .unwrap_or_else(|| usage())
}
fn parse_workloads(s: &str) -> Vec<Workload> {
    let mut out = Vec::new();
    for name in s.split(',') {
        let value = match name {
            "get" => Workload::Get,
            "evalsha" | "evalsha_3x256" => Workload::Evalsha,
            "mget" | "mget_128x256" => Workload::Mget,
            _ => usage(),
        };
        if !out.contains(&value) {
            out.push(value);
        }
    }
    if out.is_empty() {
        usage();
    }
    out
}
fn parse_backend(s: &str) -> Option<BackendKind> {
    match s {
        "all" => None,
        "uplink" | "au" => Some(BackendKind::Uplink),
        "twin" => Some(BackendKind::Twin),
        "transport" => Some(BackendKind::Transport),
        _ => usage(),
    }
}
impl Default for Options {
    fn default() -> Self {
        Self {
            backend: None,
            workloads: vec![Workload::Get, Workload::Evalsha, Workload::Mget],
            concurrency: vec![1, 8, 64, 256, 512, 1024],
            delays: vec![0, 2, 5],
            seconds: 1,
            timeout: DEFAULT_TIMEOUT,
            real: false,
            owned: false,
            fresh: false,
            paired: false,
            matched: false,
            warmup: Duration::from_millis(200),
            rounds: 1,
            batches: TwinConfig::default().max_batches,
        }
    }
}
fn options() -> Options {
    let mut o = Options::default();
    let mut explicit_batches = false;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        let next =
            |args: &mut std::iter::Skip<std::env::Args>| args.next().unwrap_or_else(|| usage());
        match arg.as_str() {
            "--help" | "-h" => usage(),
            "--real" => o.real = true,
            "--owned" => o.owned = true,
            "--fresh" => o.fresh = true,
            "--paired" => o.paired = true,
            "--matched" => o.matched = true,
            "--warmup-ms" => {
                o.warmup =
                    Duration::from_millis(next(&mut args).parse().unwrap_or_else(|_| usage()));
            }
            "--backend" => o.backend = parse_backend(&next(&mut args)),
            "--workloads" => o.workloads = parse_workloads(&next(&mut args)),
            "--concurrency" => o.concurrency = list(&next(&mut args)),
            "--delays" => o.delays = list(&next(&mut args)),
            "--seconds" => o.seconds = next(&mut args).parse().unwrap_or_else(|_| usage()),
            "--rounds" => {
                o.rounds = next(&mut args).parse().unwrap_or_else(|_| usage());
                if o.rounds == 0 {
                    usage();
                }
            }
            "--batches" => {
                explicit_batches = true;
                o.batches = next(&mut args).parse().unwrap_or_else(|_| usage());
                if !(1..=16).contains(&o.batches) {
                    usage();
                }
            }
            "--timeout-ms" => {
                o.timeout = Duration::from_millis(
                    next(&mut args)
                        .parse::<u64>()
                        .unwrap_or_else(|_| usage())
                        .max(1),
                )
            }
            _ => usage(),
        }
    }
    if o.matched {
        if explicit_batches && o.batches != MATCHED_BATCHES {
            usage();
        }
        o.batches = MATCHED_BATCHES;
    }
    if let Err(reason) = o.validate() {
        eprintln!("{reason}");
        usage();
    }
    o
}

impl Options {
    fn validate(&self) -> Result<(), &'static str> {
        if self.paired && !self.fresh {
            return Err("--paired requires --fresh");
        }
        if self.seconds == 0 || self.concurrency.iter().any(|&n| n == 0 || n > MAX_CALLERS) {
            return Err("invalid duration or concurrency");
        }
        Ok(())
    }
}

#[derive(Clone)]
enum Expected {
    One(Vec<u8>),
    Many(Vec<Vec<u8>>),
}
struct Op {
    args: Vec<Vec<u8>>,
    expected: Expected,
}
struct Fixture {
    get: Vec<Op>,
    eval: Vec<Op>,
    mget: Op,
}

fn body(key: &[u8]) -> Vec<u8> {
    let mut state = 0xcbf29ce484222325_u64;
    for &byte in key {
        state ^= u64::from(byte);
        state = state.wrapping_mul(0x100000001b3);
        state ^= state.rotate_right(17);
    }
    let mut out = vec![0; BODY];
    for (i, byte) in out.iter_mut().enumerate() {
        state = state.rotate_left(7)
            ^ u64::from(i as u32).wrapping_mul(0x9e3779b9)
            ^ u64::from(key[i % key.len()]);
        state = state.wrapping_mul(0x9e3779b97f4a7c15);
        *byte = (state >> 24) as u8;
    }
    out
}
fn get_op(key: Vec<u8>) -> Op {
    Op {
        args: vec![b"GET".to_vec(), key.clone()],
        expected: Expected::One(body(&key)),
    }
}
fn eval_op(sha: &[u8], n: usize) -> Op {
    let mut args = vec![
        b"EVALSHA".to_vec(),
        sha.to_vec(),
        EVAL_KEYS.to_string().into_bytes(),
    ];
    let mut expected = Vec::new();
    for slot in 0..EVAL_KEYS {
        let key = format!("race:eval:{n}:{slot}").into_bytes();
        expected.push(body(&key));
        args.push(key);
    }
    Op {
        args,
        expected: Expected::Many(expected),
    }
}
fn mget_op() -> Op {
    let mut args = vec![b"MGET".to_vec()];
    let mut expected = Vec::new();
    for n in 0..MGET_KEYS {
        let key = format!("race:mget:{n}").into_bytes();
        expected.push(body(&key));
        args.push(key);
    }
    Op {
        args,
        expected: Expected::Many(expected),
    }
}
impl Fixture {
    fn new(sha: &[u8]) -> Self {
        Self {
            get: (0..MAX_CALLERS)
                .map(|n| get_op(format!("race:get:{n}").into_bytes()))
                .collect(),
            eval: (0..MAX_CALLERS).map(|n| eval_op(sha, n)).collect(),
            mget: mget_op(),
        }
    }
    fn op(&self, workload: Workload, worker: usize) -> &Op {
        match workload {
            Workload::Get => &self.get[worker % self.get.len()],
            Workload::Evalsha => &self.eval[worker % self.eval.len()],
            Workload::Mget => &self.mget,
        }
    }
    fn keys(&self) -> Vec<Vec<u8>> {
        let mut keys = Vec::new();
        for op in self.get.iter().chain(self.eval.iter()) {
            match &op.expected {
                Expected::One(_) => keys.push(op.args[1].clone()),
                Expected::Many(_) => keys.extend(op.args[3..].iter().cloned()),
            }
        }
        keys.extend(self.mget.args[1..].iter().cloned());
        keys
    }
}

#[derive(Clone)]
enum Backend {
    Uplink(batch::BatchedConnection),
    Twin(Lane),
    Transport(Shared),
}
// The production batcher has fixed queue and dispatch limits. Match those
// independently of any changes to the two other clients' defaults.
const MATCHED_BATCHES: usize = 2;
fn twin_config(o: &Options) -> TwinConfig {
    let mut cfg = TwinConfig {
        max_batches: o.batches,
        timeout: DEFAULT_TIMEOUT,
        watchdog: DEFAULT_TIMEOUT,
        reply_bytes: 8 * 1024 * 1024,
        ..TwinConfig::default()
    };
    if o.matched {
        cfg.queue = 256;
        cfg.waiting_bytes = 4 * 1024 * 1024;
        cfg.batch_commands = 64;
        cfg.batch_bytes = 16 * 1024;
        cfg.max_batches = MATCHED_BATCHES;
    }
    cfg
}
fn transport_config(o: &Options) -> SharedConfig {
    if !o.matched {
        return SharedConfig::default();
    }
    let twin = twin_config(o);
    SharedConfig {
        batches: twin.max_batches,
        far_batches: twin.max_batches,
        queue_commands: twin.queue,
        queue_bytes: twin.waiting_bytes,
        batch_commands: twin.batch_commands,
        batch_bytes: twin.batch_bytes,
        silence: twin.watchdog,
        ..SharedConfig::default()
    }
}
async fn connect(kind: BackendKind, address: SocketAddr, o: &Options) -> Result<Backend, String> {
    let stream = TcpStream::connect(address)
        .await
        .map_err(|e| format!("{} connect: {e}", kind.label()))?;
    stream.set_nodelay(true).map_err(|e| e.to_string())?;
    attach(kind, stream, o).await
}

async fn attach(
    kind: BackendKind,
    stream: impl AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static,
    o: &Options,
) -> Result<Backend, String> {
    match kind {
        BackendKind::Uplink => {
            let info = redis::RedisConnectionInfo::default().set_skip_set_lib_name();
            let (connection, driver) = MultiplexedConnection::new_with_config(
                &info,
                stream,
                redis::AsyncConnectionConfig::default(),
            )
            .await
            .map_err(|e| e.to_string())?;
            drop(tokio::spawn(driver));
            Ok(Backend::Uplink(batch::BatchedConnection::new(connection)))
        }
        BackendKind::Twin => Ok(Backend::Twin(
            Session::with_config(stream, twin_config(o))
                .map_err(|e| e.to_string())?
                .into_lane()
                .map_err(|e| e.to_string())?,
        )),
        BackendKind::Transport => Ok(Backend::Transport(share_verified(
            stream,
            transport_config(o),
        ))),
    }
}

#[derive(Clone, Copy)]
enum Failure {
    Timeout,
    Other,
    Unknown,
    Server,
    Protocol,
}
fn redis_failure(e: &RedisError) -> Failure {
    if e.is_timeout() {
        Failure::Timeout
    } else if matches!(e.kind(), redis::ErrorKind::Server(_)) {
        Failure::Server
    } else if e.is_connection_dropped() {
        Failure::Unknown
    } else {
        Failure::Other
    }
}
fn twin_failure(e: &TwinError) -> Failure {
    match e {
        TwinError::NotDispatched => Failure::Other,
        TwinError::OutcomeUnknown => Failure::Unknown,
        TwinError::Server(_) => Failure::Server,
    }
}
fn transport_failure(e: &redis_transport::Error) -> Failure {
    if e.timed_out() {
        Failure::Timeout
    } else if e.server().is_some() {
        Failure::Server
    } else if e.sent() == Sent::Unknown {
        Failure::Unknown
    } else {
        Failure::Other
    }
}
fn redis_cmd(args: &[Vec<u8>]) -> redis::Cmd {
    let mut cmd = redis::cmd(std::str::from_utf8(&args[0]).unwrap());
    for arg in &args[1..] {
        cmd.arg(arg);
    }
    cmd
}
fn redis_ok(value: &redis::Value, expected: &Expected) -> bool {
    match (value, expected) {
        (redis::Value::BulkString(x), Expected::One(y)) => x == y,
        (redis::Value::Array(xs), Expected::Many(ys)) => {
            xs.len() == ys.len()
                && xs
                    .iter()
                    .zip(ys)
                    .all(|(x, y)| matches!(x,redis::Value::BulkString(v) if v==y))
        }
        _ => false,
    }
}
fn twin_ok(value: &TwinValue, expected: &Expected) -> bool {
    match (value, expected) {
        (TwinValue::Bulk(Some(x)), Expected::One(y)) => x == y,
        (TwinValue::Array(xs), Expected::Many(ys)) => {
            xs.len() == ys.len()
                && xs
                    .iter()
                    .zip(ys)
                    .all(|(x, y)| matches!(x,TwinValue::Bulk(Some(v)) if v==y))
        }
        _ => false,
    }
}
fn frame_ok(value: TwinFrame<'_>, expected: &Expected) -> bool {
    match (value, expected) {
        (TwinFrame::Bulk(Some(x)), Expected::One(y)) => x == y,
        (TwinFrame::Array(xs), Expected::Many(ys)) => {
            xs.len() == ys.len()
                && xs
                    .zip(ys)
                    .all(|(x, y)| matches!(x,TwinFrame::Bulk(Some(v)) if v==y))
        }
        _ => false,
    }
}

enum OwnedTransport {
    One(Vec<u8>),
    Many(Vec<Vec<u8>>),
    Other,
}
fn transport_owned(value: redis_transport::Value<'_>) -> OwnedTransport {
    match value {
        redis_transport::Value::Bulk(x) => OwnedTransport::One(x.to_vec()),
        redis_transport::Value::Array(xs) => {
            let mut values = Vec::with_capacity(xs.len());
            for value in xs {
                match value {
                    redis_transport::Value::Bulk(x) => values.push(x.to_vec()),
                    _ => return OwnedTransport::Other,
                }
            }
            OwnedTransport::Many(values)
        }
        _ => OwnedTransport::Other,
    }
}
fn transport_owned_ok(value: &OwnedTransport, expected: &Expected) -> bool {
    match (value, expected) {
        (OwnedTransport::One(value), Expected::One(expected)) => {
            value.as_slice() == expected.as_slice()
        }
        (OwnedTransport::Many(values), Expected::Many(expected)) => {
            values.len() == expected.len()
                && values
                    .iter()
                    .zip(expected)
                    .all(|(value, expected)| value.as_slice() == expected.as_slice())
        }
        (OwnedTransport::Other, _)
        | (OwnedTransport::One(_), Expected::Many(_))
        | (OwnedTransport::Many(_), Expected::One(_)) => false,
    }
}

async fn execute(
    client: &Backend,
    op: &Op,
    deadline: Instant,
    mode: ReplyMode,
) -> Result<(), Failure> {
    match client {
        Backend::Uplink(base) => {
            let mut c = base.clone();
            c.send_before(deadline);
            let cmd = redis_cmd(&op.args);
            let value = timeout_at(deadline, cmd.query_async::<redis::Value>(&mut c))
                .await
                .map_err(|_| Failure::Timeout)?
                .map_err(|e| redis_failure(&e))?;
            if redis_ok(black_box(&value), &op.expected) {
                Ok(())
            } else {
                Err(Failure::Protocol)
            }
        }
        Backend::Twin(lane) => {
            if mode == ReplyMode::View {
                let response = timeout_at(deadline, lane.query_view_before(&op.args, deadline))
                    .await
                    .map_err(|_| Failure::Timeout)?
                    .map_err(|e| twin_failure(&e))?;
                if frame_ok(*black_box(&response.view()), &op.expected) {
                    Ok(())
                } else {
                    Err(Failure::Protocol)
                }
            } else {
                let value = timeout_at(deadline, lane.query_args_before(&op.args, deadline))
                    .await
                    .map_err(|_| Failure::Timeout)?
                    .map_err(|e| twin_failure(&e))?;
                if twin_ok(black_box(&value), &op.expected) {
                    Ok(())
                } else {
                    Err(Failure::Protocol)
                }
            }
        }
        Backend::Transport(shared) => {
            let name = std::str::from_utf8(&op.args[0]).unwrap();
            let request = Request::new(name).args(&op.args[1..]);
            let reply = timeout_at(deadline, shared.run(request, deadline))
                .await
                .map_err(|_| Failure::Timeout)?
                .map_err(|e| transport_failure(&e))?;
            let value = reply.value();
            let valid = if mode == ReplyMode::Owned {
                // The adapter must be able to return the whole owned value
                // after releasing its borrowed reply. Make that boundary
                // visible before validating, as in the other adapters.
                let owned = transport_owned(value);
                drop(reply);
                transport_owned_ok(black_box(&owned), &op.expected)
            } else {
                match *black_box(&value) {
                    redis_transport::Value::Bulk(x) => {
                        matches!(&op.expected, Expected::One(y) if x == y)
                    }
                    redis_transport::Value::Array(xs) => matches!(
                        &op.expected,
                        Expected::Many(ys) if xs.len() == ys.len()
                            && xs.zip(ys).all(|(x, y)| matches!(x, redis_transport::Value::Bulk(v) if v == y))
                    ),
                    _ => false,
                }
            };
            if valid {
                Ok(())
            } else {
                Err(Failure::Protocol)
            }
        }
    }
}

// timeout_at may finish its inner future on the same poll the timer expires.
// Compare at the point that includes validation, independently of whether a
// driver reports "timeout", "not sent" or "outcome unknown".
fn on_time(
    result: Result<(), Failure>,
    elapsed: Duration,
    budget: Duration,
) -> Result<(), Failure> {
    if result.is_ok() && elapsed >= budget {
        Err(Failure::Timeout)
    } else {
        result
    }
}

struct Stats {
    commands: u64,
    ok: u64,
    errors: u64,
    timeouts: u64,
    recovered: u64,
    late_ok: u64,
    latencies: Vec<u64>,
    first_error: Option<&'static str>,
}
impl Failure {
    fn label(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Other => "other",
            Self::Unknown => "unknown",
            Self::Server => "server",
            Self::Protocol => "protocol",
        }
    }
}
#[derive(Clone)]
struct WorkerContext {
    client: Backend,
    fixture: Arc<Fixture>,
    workload: Workload,
    mode: ReplyMode,
    ready: Arc<Barrier>,
    start: watch::Receiver<Instant>,
    timeout: Duration,
}
async fn worker(id: usize, context: WorkerContext) -> (Stats, Instant) {
    let WorkerContext {
        client,
        fixture,
        workload,
        mode,
        ready,
        mut start,
        timeout,
    } = context;
    let mut s = Stats {
        commands: 0,
        ok: 0,
        errors: 0,
        timeouts: 0,
        recovered: 0,
        late_ok: 0,
        latencies: Vec::new(),
        first_error: None,
    };
    let mut failed = false;
    ready.wait().await;
    let _ = start.changed().await;
    let until = *start.borrow();
    while Instant::now() < until {
        let op = fixture.op(workload, id);
        let start = Instant::now();
        let result = execute(&client, op, start + timeout, mode).await;
        let elapsed = start.elapsed();
        s.latencies
            .push(elapsed.as_nanos().min(u64::MAX as u128) as u64);
        s.commands += 1;
        match on_time(result, elapsed, timeout) {
            Ok(()) => {
                s.ok += 1;
                if failed {
                    s.recovered += 1;
                }
                failed = false
            }
            Err(error) => {
                s.errors += 1;
                s.timeouts += u64::from(elapsed >= timeout || matches!(error, Failure::Timeout));
                s.late_ok += u64::from(result.is_ok());
                s.first_error.get_or_insert(error.label());
                failed = true;
                // A closed connection can reject immediately. Give other
                // callers and the connection driver a chance to run.
                tokio::task::yield_now().await;
            }
        }
    }
    (s, Instant::now())
}
struct Aggregate {
    commands: u64,
    ok: u64,
    errors: u64,
    timeouts: u64,
    recovered: u64,
    late_ok: u64,
    elapsed: Duration,
    latencies: Vec<u64>,
    worker_failures: u64,
    min_caller_ok: u64,
    max_caller_ok: u64,
    first_error: Option<&'static str>,
}
impl Aggregate {
    fn failed(&self) -> bool {
        self.errors != 0 || self.worker_failures != 0 || self.ok == 0
    }
    fn diagnostic(&self) -> String {
        format!(
            "{} errors ({} timeouts), {} inactive or failed workers, first error {}",
            self.errors,
            self.timeouts,
            self.worker_failures,
            self.first_error.unwrap_or("none")
        )
    }
}
struct LoadSpec {
    client: Backend,
    fixture: Arc<Fixture>,
    workload: Workload,
    mode: ReplyMode,
    callers: usize,
    duration: Duration,
    timeout: Duration,
}
async fn load(spec: LoadSpec) -> Aggregate {
    let LoadSpec {
        client,
        fixture,
        workload,
        mode,
        callers,
        duration,
        timeout,
    } = spec;
    let start = Instant::now();
    let ready = Arc::new(Barrier::new(callers + 1));
    let (start_tx, start_rx) = watch::channel(start);
    let mut tasks = JoinSet::new();
    let mut samples = Vec::with_capacity(callers);
    for id in 0..callers {
        tasks.spawn(worker(
            id,
            WorkerContext {
                client: client.clone(),
                fixture: Arc::clone(&fixture),
                workload,
                mode,
                ready: Arc::clone(&ready),
                start: start_rx.clone(),
                timeout,
            },
        ));
    }
    ready.wait().await;
    let start = Instant::now();
    let until = start + duration;
    let _ = start_tx.send(until);
    let mut a = Aggregate {
        commands: 0,
        ok: 0,
        errors: 0,
        timeouts: 0,
        recovered: 0,
        late_ok: 0,
        elapsed: Duration::ZERO,
        latencies: Vec::new(),
        worker_failures: 0,
        min_caller_ok: 0,
        max_caller_ok: 0,
        first_error: None,
    };
    // Time through the final in-flight operation. Merge latency vectors only
    // after every caller ends so the cost of a larger sample stays outside.
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok((s, end)) => {
                a.elapsed = a.elapsed.max(end.duration_since(start));
                a.worker_failures += u64::from(s.commands == 0);
                samples.push(s);
            }
            Err(_) => a.worker_failures += 1,
        }
    }
    if a.worker_failures == 0 {
        a.min_caller_ok = samples.iter().map(|s| s.ok).min().unwrap_or(0);
    }
    a.max_caller_ok = samples.iter().map(|s| s.ok).max().unwrap_or(0);
    a.latencies
        .reserve(samples.iter().map(|s| s.latencies.len()).sum());
    for s in samples {
        a.commands += s.commands;
        a.ok += s.ok;
        a.errors += s.errors;
        a.timeouts += s.timeouts;
        a.recovered += s.recovered;
        a.late_ok += s.late_ok;
        a.first_error = a.first_error.or(s.first_error);
        a.latencies.extend(s.latencies);
    }
    a
}
fn percentile(xs: &[u64], per_mille: usize) -> u64 {
    if xs.is_empty() {
        0
    } else {
        xs[(xs.len() * per_mille)
            .div_ceil(1000)
            .saturating_sub(1)
            .min(xs.len() - 1)]
    }
}
struct OutputSpec {
    kind: BackendKind,
    real: bool,
    delay: u64,
    workload: Workload,
    mode: ReplyMode,
    callers: usize,
    round: usize,
    twin_batches: usize,
}
fn output(spec: OutputSpec, a: Aggregate, options: &Options) {
    let OutputSpec {
        kind,
        real,
        delay,
        workload,
        mode,
        callers,
        round,
        twin_batches,
    } = spec;
    let commands = a.commands;
    let ok = a.ok;
    let errors = a.errors;
    let timeouts = a.timeouts;
    let recovered = a.recovered;
    let elapsed = a.elapsed;
    let mut xs = a.latencies;
    xs.sort_unstable();
    let secs = elapsed.as_secs_f64().max(f64::MIN_POSITIVE);
    println!(
        "race,{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{:.3},{:.3},{},{},{},{},{},{},{},{}",
        kind.label(),
        if real { "real" } else { "synthetic" },
        delay,
        workload.label(),
        mode.label(),
        callers,
        round,
        twin_batches,
        elapsed.as_millis(),
        commands,
        ok,
        errors,
        timeouts,
        recovered,
        percentile(&xs, 500),
        percentile(&xs, 950),
        percentile(&xs, 990),
        percentile(&xs, 999),
        xs.last().copied().unwrap_or(0),
        commands as f64 / secs,
        ok as f64 / secs,
        a.worker_failures,
        a.min_caller_ok,
        a.max_caller_ok,
        a.late_ok,
        options.matched,
        options.fresh,
        options.warmup.as_millis(),
        options.timeout.as_millis(),
    );
}

struct Pending {
    due: Instant,
    reply: Vec<u8>,
}
fn crlf(input: &[u8], from: usize) -> Option<usize> {
    input[from..]
        .windows(2)
        .position(|x| x == b"\r\n")
        .map(|x| from + x)
}
fn number(input: &[u8]) -> Result<usize, String> {
    std::str::from_utf8(input)
        .map_err(|_| "bad decimal".to_owned())?
        .parse()
        .map_err(|_| "bad length".into())
}
fn command(input: &mut BytesMut) -> Result<Option<Vec<Vec<u8>>>, String> {
    if input.is_empty() {
        return Ok(None);
    }
    if input[0] != b'*' {
        return Err("not array".into());
    }
    let Some(end) = crlf(input, 1) else {
        return Ok(None);
    };
    let count = number(&input[1..end])?;
    if count == 0 || count > 1024 {
        return Err("bad count".into());
    }
    let mut at = end + 2;
    let mut words = Vec::with_capacity(count);
    for _ in 0..count {
        if at >= input.len() {
            return Ok(None);
        }
        if input[at] != b'$' {
            return Err("not bulk".into());
        }
        let Some(le) = crlf(input, at + 1) else {
            return Ok(None);
        };
        let len = number(&input[at + 1..le])?;
        let start = le + 2;
        let finish = start.saturating_add(len);
        if finish + 2 > input.len() {
            return Ok(None);
        }
        if &input[finish..finish + 2] != b"\r\n" {
            return Err("bulk CRLF".into());
        }
        words.push(input[start..finish].to_vec());
        at = finish + 2
    }
    input.advance(at);
    Ok(Some(words))
}
fn bulk(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(format!("${}\r\n", value.len()).as_bytes());
    out.extend_from_slice(value);
    out.extend_from_slice(b"\r\n")
}
fn array(out: &mut Vec<u8>, values: impl IntoIterator<Item = Vec<u8>>) {
    let values: Vec<_> = values.into_iter().collect();
    out.extend_from_slice(format!("*{}\r\n", values.len()).as_bytes());
    for value in values {
        bulk(out, &value)
    }
}
fn synthetic_reply(words: &[Vec<u8>]) -> Result<Vec<u8>, String> {
    match words.first().map(Vec::as_slice) {
        Some(b"GET") if words.len() == 2 => {
            let mut r = Vec::new();
            bulk(&mut r, &body(&words[1]));
            Ok(r)
        }
        Some(b"EVALSHA") if words.len() == 6 && words[2] == b"3" => {
            let mut r = Vec::new();
            array(&mut r, words[3..].iter().map(|x| body(x)));
            Ok(r)
        }
        Some(b"MGET") if words.len() > 1 => {
            let mut r = Vec::new();
            array(&mut r, words[1..].iter().map(|x| body(x)));
            Ok(r)
        }
        Some(b"PING") => Ok(b"+PONG\r\n".to_vec()),
        Some(b"SET") => Ok(b"+OK\r\n".to_vec()),
        _ => Err("unsupported command".into()),
    }
}
async fn parser<R: AsyncRead + Unpin + Send + 'static>(
    mut reader: R,
    delay: Duration,
    sender: mpsc::Sender<Pending>,
) -> io::Result<()> {
    let mut input = BytesMut::with_capacity(64 * 1024);
    let mut buf = [0; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        input.extend_from_slice(&buf[..n]);
        while let Some(words) =
            command(&mut input).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
        {
            let reply = synthetic_reply(&words)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            sender
                .send(Pending {
                    due: Instant::now() + delay,
                    reply,
                })
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "writer"))?
        }
    }
}
async fn serve(stream: TcpStream, delay: Duration) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let (reader, mut writer) = stream.into_split();
    let (sender, mut receiver) = mpsc::channel(1024);
    let parse = tokio::spawn(parser(reader, delay, sender));
    let mut pending: VecDeque<Pending> = VecDeque::new();
    let mut done = false;
    loop {
        if done && pending.is_empty() {
            break;
        }
        tokio::select! {
            item = receiver.recv(), if !done => match item {
                Some(item) => pending.push_back(item),
                None => done = true,
            },
            _ = async {
                if let Some(front) = pending.front()
                    && front.due > Instant::now()
                {
                    sleep_until(front.due).await;
                }
            }, if !pending.is_empty() => {
                let now = Instant::now();
                let mut batch = Vec::new();
                while pending.front().is_some_and(|item| item.due <= now) {
                    let item = pending.pop_front().expect("pending front exists");
                    batch.extend_from_slice(&item.reply);
                }
                writer.write_all(&batch).await?;
            },
            else => done = true,
        }
    }
    parse.await.map_err(|e| io::Error::other(e.to_string()))??;
    writer.shutdown().await
}
async fn listener(
    delay: u64,
) -> Result<(SocketAddr, tokio::task::JoinHandle<Result<(), String>>), String> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| e.to_string())?;
    let address = listener.local_addr().map_err(|e| e.to_string())?;
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.map_err(|e| e.to_string())?;
        serve(stream, Duration::from_millis(delay))
            .await
            .map_err(|e| e.to_string())
    });
    Ok((address, task))
}

async fn finish_server(
    mut server: tokio::task::JoinHandle<Result<(), String>>,
) -> Result<(), String> {
    match timeout(Duration::from_secs(5), &mut server).await {
        Ok(result) => {
            result.map_err(|e| e.to_string())??;
        }
        Err(_) => {
            server.abort();
            let _ = server.await;
            return Err("synthetic server did not shut down".into());
        }
    }
    Ok(())
}

fn real_address() -> Result<SocketAddr, String> {
    let raw = env::var("REDIS_TWIN_TEST_ADDRESS")
        .map_err(|_| "--real requires explicit REDIS_TWIN_TEST_ADDRESS=LOOPBACK:PORT".to_owned())?;
    let address = raw
        .parse::<SocketAddr>()
        .map_err(|e| format!("REDIS_TWIN_TEST_ADDRESS: {e}"))?;
    if !address.ip().is_loopback() {
        return Err("REDIS_TWIN_TEST_ADDRESS must be loopback".into());
    }
    Ok(address)
}

async fn real_fixture(address: SocketAddr, seed: &Fixture) -> Result<Fixture, String> {
    let url = format!("redis://{address}/");
    let client = redis::Client::open(url).map_err(|e| e.to_string())?;
    let mut c = client
        .get_multiplexed_async_connection()
        .await
        .map_err(|e| e.to_string())?;
    // Seed outside timing in bounded groups. A separate round trip for
    // each key can take minutes when the fixture models a delayed link.
    let mut seen = HashSet::new();
    let mut commands = redis::pipe();
    for key in seed.keys() {
        if seen.insert(key.clone()) {
            commands.cmd("SET").arg(&key).arg(body(&key)).ignore();
        }
        if commands.len() == 128 {
            let _: () = commands
                .query_async(&mut c)
                .await
                .map_err(|e| e.to_string())?;
            commands.clear();
        }
    }
    if !commands.is_empty() {
        let _: () = commands
            .query_async(&mut c)
            .await
            .map_err(|e| e.to_string())?;
    }
    let sha: String = redis::cmd("SCRIPT")
        .arg("LOAD")
        .arg(SCRIPT)
        .query_async(&mut c)
        .await
        .map_err(|e| e.to_string())?;
    Ok(Fixture::new(sha.as_bytes()))
}
fn modes(kind: BackendKind, include_owned: bool) -> Vec<ReplyMode> {
    match kind {
        BackendKind::Uplink => vec![ReplyMode::Owned],
        BackendKind::Twin | BackendKind::Transport => {
            if include_owned {
                vec![ReplyMode::View, ReplyMode::Owned]
            } else {
                vec![ReplyMode::View]
            }
        }
    }
}
fn twin_batches(kind: BackendKind, configured: usize) -> usize {
    if kind == BackendKind::Twin {
        configured
    } else {
        0
    }
}
fn ordered_kinds(kinds: &[BackendKind], round: usize) -> Vec<BackendKind> {
    let mut ordered = kinds.to_vec();
    let len = ordered.len();
    if len > 0 {
        ordered.rotate_left(round % len);
        // For three backends the first three rounds balance position.
        // Six rounds cover all six orderings, including the reverse ones.
        if (round / len) % 2 == 1 {
            ordered.reverse();
        }
    }
    ordered
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Cell {
    workload: Workload,
    mode: ReplyMode,
    callers: usize,
}

fn cells(o: &Options, kind: BackendKind, round: usize) -> Vec<Cell> {
    let mut cells = Vec::new();
    let mut widths = o.concurrency.clone();
    widths.rotate_left((round / 2) % o.concurrency.len());
    for mode in modes(kind, o.owned) {
        for &workload in &o.workloads {
            for &callers in &widths {
                cells.push(Cell {
                    workload,
                    mode,
                    callers,
                });
            }
        }
    }
    // Mirror every pair, including reply mode and workload order.
    if round % 2 == 1 {
        cells.reverse();
    }
    cells
}

#[derive(Debug, Eq, PartialEq)]
struct Pass {
    kind: BackendKind,
    order: Vec<Cell>,
}

// The ordinary schedule keeps its backend-major connection lifetimes.
// Paired passes are singletons so each eligible client runs the same cell
// back-to-back, with the entire warmup and fresh client still per sample.
fn schedule(o: &Options, kinds: &[BackendKind], round: usize) -> Vec<Pass> {
    if !o.paired {
        return ordered_kinds(kinds, round)
            .into_iter()
            .map(|kind| Pass {
                kind,
                order: cells(o, kind, round),
            })
            .collect();
    }

    let mut plan = Vec::new();
    let pair = round / 2;
    let widths = o.concurrency.len();
    for mode in [ReplyMode::View, ReplyMode::Owned] {
        let eligible: Vec<_> = kinds
            .iter()
            .copied()
            .filter(|&kind| modes(kind, o.owned).contains(&mode))
            .collect();
        if eligible.is_empty() {
            continue;
        }
        for (work, &workload) in o.workloads.iter().enumerate() {
            for offset in 0..widths {
                // Rotate widths as usual. Rotate clients by the original
                // width index, so changing the starting width cannot cancel
                // the rotation for a particular workload and caller count.
                let index = (offset + pair % widths) % widths;
                let cell = Cell {
                    workload,
                    mode,
                    callers: o.concurrency[index],
                };
                let first = paired_start(eligible.len(), work, widths, index, pair);
                for &kind in eligible[first..].iter().chain(&eligible[..first]) {
                    plan.push(Pass {
                        kind,
                        order: vec![cell],
                    });
                }
            }
        }
    }
    // Pairwise reversal also reverses each group of clients. Three rotations
    // and their reverses cover every three-client permutation in six rounds.
    if reverse_paired_round(round) {
        plan.reverse();
    }
    plan
}

#[derive(Clone, Copy)]
enum Endpoint {
    Real(SocketAddr),
    Synthetic(u64),
}

async fn pass(
    o: &Options,
    Pass { kind, order }: Pass,
    endpoint: Endpoint,
    round: usize,
    fixture: Arc<Fixture>,
) -> Result<(), String> {
    let mut failures = Vec::new();
    let group_size = if o.fresh { 1 } else { order.len() };
    for group in order.chunks(group_size) {
        let (address, server, delay) = match endpoint {
            Endpoint::Real(address) => (address, None, 0),
            Endpoint::Synthetic(delay) => {
                let (address, server) = listener(delay).await?;
                (address, Some(server), delay)
            }
        };
        let client = match connect(kind, address, o).await {
            Ok(client) => client,
            Err(error) => {
                if let Some(server) = server {
                    server.abort();
                    let _ = server.await;
                }
                failures.push(format!("{} connect: {error}", kind.label()));
                break;
            }
        };
        for &cell in group {
            let spec = |duration| LoadSpec {
                client: client.clone(),
                fixture: Arc::clone(&fixture),
                workload: cell.workload,
                mode: cell.mode,
                callers: cell.callers,
                duration,
                timeout: o.timeout,
            };
            if !o.warmup.is_zero() {
                let warm = load(spec(o.warmup)).await;
                if warm.failed() {
                    failures.push(format!(
                        "{} {cell:?} warmup: {}",
                        kind.label(),
                        warm.diagnostic()
                    ));
                    continue;
                }
            }
            let aggregate = load(spec(Duration::from_secs(o.seconds))).await;
            if aggregate.failed() {
                failures.push(format!(
                    "{} {cell:?}: {}",
                    kind.label(),
                    aggregate.diagnostic()
                ));
            }
            output(
                OutputSpec {
                    kind,
                    real: matches!(endpoint, Endpoint::Real(_)),
                    delay,
                    workload: cell.workload,
                    mode: cell.mode,
                    callers: cell.callers,
                    round,
                    twin_batches: twin_batches(kind, o.batches),
                },
                aggregate,
                o,
            );
        }
        drop(client);
        if let Some(server) = server
            && let Err(error) = finish_server(server).await
        {
            failures.push(format!("{} synthetic peer: {error}", kind.label()));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), String> {
    let o = options();
    let twin = twin_config(&o);
    let transport = transport_config(&o);
    eprintln!(
        "fresh={} matched={} warmup_ms={} timeout_ms={} twin_queue={} twin_max_batches={} transport_queue={} transport_batches={} transport_far_batches={} workers=2{}",
        o.fresh,
        o.matched,
        o.warmup.as_millis(),
        o.timeout.as_millis(),
        twin.queue,
        twin.max_batches,
        transport.queue_commands,
        transport.batches,
        transport.far_batches,
        if o.paired {
            " paired=true order=adjacent"
        } else {
            ""
        },
    );
    println!(
        "race,backend,environment,delay_ms,workload,reply_mode,concurrency,round,twin_max_batches,duration_ms,commands,ok,errors,timeouts,recovered,p50_ns,p95_ns,p99_ns,p999_ns,max_ns,ops_s,goodput_s,worker_failures,min_caller_ok,max_caller_ok,late_ok,matched,fresh,warmup_ms,timeout_ms"
    );
    eprintln!("materialize=opaque release_transport_before_owned_validation=true");
    let kinds = match o.backend {
        Some(k) => vec![k],
        None => vec![
            BackendKind::Uplink,
            BackendKind::Twin,
            BackendKind::Transport,
        ],
    };
    let mut failures = Vec::new();
    if o.real {
        match real_address() {
            Err(error) => failures.push(error),
            Ok(address) => {
                let seed = Fixture::new(SYNTHETIC_SHA);
                match real_fixture(address, &seed).await {
                    Err(error) => failures.push(format!("real setup: {error}")),
                    Ok(fixture) => {
                        let fixture = Arc::new(fixture);
                        for round in 0..o.rounds {
                            for group in schedule(&o, &kinds, round) {
                                if let Err(error) = pass(
                                    &o,
                                    group,
                                    Endpoint::Real(address),
                                    round,
                                    Arc::clone(&fixture),
                                )
                                .await
                                {
                                    failures.push(format!("round {round}: {error}"));
                                }
                            }
                        }
                    }
                }
            }
        }
    } else {
        let fixture = Arc::new(Fixture::new(SYNTHETIC_SHA));
        for round in 0..o.rounds {
            let mut delays = o.delays.clone();
            if round % 2 == 1 {
                delays.reverse();
            }
            for delay in delays {
                for group in schedule(&o, &kinds, round) {
                    if let Err(error) = pass(
                        &o,
                        group,
                        Endpoint::Synthetic(delay),
                        round,
                        Arc::clone(&fixture),
                    )
                    .await
                    {
                        failures.push(format!("round {round} delay {delay}: {error}"));
                    }
                }
            }
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(format!("race failures: {}", failures.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [BackendKind; 3] = [
        BackendKind::Uplink,
        BackendKind::Twin,
        BackendKind::Transport,
    ];

    #[test]
    fn paired_needs_fresh_and_default_order_is_unchanged() {
        let mut o = Options::default();
        assert!(!o.paired);
        for fresh in [false, true] {
            o.fresh = fresh;
            assert!(o.validate().is_ok());
            for round in 0..6 {
                let plan = schedule(&o, &ALL, round);
                assert_eq!(plan.len(), ALL.len());
                for (pass, kind) in plan.iter().zip(ordered_kinds(&ALL, round)) {
                    assert_eq!(pass.kind, kind);
                    assert_eq!(pass.order, cells(&o, kind, round));
                }
            }
        }
        o.paired = true;
        assert!(o.validate().is_ok());
        o.fresh = false;
        assert_eq!(o.validate(), Err("--paired requires --fresh"));
    }

    #[test]
    fn paired_preserves_each_clients_exact_cells_and_mirrors_rounds() {
        // Include repeated and non-sorted widths so a set comparison cannot
        // accidentally conceal a dropped or reordered sample.
        for owned in [false, true] {
            let o = Options {
                paired: true,
                fresh: true,
                owned,
                concurrency: vec![64, 1, 8, 8],
                ..Options::default()
            };
            for kinds in [&ALL[..], &ALL[..1], &ALL[1..2], &ALL[2..]] {
                for pair in 0..3 {
                    let forward = schedule(&o, kinds, pair * 2);
                    let mut back = schedule(&o, kinds, pair * 2 + 1);
                    back.reverse();
                    assert_eq!(forward, back);
                    assert!(
                        forward
                            .iter()
                            .all(|p| p.order.len() == 1 && kinds.contains(&p.kind))
                    );
                    for &kind in kinds {
                        let actual: Vec<_> = forward
                            .iter()
                            .filter(|pass| pass.kind == kind)
                            .map(|pass| pass.order[0])
                            .collect();
                        assert_eq!(actual, cells(&o, kind, pair * 2));
                    }
                }
            }
        }
    }

    #[test]
    fn paired_groups_are_adjacent_and_counterbalanced_per_cell() {
        let o = Options {
            paired: true,
            fresh: true,
            owned: true,
            ..Options::default()
        };
        let rounds: Vec<_> = (0..6).map(|r| schedule(&o, &ALL, r)).collect();
        for cell in cells(&o, BackendKind::Twin, 0) {
            let mut orders = Vec::new();
            for plan in &rounds {
                let indices: Vec<_> = plan
                    .iter()
                    .enumerate()
                    .filter(|(_, pass)| pass.order == [cell])
                    .map(|(i, _)| i)
                    .collect();
                assert_eq!(
                    indices.len(),
                    if cell.mode == ReplyMode::Owned { 3 } else { 2 }
                );
                assert!(indices.windows(2).all(|w| w[1] == w[0] + 1));
                let order: Vec<_> = indices.iter().map(|&i| plan[i].kind).collect();
                if cell.mode == ReplyMode::Owned {
                    assert!(ALL.iter().all(|kind| order.contains(kind)));
                    assert!(!orders.contains(&order));
                } else {
                    assert!(
                        order.contains(&BackendKind::Twin)
                            && order.contains(&BackendKind::Transport)
                    );
                }
                orders.push(order);
            }
            if cell.mode == ReplyMode::View {
                assert_eq!(
                    orders.iter().filter(|o| o[0] == BackendKind::Twin).count(),
                    3
                );
            }
        }
    }

    #[test]
    fn ready_after_deadline_does_not_count_as_goodput() {
        let budget = Duration::from_millis(10);
        assert!(on_time(Ok(()), Duration::ZERO, budget).is_ok());
        assert!(matches!(
            on_time(Ok(()), budget, budget),
            Err(Failure::Timeout)
        ));
        assert!(matches!(
            on_time(Ok(()), budget * 2, budget),
            Err(Failure::Timeout)
        ));
        // Late driver failures still retain their cause in diagnostics.
        for cause in [
            Failure::Unknown,
            Failure::Server,
            Failure::Protocol,
            Failure::Other,
        ] {
            assert!(
                matches!(on_time(Err(cause), budget, budget), Err(e) if e.label() == cause.label())
            );
        }
    }

    #[test]
    fn matched_freezes_both_windows_and_defaults_stay_distinct() {
        let defaults = Options::default();
        assert_eq!(
            twin_config(&defaults).max_batches,
            TwinConfig::default().max_batches
        );
        assert_eq!(transport_config(&defaults), SharedConfig::default());
        let matched = Options {
            matched: true,
            ..defaults
        };
        let a = twin_config(&matched);
        let b = transport_config(&matched);
        assert_eq!(
            (a.queue, a.batch_commands, a.batch_bytes, a.max_batches),
            (256, 64, 16384, 2)
        );
        assert_eq!(
            (b.queue_commands, b.batch_commands, b.batch_bytes, b.batches),
            (256, 64, 16384, 2)
        );
        assert_eq!(b.far_batches, b.batches);
        assert_eq!(b.queue_bytes, a.waiting_bytes);
    }

    #[test]
    fn six_rounds_cover_every_backend_order() {
        let kinds = [
            BackendKind::Uplink,
            BackendKind::Twin,
            BackendKind::Transport,
        ];
        let mut seen = Vec::new();
        for round in 0..6 {
            let order = ordered_kinds(&kinds, round);
            assert!(kinds.iter().all(|k| order.contains(k)));
            assert!(!seen.contains(&order));
            seen.push(order);
        }
    }

    #[test]
    fn mirrored_pairs_cover_each_mode_workload_and_width_once() {
        let options = Options {
            owned: true,
            concurrency: vec![1, 8, 64],
            ..Options::default()
        };
        for kind in [
            BackendKind::Uplink,
            BackendKind::Twin,
            BackendKind::Transport,
        ] {
            for pair in 0..3 {
                let forward = cells(&options, kind, 2 * pair);
                let mut reverse = cells(&options, kind, 2 * pair + 1);
                reverse.reverse();
                assert_eq!(forward, reverse);
                assert_eq!(forward[0].callers, options.concurrency[pair]);
                assert_eq!(
                    forward.len(),
                    if kind == BackendKind::Uplink { 9 } else { 18 }
                );
                for (index, entry) in forward.iter().enumerate() {
                    assert!(!forward[..index].contains(entry));
                    if kind == BackendKind::Uplink {
                        assert_eq!(entry.mode, ReplyMode::Owned);
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn all_adapters_check_identical_commands_and_the_last_payload_byte() {
        let options = Options::default();
        let ops = [
            get_op(b"test:bytes".to_vec()),
            eval_op(SYNTHETIC_SHA, 1),
            mget_op(),
        ];
        for kind in [
            BackendKind::Uplink,
            BackendKind::Twin,
            BackendKind::Transport,
        ] {
            for mode in modes(kind, true) {
                let (io, mut peer) = tokio::io::duplex(64 * 1024);
                let client = timeout(DEFAULT_TIMEOUT, attach(kind, io, &options))
                    .await
                    .expect("stalled setup")
                    .expect("client setup");
                let mut input = BytesMut::with_capacity(4096);
                for op in &ops {
                    for corrupt in [false, true] {
                        let answer = async {
                            let words = loop {
                                if let Some(words) = command(&mut input).unwrap() {
                                    break words;
                                }
                                assert_ne!(peer.read_buf(&mut input).await.unwrap(), 0);
                            };
                            assert_eq!(words, op.args);
                            let mut bytes = synthetic_reply(&words).unwrap();
                            if corrupt {
                                let last_payload_byte = bytes.len() - 3;
                                bytes[last_payload_byte] ^= 1;
                            }
                            peer.write_all(&bytes).await.unwrap();
                        };
                        let result = timeout(DEFAULT_TIMEOUT, async {
                            tokio::join!(
                                execute(&client, op, Instant::now() + DEFAULT_TIMEOUT, mode),
                                answer
                            )
                        })
                        .await
                        .expect("stalled request")
                        .0;
                        if corrupt {
                            assert!(matches!(result, Err(Failure::Protocol)));
                        } else {
                            assert!(result.is_ok(), "{kind:?} {mode:?} {:?}", op.args[0]);
                        }
                    }
                }
            }
        }
    }
}
