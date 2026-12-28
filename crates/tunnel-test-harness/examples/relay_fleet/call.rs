//! Requests at a fixed rate to many exits or a few, each checked whole.
//!
//! A request's time counts from when it was due, so a relay that falls
//! behind shows it.

use std::{
    collections::{BTreeMap, VecDeque},
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use serde_json::json;
use tokio::{
    io::AsyncWriteExt,
    net::{TcpSocket, TcpStream},
    sync::mpsc,
    time::Instant,
};
use tokio_util::task::AbortOnDropHandle;
use tunnel_http_forward::proxy::{EXIT_NODE_ID, SERVICE_ID};
use uuid::Uuid;

use crate::{
    Arguments, DOMAIN, Exit, Failure, Fleet, Kind, TENANT,
    exits::{Counts, States, now_ns},
};

const TIMEOUT: Duration = Duration::from_secs(30);
/// Callers come from this many addresses, as people do, when the relay is on
/// this computer. Otherwise `--sources` names the addresses they have.
const NETWORKS: u8 = 32;
/// Callers in a process of exits, each with a connection of its own.
const ASKERS: usize = 48;
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const RETRY_PAUSE: Duration = Duration::from_millis(250);
/// Requests that share one HTTP/2 connection.
const PER_CONNECTION: usize = 32;

enum Target {
    /// An exit and its service, through the relay's own listener.
    Own(Uuid, Uuid),
    /// A public name.
    Public(String),
}

struct Load {
    fleet: Fleet,
    sources: Vec<Ipv4Addr>,
    targets: Vec<Target>,
    up: Bytes,
    down: usize,
    probe: bool,
    rate: f64,
    total: u64,
    next: AtomicU64,
    started: Instant,
    http1: Arc<rustls::ClientConfig>,
    http2: Arc<rustls::ClientConfig>,
}

#[derive(Default)]
struct Results {
    /// The first call of this run to an exit, and those after it.
    micros: [Vec<u32>; 2],
    failures: BTreeMap<String, u64>,
    /// Answers in each second.
    seconds: BTreeMap<u64, u64>,
}

type Secured = TokioIo<tokio_rustls::client::TlsStream<TcpStream>>;
type Http2Caller = (
    http2::SendRequest<Full<Bytes>>,
    tokio::task::JoinHandle<Result<(), hyper::Error>>,
);

async fn dial(
    load: &Load,
    tls: &Arc<rustls::ClientConfig>,
    name: String,
    port: u16,
    from: usize,
) -> Result<Secured, Failure> {
    let socket = TcpSocket::new_v4()?;
    if !load.sources.is_empty() {
        let source = load.sources[from % load.sources.len()];
        socket.bind(SocketAddr::from((source, 0)))?;
    }
    let socket = socket
        .connect(SocketAddr::from((load.fleet.host, port)))
        .await?;
    socket.set_nodelay(true)?;
    let name = ServerName::try_from(name)?;
    let connector = tokio_rustls::TlsConnector::from(tls.clone());
    Ok(TokioIo::new(connector.connect(name, socket).await?))
}

/// An answer other than 200, with the start of its text.
#[derive(Debug)]
struct Refused(String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

/// Both outcomes consumed the complete response, including a refusal body.
fn reusable(result: &Result<(), Failure>) -> bool {
    result.is_ok() || result.as_ref().is_err_and(|error| error.is::<Refused>())
}

/// One caller's kept connections.
struct Caller {
    index: usize,
    public: Option<http1::SendRequest<Full<Bytes>>>,
    own: Option<http2::SendRequest<Full<Bytes>>>,
    // Only probes own a private connection of a single kind. A cancelled
    // probe must also stop its driver, even halfway through an HTTP/1 reply.
    _probe_driver: Option<AbortOnDropHandle<Result<(), hyper::Error>>>,
}

impl Caller {
    async fn ask(&mut self, load: &Load, target: &Target) -> Result<(), Failure> {
        self.ask_with_dispatch(load, target, || {}).await
    }

    async fn ask_with_dispatch(
        &mut self,
        load: &Load,
        target: &Target,
        dispatched: impl FnOnce(),
    ) -> Result<(), Failure> {
        // Dialling, handshakes and waiting for sender capacity can span a
        // whole switch. Mark dispatch beside send_request in each branch.
        // A call with nothing to send is a read, as most are. Those alone can
        // use an exit's offers in the standard profile.
        let request = if load.up.is_empty() {
            Request::get(format!("/{}", load.down))
        } else {
            Request::post(format!("/{}", load.down))
        };
        let body = Full::new(load.up.clone());
        let response = match target {
            Target::Own(device, service) => {
                let port = load.fleet.consumer_port;
                let request = request
                    .uri(format!("https://localhost:{port}/{}", load.down))
                    .header(EXIT_NODE_ID, device.to_string())
                    .header(SERVICE_ID, service.to_string())
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", load.fleet.token),
                    )
                    .body(body)?;
                let sender = match &mut self.own {
                    Some(sender) if !sender.is_closed() => sender,
                    own => {
                        let (sender, driver) = connect_http2(load, self.index).await?;
                        self._probe_driver = load.probe.then(|| AbortOnDropHandle::new(driver));
                        own.insert(sender)
                    }
                };
                sender.ready().await?;
                dispatched();
                sender.send_request(request).await?
            }
            Target::Public(host) => {
                let port = load.fleet.public_port;
                let request = request
                    .header(header::HOST, format!("{host}:{port}"))
                    .body(body)?;
                let sender = match &mut self.public {
                    Some(sender) if !sender.is_closed() => sender,
                    public => {
                        let name = format!("relay.{DOMAIN}");
                        let socket = dial(load, &load.http1, name, port, self.index).await?;
                        let (sender, connection) = http1::handshake(socket).await?;
                        let driver = tokio::spawn(connection);
                        self._probe_driver = load.probe.then(|| AbortOnDropHandle::new(driver));
                        public.insert(sender)
                    }
                };
                sender.ready().await?;
                dispatched();
                sender.send_request(request).await?
            }
        };
        let status = response.status();
        let body = response.into_body();
        let body = if load.probe {
            // Allow a normal refusal to be read and its connection reused,
            // but never collect an arbitrarily large response for a 256 B GET.
            http_body_util::Limited::new(body, 64 * 1024)
                .collect()
                .await?
                .to_bytes()
        } else {
            body.collect().await?.to_bytes()
        };
        validate_answer(status, &body, load.up.len(), load.down, load.probe)
    }
}

fn validate_answer(
    status: StatusCode,
    body: &[u8],
    sent: usize,
    expected: usize,
    check_padding: bool,
) -> Result<(), Failure> {
    if status != StatusCode::OK {
        let text: String = String::from_utf8_lossy(body).chars().take(120).collect();
        return Err(Refused(format!("{} {text}", status.as_u16())).into());
    }
    let received = body.first_chunk().map(|it| u64::from_be_bytes(*it));
    if received != Some(sent as u64)
        || body.len() != expected
        || (check_padding && body[8..].iter().any(|&byte| byte != 0))
    {
        return Err("not the whole request or answer".into());
    }
    Ok(())
}

async fn connect_http2(load: &Load, index: usize) -> Result<Http2Caller, Failure> {
    let socket = dial(
        load,
        &load.http2,
        "localhost".into(),
        load.fleet.consumer_port,
        index,
    )
    .await?;
    let (sender, connection) = http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(64 * 1024 * 1024)
        .handshake(socket)
        .await?;
    Ok((sender, tokio::spawn(connection)))
}

// The Linux fleet driver uses the same host clock to bracket each SIGHUP.
#[cfg(unix)]
fn switch_time_ns() -> u64 {
    use rustix::time::{ClockId, clock_gettime};
    let now = clock_gettime(ClockId::Monotonic);
    now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
}

#[cfg(not(unix))]
fn switch_time_ns() -> u64 {
    unreachable!("transport switching requires Unix signals")
}

type Answer = Result<Result<(), Failure>, tokio::time::error::Elapsed>;

/// The timeout covers setup and readiness. Only dispatch through validation
/// can witness overlap. Late answers still contribute to the ordinary totals.
async fn timed_call(
    request: impl AsyncFnOnce(&mut Option<u64>) -> Result<(), Failure>,
    progress_until: Option<Instant>,
) -> (Answer, Option<(u64, u64)>) {
    let mut sent = None;
    let answer = tokio::time::timeout(TIMEOUT, request(&mut sent)).await;
    let span = sent.zip(progress_until).and_then(|(start, until)| {
        let end = switch_time_ns();
        (matches!(answer, Ok(Ok(()))) && Instant::now() < until).then_some((start, end))
    });
    (answer, span)
}

#[cfg(all(test, unix))]
#[tokio::test(start_paused = true)]
async fn switch_progress_requires_an_on_time_success() {
    let deadline = Some(Instant::now() + Duration::from_millis(1));
    let good = async |sent: &mut Option<u64>| {
        *sent = Some(switch_time_ns());
        Ok(())
    };
    assert!(timed_call(good, None).await.1.is_none());
    assert!(timed_call(good, deadline).await.1.is_some());
    assert!(timed_call(async |_| Ok(()), deadline).await.1.is_none());
    let refused = async |sent: &mut Option<u64>| {
        *sent = Some(switch_time_ns());
        Err("incomplete answer".into())
    };
    assert!(timed_call(refused, deadline).await.1.is_none());
    tokio::time::advance(Duration::from_millis(1)).await;
    let (late, span) = timed_call(good, deadline).await;
    assert!(matches!(late, Ok(Ok(()))) && span.is_none());
    let later = Some(Instant::now() + TIMEOUT * 2);
    let (timeout, span) = timed_call(async |_| std::future::pending().await, later).await;
    assert!(timeout.is_err() && span.is_none());
}

#[cfg(all(test, unix))]
#[tokio::test(start_paused = true)]
async fn switch_progress_excludes_the_wait_for_sender_capacity() {
    let deadline = Some(Instant::now() + Duration::from_millis(10));
    let mut dispatch = None;
    let (answer, span) = timed_call(
        async |sent| {
            tokio::time::advance(Duration::from_millis(7)).await;
            dispatch = Some(switch_time_ns());
            *sent = dispatch;
            tokio::time::advance(Duration::from_millis(1)).await;
            Ok(())
        },
        deadline,
    )
    .await;
    assert!(matches!(answer, Ok(Ok(()))));
    assert_eq!(span.unwrap().0, dispatch.unwrap());
}

async fn caller(load: Arc<Load>, mut caller: Caller, progress_until: Option<Instant>) -> Results {
    let mut results = Results::default();
    loop {
        let index = load.next.fetch_add(1, Ordering::Relaxed);
        if index >= load.total {
            return results;
        }
        #[expect(clippy::cast_precision_loss, reason = "far fewer than 2^52 requests")]
        let due = load.started + Duration::from_secs_f64(index as f64 / load.rate);
        tokio::time::sleep_until(due).await;
        let target = &load.targets[usize::try_from(index).unwrap_or(0) % load.targets.len()];
        let request = async |sent: &mut Option<u64>| {
            if progress_until.is_some() {
                caller
                    .ask_with_dispatch(&load, target, || *sent = Some(switch_time_ns()))
                    .await
            } else {
                caller.ask(&load, target).await
            }
        };
        let (asked, span) = timed_call(request, progress_until).await;
        // An answer was read to its end, so its connection is good. Dialling
        // again after each refusal would load a full relay with handshakes.
        let keep = asked.as_ref().is_ok_and(reusable);
        let failure = match asked {
            Ok(Ok(())) => {
                let took = due.elapsed().as_micros();
                let again = usize::from(index >= load.targets.len() as u64);
                results.micros[again].push(u32::try_from(took).unwrap_or(u32::MAX));
                *results
                    .seconds
                    .entry(load.started.elapsed().as_secs())
                    .or_default() += 1;
                if let Some((start, end)) = span {
                    use std::io::Write;

                    println!("call {index} {start} {end}");
                    std::io::stdout()
                        .flush()
                        .expect("flush switch call progress");
                }
                continue;
            }
            Ok(Err(error)) => error.to_string(),
            Err(_) => "timed out".to_owned(),
        };
        let kind = match target {
            Target::Own(..) => "own",
            Target::Public(_) => "public",
        };
        *results
            .failures
            .entry(format!("{kind}: {failure}"))
            .or_default() += 1;
        if !keep {
            (caller.public, caller.own) = (None, None);
        }
    }
}

fn target(exit: &Exit) -> Target {
    match exit {
        Exit::Own {
            device, service, ..
        } => Target::Own(*device, *service),
        Exit::T3 { name, .. } => Target::Public(format!("{name}--{TENANT}.{DOMAIN}")),
    }
}

/// So many exits of each kind, taken in turn.
fn targets(arguments: &Arguments) -> Result<Vec<Target>, Failure> {
    let mut kinds = Vec::new();
    for kind in Kind::ALL {
        let count: usize = arguments.get(kind.name(), 0)?;
        let exits = arguments.exits(kind, 0, count)?;
        kinds.push(exits.into_iter().map(|exit| target(&exit)));
    }
    let mut all = Vec::new();
    loop {
        let before = all.len();
        all.extend(kinds.iter_mut().filter_map(Iterator::next));
        if all.len() == before {
            break;
        }
    }
    // With kinds of different sizes each kind keeps its share of the calls.
    Ok(all)
}

fn times(mut micros: Vec<u32>) -> Option<serde_json::Value> {
    micros.sort_unstable();
    let last = micros.len().checked_sub(1)?;
    let at = |hundredths: usize| {
        let index = (micros.len() * hundredths / 10_000).min(last);
        f64::from(micros[index]) / 1_000.0
    };
    Some(json!({"p50": at(5_000), "p95": at(9_500), "p99": at(9_900), "max": at(10_000)}))
}

/// Exclude the first and last scheduled seconds and any later drain.
/// An empty interior second leaves no entry in the callers' sparse counts.
fn slowest_second(answers: &BTreeMap<u64, u64>, seconds: u32) -> Option<u64> {
    if seconds < 3 {
        return None;
    }
    let mut minimum = u64::MAX;
    for second in 1..u64::from(seconds - 1) {
        let Some(&count) = answers.get(&second) else {
            return Some(0);
        };
        minimum = minimum.min(count);
    }
    Some(minimum)
}

fn load(arguments: &Arguments, targets: Vec<Target>) -> Result<Load, Failure> {
    let ca = std::fs::read(arguments.directory.join("public-ca.pem"))?;
    let tls = |protocol: &[u8]| {
        tunnel_identity::load_server_auth_client_config_from_pem_with_alpn(&ca, &[protocol])
            .map_err(|error| error.to_string())
    };
    let mut fleet = arguments.fleet()?;
    if arguments.get("other", false)? {
        fleet.token = fleet
            .other_token
            .take()
            .ok_or("--other needs a fleet prepared with --beside")?;
    }
    let sources = match arguments.get("sources", String::new())?.as_str() {
        "" if fleet.host.is_loopback() => (1..=NETWORKS)
            .map(|n| Ipv4Addr::new(127, 0, 9, n))
            .collect(),
        "" => Vec::new(),
        some => some.split(',').map(str::parse).collect::<Result<_, _>>()?,
    };
    Ok(Load {
        fleet,
        sources,
        targets,
        up: vec![0; 256].into(),
        down: 256,
        probe: false,
        rate: 1.0,
        total: 0,
        next: AtomicU64::new(0),
        started: Instant::now(),
        http1: tls(b"http/1.1")?,
        http2: tls(b"h2")?,
    })
}

/// The driver publishes one cutoff after the final relay has exited. No
/// registration or call from an earlier run can supply an answer. Give each
/// index one worker, one place in its queue and at most one in-flight GET.
pub(super) fn askers(
    arguments: &Arguments,
    exits: &[Exit],
    states: States,
    from: usize,
    path: PathBuf,
    counts: Arc<Counts>,
) -> Result<(), Failure> {
    let mut load = load(arguments, exits.iter().map(target).collect())?;
    load.up = Bytes::new();
    load.probe = true;
    let load = Arc::new(load);
    let cutoff = arguments.directory.join("mark-after");
    let limit = arguments.directory.join("mark-until");
    let file = std::fs::File::create_new(path)?;
    tokio::spawn(async move {
        let after = loop {
            match tokio::fs::read_to_string(&cutoff).await {
                Ok(text) => match text.parse::<u64>() {
                    Ok(after) => break after,
                    Err(_) => return,
                },
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(_) => return,
            }
        };
        // The Python driver publishes the end first. Older drivers supplied
        // only the cutoff, so retain their default ten-minute ceiling.
        let until = match tokio::fs::read_to_string(limit).await {
            Ok(text) => match text.parse::<u64>() {
                Ok(end) => end,
                Err(_) => return,
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                after.saturating_add(600_000_000_000)
            }
            Err(_) => return,
        };
        let (tx, rx) = mpsc::channel(ASKERS);
        for index in 0..ASKERS.min(states.len()) {
            let (load, states, tx) = (load.clone(), states.clone(), tx.clone());
            tokio::spawn(async move {
                let mut kept: Option<Caller> = None;
                let window = ProbeWindow {
                    after,
                    until,
                    clock_ns: now_ns,
                };
                probe_exits(index, states, window, tx, async |exit| {
                    // Take the connection out of the slot until the entire
                    // reply arrives. Dropping this future discards it.
                    let mut caller = kept.take().unwrap_or(Caller {
                        index,
                        public: None,
                        own: None,
                        _probe_driver: None,
                    });
                    let result = caller.ask(&load, &load.targets[exit]).await;
                    if reusable(&result) {
                        kept = Some(caller);
                    }
                    result.is_ok()
                })
                .await;
            });
        }
        drop(tx);
        if write_observations(file, from, rx, &counts).await.is_err() {
            eprintln!("could not record the fleet answers");
        }
    });
    Ok(())
}

/// A readiness timestamp alone cannot pass the mark. Only a complete reply
/// received while that session is still ready supplies the second timestamp.
type Observation = (usize, u64, Option<u64>);

async fn write_observations(
    file: std::fs::File,
    from: usize,
    mut rx: mpsc::Receiver<Observation>,
    counts: &Counts,
) -> std::io::Result<()> {
    let mut file = tokio::fs::File::from_std(file);
    let mut batch = Vec::with_capacity(ASKERS);
    while rx.recv_many(&mut batch, ASKERS).await != 0 {
        let mut lines = String::new();
        let mut n = 0;
        for (index, ready, answered) in batch.drain(..) {
            let line = json!({"exit": from + index, "ready_ns": ready, "answered_ns": answered});
            lines.push_str(&line.to_string());
            lines.push('\n');
            n += u64::from(answered.is_some());
        }
        file.write_all(lines.as_bytes()).await?;
        file.flush().await?;
        counts.answered.fetch_add(n, Ordering::Relaxed);
    }
    Ok(())
}

/// Both bounds and every recorded timestamp use the driver's monotonic clock.
/// Tokio timers wake blocked workers, but can return ready work after expiry.
struct ProbeWindow<C> {
    after: u64,
    until: u64,
    clock_ns: C,
}

async fn probe_exits(
    index: usize,
    states: States,
    window: ProbeWindow<impl Fn() -> u64>,
    tx: mpsc::Sender<Observation>,
    mut ask: impl AsyncFnMut(usize) -> bool,
) {
    let ProbeWindow {
        after,
        until,
        clock_ns,
    } = window;
    let mut pending: VecDeque<_> = (index..states.len())
        .step_by(ASKERS)
        .map(|exit| (exit, states[exit].clone(), false))
        .collect();
    let work = async {
        while !pending.is_empty() && clock_ns() < until {
            for _ in 0..pending.len() {
                let (exit, mut state, mut reported) =
                    pending.pop_front().expect("one turn per pending exit");
                let ready = state.borrow_and_update().ready_ns;
                if state.has_changed().is_err() {
                    continue; // The exit ended. Its missing reply must fail the mark.
                }
                if ready > after && ready <= until {
                    if !reported {
                        if tx.send((exit, ready, None)).await.is_err() {
                            return;
                        }
                        reported = true;
                    }
                    // Reserve room before issuing the GET so that a reply at
                    // the exact deadline cannot be lost behind a full writer.
                    let Ok(receipt) = tx.reserve().await else {
                        return;
                    };
                    let started = clock_ns();
                    if started >= until {
                        return;
                    }
                    // The readiness event may have waited for log space. Check
                    // its watch version before starting, during the wait, and
                    // after a reply racing a disconnect in the same poll.
                    let answered = tokio::select! {
                        biased;
                        _ = state.changed() => false,
                        result = tokio::time::timeout(PROBE_TIMEOUT, ask(exit)) => matches!(result, Ok(true)),
                    };
                    if answered {
                        // Sample once, before handing the evidence to the writer.
                        // A late attempt may retry. A closed window cannot.
                        let completed = clock_ns();
                        if completed > until {
                            return;
                        }
                        if Duration::from_nanos(completed - started) <= PROBE_TIMEOUT
                            && matches!(state.has_changed(), Ok(false))
                        {
                            receipt.send((exit, ready, Some(completed)));
                            continue;
                        }
                    }
                }
                // A failure never creates a new task or another queue entry.
                pending.push_back((exit, state, reported));
            }
            if !pending.is_empty() {
                tokio::time::sleep(RETRY_PAUSE).await;
            }
        }
    };
    let remaining = Duration::from_nanos(until.saturating_sub(clock_ns()));
    tokio::select! {
        biased;
        () = tx.closed() => {}
        _ = tokio::time::timeout(remaining, work) => {}
    }
}

pub async fn run(arguments: &Arguments) -> Result<(), Failure> {
    let rate: u32 = arguments.get("rate", 1_000)?;
    let seconds: u32 = arguments.get("seconds", 20)?;
    let callers: usize = arguments.get("callers", 256)?;
    let up: usize = arguments.get("up", 256)?;
    let mut load = load(arguments, targets(arguments)?)?;
    load.up = vec![0; up].into();
    load.down = arguments.get("down", 256)?;
    load.rate = rate.into();
    load.total = u64::from(rate) * u64::from(seconds);
    load.started = Instant::now() + Duration::from_secs(1);
    let load = Arc::new(load);
    if load.targets.is_empty() {
        return Err("no exits to call".into());
    }
    let progress_until = arguments
        .get("switch-progress", false)?
        .then(|| load.started + Duration::from_secs(u64::from(seconds)));
    let mut running = Vec::with_capacity(callers);
    let mut shared = None;
    let owns = load.targets.iter().any(|it| matches!(it, Target::Own(..)));
    for index in 0..callers {
        if owns && index % PER_CONNECTION == 0 {
            shared = Some(connect_http2(&load, index / PER_CONNECTION).await?.0);
        }
        let one = Caller {
            index,
            public: None,
            own: shared.clone(),
            _probe_driver: None,
        };
        running.push(tokio::spawn(caller(load.clone(), one, progress_until)));
    }
    let mut results = Results::default();
    for one in running {
        let one = one.await?;
        for (all, some) in results.micros.iter_mut().zip(one.micros) {
            all.extend(some);
        }
        for (failure, count) in one.failures {
            *results.failures.entry(failure).or_default() += count;
        }
        for (second, count) in one.seconds {
            *results.seconds.entry(second).or_default() += count;
        }
    }
    let took = load.started.elapsed().as_secs_f64();
    let [first, again] = results.micros;
    let all = [first.as_slice(), again.as_slice()].concat();
    println!(
        "{}",
        json!({
            "targets": load.targets.len(),
            "rate": rate,
            "up": up,
            "down": load.down,
            "asked": load.total,
            "answered": all.len(),
            "failures": results.failures,
            "seconds": took,
            "milliseconds": times(all),
            "first": {"answered": first.len(), "milliseconds": times(first)},
            "again": {"answered": again.len(), "milliseconds": times(again)},
            "slowest_second": slowest_second(&results.seconds, seconds),
        })
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // A worker first observes the mark 44 seconds after the signal. Paused
    // Tokio time advances the same nanosecond clock used to judge a reply.
    const START_NS: u64 = 44_000_000_000;

    fn paused_window(deadline: Instant) -> ProbeWindow<impl Fn() -> u64> {
        let start = Instant::now();
        let timestamp =
            move |time: Instant| START_NS + u64::try_from((time - start).as_nanos()).unwrap();
        ProbeWindow {
            after: 10,
            until: timestamp(deadline),
            clock_ns: move || timestamp(Instant::now()),
        }
    }

    #[test]
    fn slowest_second_keeps_a_stall_even_if_the_next_second_catches_up() {
        let mut answers = BTreeMap::from([(0, 1), (1, 1_000), (3, 2_000), (4, 2), (5, 3)]);
        assert_eq!(slowest_second(&answers, 5), Some(0));
        answers.insert(2, 970);
        // The lower counts during startup, shutdown and drain stay excluded.
        assert_eq!(slowest_second(&answers, 5), Some(970));
    }

    #[test]
    fn slowest_second_includes_every_interior_position() {
        let mut answers = BTreeMap::from([(1, 120), (2, 130), (3, 110), (4, 140)]);
        assert_eq!(slowest_second(&answers, 6), Some(110));
        for second in 1..=4 {
            let count = answers.remove(&second).unwrap();
            assert_eq!(slowest_second(&answers, 6), Some(0), "missing {second}");
            answers.insert(second, count);
        }
    }

    #[test]
    fn slowest_second_distinguishes_no_eligible_second_from_no_answers() {
        let answers = BTreeMap::from([(1, 7)]);
        for seconds in 0..=2 {
            assert_eq!(slowest_second(&answers, seconds), None);
        }
        assert_eq!(slowest_second(&answers, 3), Some(7));
        assert_eq!(slowest_second(&BTreeMap::new(), 3), Some(0));
        assert_eq!(slowest_second(&BTreeMap::new(), u32::MAX), Some(0));
    }

    #[test]
    fn the_probe_requires_the_complete_synthetic_answer() {
        let mut answer = [0; 256];
        let check = |status, data: &[u8]| validate_answer(status, data, 0, 256, true);
        let good = check(StatusCode::OK, &answer);
        assert!(reusable(&good));
        good.unwrap();
        let refused = check(StatusCode::SERVICE_UNAVAILABLE, &answer);
        assert!(reusable(&refused));
        assert!(refused.unwrap_err().is::<Refused>());
        for size in [0, 7, 8, 255] {
            let bad = check(StatusCode::OK, &answer[..size]);
            assert!(bad.is_err() && !reusable(&bad));
        }
        for offset in [7, 255] {
            answer[offset] = 1;
            assert!(check(StatusCode::OK, &answer).is_err());
            answer[offset] = 0;
        }
    }

    #[tokio::test]
    async fn observations_include_the_process_offset_and_count_only_complete_answers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("observations");
        let file = std::fs::File::create_new(&path).unwrap();
        let counts = Counts::default();
        let (tx, rx) = mpsc::channel(3);
        tx.try_send((0, 10, None)).unwrap();
        tx.try_send((1, 11, None)).unwrap();
        tx.try_send((1, 11, Some(25))).unwrap();
        drop(tx);
        write_observations(file, 7, rx, &counts).await.unwrap();
        assert_eq!(counts.answered.load(Ordering::Relaxed), 1);
        let text = std::fs::read_to_string(path).unwrap();
        assert!(text.ends_with('\n'));
        let rows: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(
            rows,
            [
                json!({"exit": 7, "ready_ns": 10, "answered_ns": null}),
                json!({"exit": 8, "ready_ns": 11, "answered_ns": null}),
                json!({"exit": 8, "ready_ns": 11, "answered_ns": 25}),
            ]
        );
    }

    /// Hold a polled worker off the scheduler with a reply ready. Both the
    /// reply and any expired timers will be visible on its very next poll.
    async fn stalled_probe(
        window: Duration,
        stall: Duration,
    ) -> (Vec<Duration>, mpsc::Receiver<Observation>) {
        let (status, reader) = tokio::sync::watch::channel(crate::exits::Status::default());
        status.send_modify(|s| s.ready_ns = START_NS);
        let (tx, rx) = mpsc::channel(2);
        let start = Instant::now();
        let reply = tokio::sync::Notify::new();
        let mut completions = Vec::new();
        {
            let probe = probe_exits(
                0,
                vec![reader].into(),
                paused_window(start + window),
                tx,
                async |_| {
                    if completions.is_empty() {
                        reply.notified().await;
                    }
                    completions.push(start.elapsed());
                    true
                },
            );
            tokio::pin!(probe);
            assert!(futures_util::poll!(&mut probe).is_pending());
            reply.notify_one();
            tokio::time::advance(stall).await;
            probe.await;
        }
        assert_eq!(completions.first(), Some(&stall));
        assert!(rx.is_closed());
        (completions, rx)
    }

    #[tokio::test(start_paused = true)]
    async fn a_ready_reply_after_the_attempt_deadline_must_retry_inside_the_window() {
        let stall = PROBE_TIMEOUT + Duration::from_nanos(1);
        let (completed, mut rx) = stalled_probe(Duration::from_secs(3), stall).await;
        assert_eq!(completed.len(), 2);
        assert!(completed[1] >= stall + RETRY_PAUSE);
        let retried = START_NS + u64::try_from(completed[1].as_nanos()).unwrap();
        assert_eq!(rx.try_recv().unwrap(), (0, START_NS, None));
        assert_eq!(rx.try_recv().unwrap(), (0, START_NS, Some(retried)));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_ready_reply_after_the_observation_deadline_never_enters_the_flush() {
        let window = Duration::from_secs(1);
        for late in [Duration::from_nanos(1), Duration::from_millis(20)] {
            let (completed, mut rx) = stalled_probe(window, window + late).await;
            assert_eq!(completed.len(), 1);
            assert_eq!(rx.try_recv().unwrap(), (0, START_NS, None));
            assert!(rx.try_recv().is_err());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_driver_cutoff_applies_even_before_the_local_timer_wakes() {
        let (status, reader) = tokio::sync::watch::channel(crate::exits::Status::default());
        status.send_modify(|s| s.ready_ns = START_NS);
        let (tx, mut rx) = mpsc::channel(2);
        let clock = std::cell::Cell::new(START_NS);
        let until = 45_000_000_000;
        let window = ProbeWindow {
            after: 10,
            until,
            clock_ns: || clock.get(),
        };
        let local = Instant::now();
        probe_exits(0, vec![reader].into(), window, tx, async |_| {
            clock.set(until + 1);
            true
        })
        .await;
        assert_eq!(Instant::now(), local);
        assert_eq!(clock.get(), until + 1);
        assert_eq!(rx.try_recv().unwrap(), (0, START_NS, None));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn an_on_time_reply_keeps_its_timestamp_when_the_writer_flushes_later() {
        for window in [Duration::from_secs(1), PROBE_TIMEOUT] {
            let (completed, rx) = stalled_probe(window, window).await;
            assert_eq!(completed, [window]);
            tokio::time::advance(Duration::from_millis(200)).await;
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("observations");
            let file = std::fs::File::create_new(&path).unwrap();
            let counts = Counts::default();
            write_observations(file, 0, rx, &counts).await.unwrap();
            assert_eq!(counts.answered.load(Ordering::Relaxed), 1);
            let text = std::fs::read_to_string(path).unwrap();
            let last: serde_json::Value =
                serde_json::from_str(text.lines().nth(1).unwrap()).unwrap();
            let until = START_NS + u64::try_from(window.as_nanos()).unwrap();
            assert_eq!(last["answered_ns"], until);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_old_registration_waits_for_a_fresh_ready_and_a_failure_never_counts() {
        use crate::exits::Status;
        let (status, reader) = tokio::sync::watch::channel(Status::default());
        status.send_modify(|s| s.ready_ns = 9);
        let (tx, mut rx) = mpsc::channel(2);
        let mut calls = 0;
        let window = paused_window(Instant::now() + Duration::from_secs(1));
        let probe = probe_exits(0, vec![reader].into(), window, tx, async |exit| {
            assert_eq!(exit, 0);
            assert_eq!(status.borrow().ready_ns, 11);
            calls += 1;
            calls == 2
        });
        let rejoin = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(rx.try_recv().is_err());
            status.send_modify(|s| s.ready_ns = 11);
        };
        tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(probe, rejoin);
        })
        .await
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(rx.try_recv().unwrap(), (0, 11, None));
        assert!(matches!(rx.try_recv(), Ok((0, 11, Some(_)))));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_reconnect_during_a_probe_cannot_claim_the_new_session_or_block_another_exit() {
        use crate::exits::Status;
        let (status, reader) = tokio::sync::watch::channel(Status::default());
        let (other, other_reader) = tokio::sync::watch::channel(Status::default());
        status.send_modify(|s| s.ready_ns = 20);
        other.send_modify(|s| s.ready_ns = 30);
        let mut states = vec![reader; ASKERS];
        states.push(other_reader);
        let mut calls = Vec::new();
        let (tx, mut rx) = mpsc::channel(4);
        let window = paused_window(Instant::now() + Duration::from_secs(1));
        let probe = probe_exits(0, states.into(), window, tx, async |exit| {
            calls.push(exit);
            if calls.len() == 1 {
                status.send_modify(|s| s.ready_ns = 0);
                status.send_modify(|s| s.ready_ns = 40);
            }
            true
        });
        tokio::time::timeout(Duration::from_secs(1), probe)
            .await
            .unwrap();
        assert_eq!(calls, [0, ASKERS, 0]);
        assert_eq!(rx.try_recv().unwrap(), (0, 20, None));
        assert_eq!(rx.try_recv().unwrap(), (ASKERS, 30, None));
        assert!(matches!(rx.try_recv(), Ok((ASKERS, 30, Some(_)))));
        assert!(matches!(rx.try_recv(), Ok((0, 40, Some(_)))));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_session_cancels_an_in_flight_request_even_with_the_same_clock_reading() {
        let (status, reader) = tokio::sync::watch::channel(crate::exits::Status::default());
        status.send_modify(|s| s.ready_ns = 20);
        let (tx, mut rx) = mpsc::channel(2);
        let start = Instant::now();
        let mut calls = 0;
        let window = paused_window(start + RETRY_PAUSE * 2);
        probe_exits(0, vec![reader].into(), window, tx, async |_| {
            calls += 1;
            if calls == 1 {
                status.send_modify(|s| s.ready_ns = 0);
                status.send_modify(|s| s.ready_ns = 20);
                std::future::pending::<()>().await;
            }
            true
        })
        .await;
        assert_eq!(calls, 2);
        assert_eq!(start.elapsed(), RETRY_PAUSE);
        assert_eq!(rx.try_recv().unwrap(), (0, 20, None));
        assert!(matches!(rx.try_recv(), Ok((0, 20, Some(_)))));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_backpressured_registration_is_rechecked_before_it_can_send_a_get() {
        let (status, reader) = tokio::sync::watch::channel(crate::exits::Status::default());
        status.send_modify(|s| s.ready_ns = 20);
        let (tx, mut rx) = mpsc::channel(1);
        tx.try_send((99, 11, None)).unwrap();
        let start = Instant::now();
        let window = paused_window(start + Duration::from_secs(1));
        let mut asked = Vec::new();
        let probe = probe_exits(0, vec![reader].into(), window, tx, async |_| {
            asked.push(start.elapsed());
            true
        });
        let read = async {
            status.send_modify(|s| s.ready_ns = 0);
            status.send_modify(|s| s.ready_ns = 30);
            assert_eq!(rx.recv().await, Some((99, 11, None)));
            assert_eq!(rx.recv().await, Some((0, 20, None)));
            assert!(matches!(rx.recv().await, Some((0, 30, Some(_)))));
        };
        tokio::join!(biased; probe, read);
        assert_eq!(asked, [RETRY_PAUSE]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_or_closed_writer_cannot_keep_a_worker_alive() {
        let (status, reader) = tokio::sync::watch::channel(crate::exits::Status::default());
        status.send_modify(|s| s.ready_ns = 20);
        let (tx, mut rx) = mpsc::channel(1);
        let deadline = Instant::now() + RETRY_PAUSE;
        probe_exits(
            0,
            vec![reader.clone()].into(),
            paused_window(deadline),
            tx,
            async |_| panic!("no receipt slot"),
        )
        .await;
        assert_eq!(Instant::now(), deadline);
        assert_eq!(rx.try_recv().unwrap(), (0, 20, None));
        assert!(rx.is_closed());

        let (tx, mut rx) = mpsc::channel(2);
        let start = Instant::now();
        let mut attempted = false;
        let probe = probe_exits(
            0,
            vec![reader].into(),
            paused_window(start + PROBE_TIMEOUT),
            tx,
            async |_| {
                attempted = true;
                std::future::pending().await
            },
        );
        let writer = async move {
            assert_eq!(rx.recv().await, Some((0, 20, None)));
            // Drop the receiver while the GET is waiting.
        };
        tokio::join!(biased; probe, writer);
        assert!(attempted);
        assert_eq!(Instant::now(), start);
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_failures_are_bounded_by_the_attempt_and_observation_deadlines() {
        let (status, reader) = tokio::sync::watch::channel(crate::exits::Status::default());
        status.send_modify(|s| s.ready_ns = 20);
        let (tx, mut rx) = mpsc::channel(2);
        let mut asked = Vec::new();
        let start = Instant::now();
        let deadline = start + PROBE_TIMEOUT + RETRY_PAUSE * 3;
        let window = paused_window(deadline);
        let probe = probe_exits(0, vec![reader].into(), window, tx, async |_| {
            asked.push(start.elapsed());
            if asked.len() == 1 {
                std::future::pending::<()>().await;
            }
            false
        });
        tokio::time::timeout_at(deadline + RETRY_PAUSE, probe)
            .await
            .unwrap();
        assert_eq!(Instant::now(), deadline);
        assert_eq!(
            asked,
            [
                Duration::ZERO,
                PROBE_TIMEOUT + RETRY_PAUSE,
                PROBE_TIMEOUT + RETRY_PAUSE * 2
            ]
        );
        // The only record is the first readiness. Retries have no private
        // tasks or queue entries that could outlive the worker.
        assert_eq!(rx.try_recv().unwrap(), (0, 20, None));
        assert!(rx.is_closed());
        assert!(rx.try_recv().is_err());
    }
}
