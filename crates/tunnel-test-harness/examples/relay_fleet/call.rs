//! Requests at a fixed rate to many exits or a few, each checked whole.
//!
//! A request's time counts from when it was due, so a relay that falls
//! behind shows it.

use std::{
    collections::{BTreeMap, HashSet},
    io::{BufRead, BufReader},
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use serde_json::json;
use tokio::{
    net::{TcpSocket, TcpStream},
    time::Instant,
};
use tunnel_http_forward::proxy::{EXIT_NODE_ID, SERVICE_ID};

use crate::{Arguments, DOMAIN, Exit, Failure, Fleet, Kind, TENANT, origin};

const TIMEOUT: Duration = Duration::from_secs(30);
/// Callers come from this many addresses, as people do.
const NETWORKS: usize = 32;
/// Requests that share one HTTP/2 connection.
const PER_CONNECTION: usize = 32;

#[derive(serde::Deserialize, serde::Serialize)]
pub(super) enum Target {
    /// An exit and its service, through the relay's own listener.
    Own(String, String),
    /// A public name.
    Public(String),
}

impl From<&Exit> for Target {
    fn from(exit: &Exit) -> Self {
        match exit {
            Exit::Own {
                device, service, ..
            } => Self::Own(device.to_string(), service.to_string()),
            Exit::T3 { name, .. } => Self::Public(format!("{name}--{TENANT}.{DOMAIN}")),
        }
    }
}

pub(super) fn targets_file(kind: Kind) -> String {
    format!("targets-{}.jsonl", kind.name())
}

struct Load {
    fleet: Fleet,
    targets: Vec<Target>,
    authorization: header::HeaderValue,
    measured: std::ops::Range<u64>,
    verified: Vec<AtomicBool>,
    up: Bytes,
    down: usize,
    expected: Bytes,
    rate: f64,
    total: u64,
    schedule: Schedule,
    started: Instant,
    http1: Arc<rustls::ClientConfig>,
    http2: Arc<rustls::ClientConfig>,
}

/// One host-wide sequence of due times and receipts, striped over relays.
/// A slow relay cannot donate its offers to a faster one.
struct Schedule {
    next: AtomicU64,
    stride: u64,
}

impl Schedule {
    fn new(relay: u32, relays: u32) -> Self {
        Self {
            next: AtomicU64::new(relay.into()),
            stride: relays.into(),
        }
    }

    fn offer(&self, total: u64, targets: usize) -> Option<(u64, usize)> {
        let index = self.next.fetch_add(self.stride, Ordering::Relaxed);
        (index < total).then(|| (index, (index / self.stride % targets as u64) as usize))
    }
}

#[derive(Default)]
struct Results {
    /// Time of the last completion or error, before joining and sorting samples.
    elapsed: Duration,
    micros: Vec<u32>,
    queue_micros: Vec<u32>,
    request_micros: Vec<u32>,
    failures: BTreeMap<String, u64>,
    /// Answers in each second.
    seconds: BTreeMap<u64, u64>,
}

fn latency_ms(values: &mut [u32]) -> Option<serde_json::Value> {
    values.sort_unstable();
    let at = |hundredths: usize| {
        let index = (values.len() * hundredths / 10_000).min(values.len() - 1);
        f64::from(values[index]) / 1_000.0
    };
    (!values.is_empty())
        .then(|| json!({"p50": at(5_000), "p95": at(9_500), "p99": at(9_900), "max": at(10_000)}))
}

impl Results {
    fn record(
        &mut self,
        started: Instant,
        due: Instant,
        dispatched: Instant,
        finished: Instant,
        answered: bool,
    ) {
        self.elapsed = finished.duration_since(started);
        if answered {
            let queue = dispatched.duration_since(due).as_micros();
            let request = finished.duration_since(dispatched).as_micros();
            self.queue_micros
                .push(u32::try_from(queue).unwrap_or(u32::MAX));
            self.request_micros
                .push(u32::try_from(request).unwrap_or(u32::MAX));
            let took = finished.duration_since(due).as_micros();
            self.micros.push(u32::try_from(took).unwrap_or(u32::MAX));
            *self.seconds.entry(self.elapsed.as_secs()).or_default() += 1;
        }
    }

    /// Index zero starts at the first due time. Keep empty seconds even if
    /// all of their requests failed or finished during the drain.
    fn completions(&self, seconds: u32) -> Vec<u64> {
        (0..u64::from(seconds))
            .map(|second| self.seconds.get(&second).copied().unwrap_or_default())
            .collect()
    }
}

/// Exclude the first and last scheduled seconds, even if the run drains late.
fn interior(completions: &[u64]) -> Option<&[u64]> {
    (completions.len() > 2).then(|| &completions[1..completions.len() - 1])
}

fn whole(body: &[u8], up: usize, down: usize, expected: &[u8], number: u64) -> bool {
    body.len() == down
        && body.split_first_chunk::<8>().is_some_and(|(count, rest)| {
            u64::from_be_bytes(*count) ^ number == up as u64 && rest == expected
        })
}

type Secured = TokioIo<tokio_rustls::client::TlsStream<TcpStream>>;

async fn dial(
    tls: &Arc<rustls::ClientConfig>,
    name: String,
    port: u16,
    from: usize,
) -> Result<Secured, Failure> {
    let socket = TcpSocket::new_v4()?;
    // macOS only configures 127.0.0.1 on loopback by default.
    let address = if cfg!(target_os = "macos") {
        Ipv4Addr::LOCALHOST
    } else {
        Ipv4Addr::new(127, 0, 9, u8::try_from(from % NETWORKS)? + 1)
    };
    socket.bind(SocketAddr::from((address, 0)))?;
    let socket = socket
        .connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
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

/// One caller's kept connections.
struct Caller {
    index: usize,
    public: Option<http1::SendRequest<Full<Bytes>>>,
    own: Option<http2::SendRequest<Full<Bytes>>>,
}

impl Caller {
    async fn ask(&mut self, load: &Load, target: &Target, number: u64) -> Result<(), Failure> {
        // A call with nothing to send is a read, as most are. Those alone can
        // use an exit's offers in the standard profile.
        let method = if load.up.is_empty() {
            Method::GET
        } else {
            Method::POST
        };
        let request = Request::builder().method(method);
        let body = Full::new(load.up.clone());
        let response = match target {
            Target::Own(device, service) => {
                let port = load.fleet.consumer_port;
                let request = request
                    .uri(format!(
                        "https://localhost:{port}/{}?fleet={number}&to={device}.{service}",
                        load.down
                    ))
                    .header(EXIT_NODE_ID, device.as_str())
                    .header(SERVICE_ID, service.as_str())
                    .header(header::AUTHORIZATION, load.authorization.clone())
                    .body(body)?;
                let sender = match &mut self.own {
                    Some(sender) if !sender.is_closed() => sender,
                    own => own.insert(connect_http2(load, self.index).await?),
                };
                sender.ready().await?;
                sender.send_request(request).await?
            }
            Target::Public(host) => {
                let port = load.fleet.public_port;
                let request = request
                    .uri(format!("/{}?fleet={number}", load.down))
                    .header(header::HOST, format!("{host}:{port}"))
                    .body(body)?;
                let sender = match &mut self.public {
                    Some(sender) if !sender.is_closed() => sender,
                    public => {
                        let name = format!("relay.{DOMAIN}");
                        let socket = dial(&load.http1, name, port, self.index).await?;
                        let (sender, connection) = http1::handshake(socket).await?;
                        tokio::spawn(connection);
                        public.insert(sender)
                    }
                };
                sender.ready().await?;
                sender.send_request(request).await?
            }
        };
        let status = response.status();
        let body = response.into_body().collect().await?.to_bytes();
        if status != StatusCode::OK {
            let text: String = String::from_utf8_lossy(&body).chars().take(120).collect();
            return Err(Refused(format!("{} {text}", status.as_u16())).into());
        }
        if !whole(&body, load.up.len(), load.down, &load.expected, number) {
            return Err("not the whole request or answer".into());
        }
        Ok(())
    }
}

async fn connect_http2(
    load: &Load,
    index: usize,
) -> Result<http2::SendRequest<Full<Bytes>>, Failure> {
    let socket = dial(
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
    tokio::spawn(connection);
    Ok(sender)
}

async fn caller(load: Arc<Load>, mut caller: Caller) -> Results {
    let mut results = Results::default();
    while let Some((index, slot)) = load.schedule.offer(load.total, load.targets.len()) {
        #[expect(clippy::cast_precision_loss, reason = "far fewer than 2^52 requests")]
        let due = load.started + Duration::from_secs_f64(index as f64 / load.rate);
        if Instant::now() < due {
            tokio::time::sleep_until(due).await;
        }
        let target = &load.targets[slot];
        let dispatched = Instant::now();
        let asked = tokio::time::timeout(TIMEOUT, caller.ask(&load, target, index + 1)).await;
        results.record(
            load.started,
            due,
            dispatched,
            Instant::now(),
            matches!(&asked, Ok(Ok(()))),
        );
        // An answer was read to its end, so its connection is good. Dialling
        // again after each refusal would load a full relay with handshakes.
        let refused = matches!(&asked, Ok(Err(error)) if error.is::<Refused>());
        let failure = match asked {
            Ok(Ok(())) => {
                if load.measured.contains(&results.elapsed.as_secs()) {
                    load.verified[slot].store(true, Ordering::Relaxed);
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
        if !refused {
            (caller.public, caller.own) = (None, None);
        }
    }
    results
}

/// A caller only needs the destination. Read old fixtures without a
/// target index a row at a time. A damaged index is always a hard error.
fn destinations(arguments: &Arguments, kind: Kind, count: usize) -> Result<Vec<Target>, Failure> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let rows: Vec<Target> = match std::fs::File::open(arguments.directory.join(targets_file(kind)))
    {
        Ok(file) => BufReader::new(file)
            .lines()
            .take(count)
            .map(|line| Ok(serde_json::from_str(&line?)?))
            .collect::<Result<_, Failure>>()?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => arguments
            .exits(kind, 0, count)?
            .map(|exit| Ok(Target::from(&exit?)))
            .collect::<Result<_, Failure>>()?,
        Err(error) => return Err(error.into()),
    };
    if rows.len() != count {
        return Err("too few destinations for requested fleet".into());
    }
    Ok(rows)
}

/// Each process holds a contiguous slice of the manifest. Visit the first
/// exit of each slice, then the second, including a short final slice. This
/// permutation happens before scheduling and never changes the offered rate.
fn interleave<T>(rows: Vec<T>, span: usize) -> Vec<T> {
    if span == 0 || span >= rows.len() {
        return rows;
    }
    let mut indexed: Vec<_> = rows.into_iter().enumerate().collect();
    indexed.sort_unstable_by_key(|(index, _)| (index % span, *index));
    indexed.into_iter().map(|(_, row)| row).collect()
}

/// So many exits of each kind, taken in turn.
fn targets(arguments: &Arguments) -> Result<Vec<Target>, Failure> {
    let mut kinds = Vec::new();
    let span = arguments.get("worker-span", 0_usize)?;
    for kind in Kind::ALL {
        let count: usize = arguments.get(kind.name(), 0)?;
        let rows = destinations(arguments, kind, count)?;
        kinds.push(interleave(rows, span).into_iter());
    }
    let mut all = Vec::new();
    loop {
        let before = all.len();
        all.extend(kinds.iter_mut().filter_map(Iterator::next));
        if all.len() == before {
            break;
        }
    }
    distinct(&all)?;
    Ok(all)
}

// A slot is only proof of coverage if no device appears twice, including
// across the independent catalogs in a multi-relay run.
fn distinct<'a>(targets: impl IntoIterator<Item = &'a Target>) -> Result<(), Failure> {
    let mut unique = HashSet::new();
    for target in targets {
        let name = match target {
            Target::Own(device, _) => device,
            Target::Public(host) => host,
        };
        if !unique.insert(name) {
            return Err("duplicate destination in fleet".into());
        }
    }
    Ok(())
}

fn relay_arguments(arguments: &Arguments, relay: u32, relays: u32) -> Result<Arguments, Failure> {
    let mut each = Arguments {
        directory: arguments.directory.clone(),
        values: arguments.values.clone(),
    };
    if relays > 1 {
        each.directory.push(format!("relay-{relay}"));
        for kind in Kind::ALL {
            let count = arguments.get(kind.name(), 0_u32)?;
            if !count.is_multiple_of(relays) {
                return Err("each exit population must divide evenly over relays".into());
            }
            each.values
                .insert(kind.name().into(), (count / relays).to_string());
        }
    }
    Ok(each)
}

pub async fn run(arguments: &Arguments) -> Result<(), Failure> {
    let rate: u32 = arguments.get("rate", 1_000)?;
    let seconds: u32 = arguments.get("seconds", 20)?;
    let callers: usize = arguments.get("callers", 256)?;
    let up: usize = arguments.get("up", 256)?;
    let down: usize = arguments.get("down", 256)?;
    if rate == 0 || seconds == 0 || callers == 0 {
        return Err("rate, seconds and callers must be positive".into());
    }
    if !(8..=origin::LARGEST).contains(&down) {
        return Err("down must be between 8 bytes and 16 MiB".into());
    }
    let trim = arguments.get("trim-seconds", 0_u32)?;
    if trim > (seconds - 1) / 2 {
        return Err("no measured seconds after trimming".into());
    }
    let relays = arguments.get("host-relays", 1_u32)?;
    if !(1..=32).contains(&relays) || !callers.is_multiple_of(relays as usize) {
        return Err("need 1 to 32 relays and equal caller counts".into());
    }
    let total = u64::from(rate) * u64::from(seconds);
    let mut prepared = Vec::new();
    for relay in 0..relays {
        let each = relay_arguments(arguments, relay, relays)?;
        let arguments = &each;
        let ca = std::fs::read(arguments.directory.join("public-ca.pem"))?;
        let tls = |protocol: &[u8]| {
            tunnel_identity::load_server_auth_client_config_from_pem_with_alpn(&ca, &[protocol])
                .map_err(|error| error.to_string())
        };
        let targets = targets(arguments)?;
        let fleet = arguments.fleet()?;
        let mut authorization = header::HeaderValue::from_str(&format!("Bearer {}", fleet.token))?;
        authorization.set_sensitive(true);
        let load = Load {
            fleet,
            authorization,
            verified: (0..targets.len()).map(|_| AtomicBool::new(false)).collect(),
            measured: u64::from(trim)..u64::from(seconds - trim),
            targets,
            up: origin::payload(up),
            down,
            expected: origin::payload(down - 8),
            rate: rate.into(),
            total,
            schedule: Schedule::new(relay, relays),
            started: Instant::now(),
            http1: tls(b"http/1.1")?,
            http2: tls(b"h2")?,
        };
        if load.targets.is_empty() {
            return Err("no exits to call".into());
        }
        let mut connections = Vec::new();
        let mut shared = None;
        let owns = load.targets.iter().any(|it| matches!(it, Target::Own(..)));
        for index in 0..(callers / relays as usize) {
            if owns && index % PER_CONNECTION == 0 {
                shared = Some(connect_http2(&load, index / PER_CONNECTION).await?);
            }
            let one = Caller {
                index,
                public: None,
                own: shared.clone(),
            };
            connections.push(one);
        }
        prepared.push((load, connections));
    }
    if relays > 1 {
        distinct(prepared.iter().flat_map(|(load, _)| &load.targets))?;
    }
    // Prepare and connect every caller before fixing one common clock.
    let started = Instant::now() + Duration::from_secs(1);
    let mut running = Vec::with_capacity(callers);
    let mut loads = Vec::new();
    for (mut load, connections) in prepared {
        load.started = started;
        let load = Arc::new(load);
        for one in connections {
            running.push(tokio::spawn(caller(load.clone(), one)));
        }
        loads.push(load);
    }
    let mut results = Results::default();
    for one in running {
        let one = one.await?;
        results.elapsed = results.elapsed.max(one.elapsed);
        results.micros.extend(one.micros);
        results.queue_micros.extend(one.queue_micros);
        results.request_micros.extend(one.request_micros);
        for (failure, count) in one.failures {
            *results.failures.entry(failure).or_default() += count;
        }
        for (second, count) in one.seconds {
            *results.seconds.entry(second).or_default() += count;
        }
    }
    let completions = results.completions(seconds);
    let steady = interior(&completions);
    let late: u64 = results
        .seconds
        .range(u64::from(seconds)..)
        .map(|(_, n)| n)
        .sum();
    println!(
        "{}",
        json!({
            "host_relays": relays,
            "worker_span": arguments.get("worker-span", 0_usize)?,
            "targets": loads.iter().map(|load| load.targets.len()).sum::<usize>(),
            "verified_targets": loads.iter().flat_map(|load| &load.verified)
                .filter(|seen| seen.load(Ordering::Relaxed)).count(),
            "trim_seconds": trim,
            "rate": rate,
            "up": up,
            "down": down,
            "asked": total,
            "answered": results.micros.len(),
            "failures": results.failures,
            "seconds": results.elapsed.as_secs_f64(),
            "milliseconds": latency_ms(&mut results.micros),
            "schedule_delay_ms": latency_ms(&mut results.queue_micros),
            "request_ms": latency_ms(&mut results.request_micros),
            "completed_per_second": completions,
            "answered_after_window": late,
            "slowest_second_range": steady.map(|_| json!({"start": 1, "end_exclusive": seconds - 1})),
            "slowest_second": steady.and_then(|counts| counts.iter().min()),
        })
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interleaving_visits_every_worker_before_repeating_and_keeps_short_tails() {
        let rows: Vec<_> = (0..8).collect();
        assert_eq!(interleave(rows.clone(), 3), [0, 3, 6, 1, 4, 7, 2, 5]);
        assert_eq!(interleave(rows.clone(), 4), [0, 4, 1, 5, 2, 6, 3, 7]);
        for span in [0, 1, 8, usize::MAX] {
            assert_eq!(interleave(rows.clone(), span), rows);
        }
        assert!(interleave(Vec::<u8>::new(), 3).is_empty());
    }

    #[test]
    fn relay_schedules_partition_one_clock_and_cycle_every_destination() {
        let mut global = Vec::new();
        for relay in 0..4 {
            let schedule = Schedule::new(relay, 4);
            let mut local = Vec::new();
            while let Some((index, slot)) = schedule.offer(23, 3) {
                assert_eq!(index % 4, u64::from(relay));
                global.push(index);
                local.push(slot);
            }
            assert_eq!(&local[..5], &[0, 1, 2, 0, 1]);
        }
        global.sort_unstable();
        assert_eq!(global, (0..23).collect::<Vec<_>>());
    }

    #[test]
    fn relay_directories_split_evenly_and_share_no_device() -> Result<(), Failure> {
        let args = Arguments {
            directory: "host".into(),
            values: [("ws".to_owned(), "20000".to_owned())].into(),
        };
        let each = relay_arguments(&args, 3, 4)?;
        assert_eq!(each.directory, args.directory.join("relay-3"));
        assert_eq!(each.get("ws", 0_u32)?, 5000);
        assert!(relay_arguments(&args, 0, 3).is_err());
        let first = [Target::Own("same".into(), "one".into())];
        let second = [Target::Own("same".into(), "two".into())];
        assert!(distinct(first.iter().chain(&second)).is_err());
        Ok(())
    }

    #[test]
    fn caller_checks_distinct_devices_and_never_needs_their_credentials() -> Result<(), Failure> {
        let dir = tempfile::tempdir()?;
        let arguments = Arguments {
            directory: dir.path().to_owned(),
            values: [("ws".to_owned(), "2".to_owned())].into(),
        };
        let path = dir.path().join(targets_file(Kind::WebSocket));
        let row = |device: &str, service: &str| {
            serde_json::to_string(&Target::Own(device.into(), service.into())).unwrap()
        };
        let one = row("first", "alpha");
        std::fs::write(&path, &one)?;
        assert!(targets(&arguments).is_err());
        std::fs::write(&path, format!("{one}\n{}", row("first", "beta")))?;
        assert!(targets(&arguments).is_err());
        std::fs::write(&path, format!("{one}\n{}", row("second", "beta")))?;
        assert_eq!(targets(&arguments)?.len(), 2);
        Ok(())
    }

    #[test]
    fn caller_can_still_read_a_legacy_manifest() -> Result<(), Failure> {
        let dir = tempfile::tempdir()?;
        let arguments = Arguments {
            directory: dir.path().to_owned(),
            values: [("t3".to_owned(), "1".to_owned())].into(),
        };
        let row = Exit::T3 {
            name: "fixture".into(),
            token: "synthetic".into(),
        };
        std::fs::write(
            dir.path().join(crate::exits_file(Kind::T3)),
            serde_json::to_vec(&row)?,
        )?;
        assert!(
            matches!(&targets(&arguments)?[..],[Target::Public(address)] if address.starts_with("fixture--"))
        );
        Ok(())
    }

    #[test]
    fn latency_starts_when_due_but_only_verified_completions_fill_buckets() {
        let mut results = Results::default();
        let start = Instant::now();
        let due = start + Duration::from_millis(750);
        results.record(
            start,
            due,
            start + Duration::from_secs(1),
            start + Duration::from_secs(2),
            true,
        );
        results.record(
            start,
            due,
            start + Duration::from_secs(1),
            start + Duration::from_secs(3),
            false,
        );
        assert_eq!(results.micros, [1_250_000]);
        assert_eq!(results.queue_micros, [250_000]);
        assert_eq!(results.request_micros, [1_000_000]);
        assert_eq!(results.completions(4), [0, 0, 1, 0]);
        assert_eq!(results.elapsed, Duration::from_secs(3));
    }

    #[test]
    fn missing_seconds_count_as_zero_and_drain_never_fills_them() {
        let mut results = Results::default();
        results
            .seconds
            .extend([(0, 1), (1, 10_100), (3, 10_200), (4, 2), (5, 500)]);
        let completed = results.completions(5);
        assert_eq!(completed, [1, 10_100, 0, 10_200, 2]);
        let steady = interior(&completed).unwrap();
        assert_eq!(steady, [10_100, 0, 10_200]);
        assert_eq!(steady.iter().min(), Some(&0));
        assert_eq!(interior(&[1, 10_000, 1]), Some(&[10_000][..]));
        assert_eq!(interior(&[1, 2]), None);
        assert_eq!(interior(&[1]), None);
    }

    #[test]
    fn whole_answer_checks_number_count_size_and_every_byte() {
        let rest = origin::payload(512);
        let mut body = (100_u64 ^ 7).to_be_bytes().to_vec();
        body.extend_from_slice(&rest);
        assert!(whole(&body, 100, 520, &rest, 7));
        assert!(!whole(&body, 100, 520, &rest, 8));
        assert!(!whole(&body, 101, 520, &rest, 7));
        assert!(!whole(&body[..519], 100, 520, &rest, 7));
        assert!(!whole(&body[..7], 100, 7, &[], 7));
        body[519] ^= 1;
        assert!(!whole(&body, 100, 520, &rest, 7));
    }
}
