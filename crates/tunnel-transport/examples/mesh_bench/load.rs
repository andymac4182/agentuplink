//! What the two relays do: the owner's answers, the ingress's load, and the
//! measurements.

use std::{
    collections::HashMap,
    fmt::Write as _,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use tokio::{
    task::JoinSet,
    time::{Instant, sleep, sleep_until},
};

use crate::{
    Error, Options,
    carrier::{Client, Receive, Send, record_bytes},
};

/// A forwarded request starts with one record naming who asks and for what:
/// about this many bytes of JSON for a consumer stream.
const ENVELOPE: usize = 1_200;

fn parse(text: &str) -> HashMap<String, String> {
    text.split([',', '&'])
        .filter_map(|part| part.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

fn number(values: &HashMap<String, String>, key: &str, default: u64) -> u64 {
    values
        .get(key)
        .map_or(default, |value| value.parse().expect("a number"))
}

/// The owner's side of one exchange. The response head was already sent.
pub async fn answer(uri: &str, mut send: Send, mut receive: Receive) -> Result<(), Error> {
    let path = uri.split_once("localhost").map_or(uri, |(_, path)| path);
    let (route, query) = path.split_once('?').unwrap_or((path, ""));
    let query = parse(query);
    let record = Bytes::from(vec![0x5a_u8; record_bytes()]);
    match route {
        // Read the whole request, then answer with `out` bytes.
        "/call" => {
            while receive.receive().await?.is_some() {}
            let mut left = number(&query, "out", 1_024) as usize;
            while left > 0 {
                let part = left.min(record.len());
                send.send(record.slice(..part)).await?;
                left -= part;
            }
            send.finish().await
        }
        // Read at most `rate` bytes a second (0: as fast as they come).
        "/up" => {
            let rate = number(&query, "rate", 0);
            while let Some(part) = receive.receive().await? {
                if rate > 0 {
                    sleep(Duration::from_secs_f64(part.len() as f64 / rate as f64)).await;
                }
            }
            send.finish().await
        }
        // Send until the ingress has had enough.
        "/down" => loop {
            send.send(record.clone()).await?;
        },
        "/echo" => {
            while let Some(part) = receive.receive().await? {
                send.send(part).await?;
            }
            send.finish().await
        }
        _ => send.finish().await,
    }
}

/// What the processes and the machine used so far, in clock ticks.
#[derive(Clone, Copy, Default)]
struct Processor {
    client: u64,
    server: u64,
    machine: u64,
}

const TICKS: f64 = 100.0;

fn process_ticks(pid: &str) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|text| {
            let fields: Vec<&str> = text.rsplit_once(')')?.1.split_whitespace().collect();
            Some(fields.get(11)?.parse::<u64>().ok()? + fields.get(12)?.parse::<u64>().ok()?)
        })
        .unwrap_or(0)
}

impl Processor {
    fn now(server: &str) -> Self {
        let machine = std::fs::read_to_string("/proc/stat").unwrap_or_default();
        let fields: Vec<u64> = machine
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .skip(1)
            .filter_map(|field| field.parse().ok())
            .collect();
        // Everything but idle, waiting for a disk, and time taken by the host.
        let machine = fields
            .iter()
            .enumerate()
            .filter(|(index, _)| !matches!(index, 3 | 4 | 7..))
            .map(|(_, ticks)| ticks)
            .sum();
        Self {
            client: process_ticks("self"),
            server: process_ticks(server),
            machine,
        }
    }

    fn seconds_since(self, start: Self) -> (f64, f64, f64) {
        (
            (self.client - start.client) as f64 / TICKS,
            (self.server.saturating_sub(start.server)) as f64 / TICKS,
            (self.machine - start.machine) as f64 / TICKS,
        )
    }
}

fn memory_kib(pid: &str) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap_or_default()
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|value| value.split_whitespace().next()?.parse().ok())
        .unwrap_or(0)
}

/// Pages the kernel holds for TCP buffers on the whole machine.
fn tcp_memory_kib() -> u64 {
    std::fs::read_to_string("/proc/net/sockstat")
        .unwrap_or_default()
        .lines()
        .find(|line| line.starts_with("TCP:"))
        .and_then(|line| line.rsplit(' ').next()?.parse::<u64>().ok())
        .unwrap_or(0)
        * 4
}

/// The part of a phase that counts.
#[derive(Clone, Copy)]
struct Window {
    start: Instant,
    end: Instant,
}

impl Window {
    fn holds(self, at: Instant) -> bool {
        at >= self.start && at < self.end
    }

    fn seconds(self) -> f64 {
        (self.end - self.start).as_secs_f64()
    }
}

#[derive(Default)]
struct Outcome {
    /// Microseconds, one per finished operation in the window.
    delays: Vec<u32>,
    bytes: u64,
    errors: u64,
    first_error: Option<String>,
}

impl Outcome {
    fn merge(&mut self, other: Self) {
        self.delays.extend(other.delays);
        self.bytes += other.bytes;
        self.errors += other.errors;
        if self.first_error.is_none() {
            self.first_error = other.first_error;
        }
    }

    fn failed(&mut self, error: &Error) {
        self.errors += 1;
        if self.first_error.is_none() {
            self.first_error = Some(error.to_string().replace(['"', '\\'], "'"));
        }
    }

    fn json(mut self, name: &str, window: Window) -> String {
        self.delays.sort_unstable();
        let at = |part: f64| {
            let last = self.delays.len().saturating_sub(1);
            self.delays
                .get(((last as f64) * part).round() as usize)
                .map_or(0.0, |micros| f64::from(*micros) / 1_000.0)
        };
        let mut text = format!(
            "{{\"load\":\"{name}\",\"done\":{},\"per_second\":{:.2},\"p50_ms\":{:.3},\
             \"p95_ms\":{:.3},\"p99_ms\":{:.3},\"max_ms\":{:.3},\"mb_per_second\":{:.3},\"errors\":{}",
            self.delays.len(),
            self.delays.len() as f64 / window.seconds(),
            at(0.50),
            at(0.95),
            at(0.99),
            at(1.0),
            self.bytes as f64 / 1e6 / window.seconds(),
            self.errors,
        );
        if let Some(error) = &self.first_error {
            let _ = write!(text, ",\"error\":\"{error}\"");
        }
        text.push('}');
        text
    }
}

struct Bodies {
    envelope: Bytes,
    record: Bytes,
}

async fn call(
    client: &Client,
    bodies: &Bodies,
    path: &str,
    input: usize,
    wait_for_head: bool,
) -> Result<u64, Error> {
    let mut exchange = client.open(path).await?;
    exchange.send.send(bodies.envelope.clone()).await?;
    if wait_for_head {
        exchange.receive.head().await?;
    }
    let mut left = input;
    while left > 0 {
        let part = left.min(bodies.record.len());
        exchange.send.send(bodies.record.slice(..part)).await?;
        left -= part;
    }
    exchange.send.finish().await?;
    if !wait_for_head {
        exchange.receive.head().await?;
    }
    let mut bytes = input as u64;
    while let Some(part) = exchange.receive.receive().await? {
        bytes += part.len() as u64;
    }
    Ok(bytes)
}

/// `call`: small requests, `c` at a time, or `rate` a second on a fixed
/// schedule. With a rate, delay counts from when the request was due.
async fn calls(
    client: Arc<Client>,
    bodies: Arc<Bodies>,
    options: HashMap<String, String>,
    window: Window,
) -> Outcome {
    let input = number(&options, "in", 256) as usize;
    let output = number(&options, "out", 1_024);
    let wait = number(&options, "wait", 1) == 1;
    let rate = number(&options, "rate", 0);
    let path = Arc::new(format!("/call?out={output}"));
    let mut outcome = Outcome::default();
    let mut tasks = JoinSet::new();
    if rate == 0 {
        for _ in 0..number(&options, "c", 32) {
            let (client, bodies, path) = (client.clone(), bodies.clone(), path.clone());
            tasks.spawn(async move {
                let mut outcome = Outcome::default();
                while Instant::now() < window.end {
                    let began = Instant::now();
                    match call(&client, &bodies, &path, input, wait).await {
                        Ok(bytes) => {
                            if window.holds(Instant::now()) {
                                outcome.delays.push(began.elapsed().as_micros() as u32);
                                outcome.bytes += bytes;
                            }
                        }
                        Err(error) => {
                            outcome.failed(&error);
                            sleep(Duration::from_millis(5)).await;
                        }
                    }
                }
                outcome
            });
        }
    } else {
        let gap = Duration::from_secs_f64(1.0 / rate as f64);
        let mut due = Instant::now();
        while due < window.end {
            sleep_until(due).await;
            while due <= Instant::now() && due < window.end {
                let (client, bodies, path) = (client.clone(), bodies.clone(), path.clone());
                tasks.spawn(async move {
                    let mut outcome = Outcome::default();
                    match call(&client, &bodies, &path, input, wait).await {
                        Ok(bytes) => {
                            if window.holds(due) {
                                outcome.delays.push(due.elapsed().as_micros() as u32);
                                outcome.bytes += bytes;
                            }
                        }
                        Err(error) => outcome.failed(&error),
                    }
                    outcome
                });
                due += gap;
            }
            while let Some(Ok(done)) = tasks.try_join_next() {
                outcome.merge(done);
            }
        }
    }
    while let Some(done) = tasks.join_next().await {
        outcome.merge(done.expect("a call task"));
    }
    outcome
}

/// `bulk`: `k` streams that move data for the whole phase. `dir=up` or
/// `down`. With `rate`, the owner reads that slowly.
async fn bulk(
    client: Arc<Client>,
    bodies: Arc<Bodies>,
    options: HashMap<String, String>,
    window: Window,
) -> Outcome {
    let down = options
        .get("dir")
        .is_none_or(|direction| direction == "down");
    let rate = number(&options, "rate", 0);
    let moved = Arc::new(AtomicU64::new(0));
    let mut tasks = JoinSet::new();
    for _ in 0..number(&options, "k", 1) {
        let (client, bodies, moved) = (client.clone(), bodies.clone(), moved.clone());
        tasks.spawn(async move {
            let mut outcome = Outcome::default();
            while Instant::now() < window.end {
                let moving = async {
                    let path = if down {
                        "/down".to_owned()
                    } else {
                        format!("/up?rate={rate}")
                    };
                    let mut exchange = client.open(&path).await?;
                    exchange.send.send(bodies.envelope.clone()).await?;
                    exchange.receive.head().await?;
                    loop {
                        let bytes = if down {
                            let Some(part) = exchange.receive.receive().await? else {
                                return Ok::<_, Error>(());
                            };
                            part.len()
                        } else {
                            exchange.send.send(bodies.record.clone()).await?;
                            bodies.record.len()
                        };
                        moved.fetch_add(bytes as u64, Ordering::Relaxed);
                    }
                };
                tokio::select! {
                    result = moving => {
                        if let Err(error) = result {
                            outcome.failed(&error);
                            sleep(Duration::from_millis(20)).await;
                        }
                    }
                    _ = sleep_until(window.end) => {}
                }
            }
            outcome
        });
    }
    sleep_until(window.start).await;
    let before = moved.load(Ordering::Relaxed);
    sleep_until(window.end).await;
    let mut outcome = Outcome {
        bytes: moved.load(Ordering::Relaxed) - before,
        ..Outcome::default()
    };
    while let Some(done) = tasks.join_next().await {
        outcome.merge(done.expect("a bulk task"));
    }
    outcome
}

/// `echo`: `n` long-lived streams, each sending `size` bytes every `every`
/// milliseconds and waiting for them back.
async fn echo(client: Arc<Client>, options: HashMap<String, String>, window: Window) -> Outcome {
    let size = number(&options, "size", 512) as usize;
    let every = Duration::from_millis(number(&options, "every", 1_000));
    let streams = number(&options, "n", 100);
    let opened = Instant::now();
    let mut tasks = JoinSet::new();
    for index in 0..streams {
        let client = client.clone();
        tasks.spawn(async move {
            let mut outcome = Outcome::default();
            let message = Bytes::from(vec![0x42_u8; size]);
            let mut due = opened + every.mul_f64(index as f64 / streams as f64);
            while due < window.end {
                let talking = async {
                    let mut exchange = client.open("/echo").await?;
                    exchange.receive.head().await?;
                    while due < window.end {
                        sleep_until(due).await;
                        let began = Instant::now();
                        exchange.send.send(message.clone()).await?;
                        let mut left = size;
                        while left > 0 {
                            let part = exchange.receive.receive().await?.ok_or("ended")?;
                            left -= part.len();
                        }
                        if window.holds(began) {
                            outcome.delays.push(began.elapsed().as_micros() as u32);
                            outcome.bytes += 2 * size as u64;
                        }
                        due += every;
                    }
                    exchange.send.finish().await?;
                    while exchange.receive.receive().await?.is_some() {}
                    Ok::<_, Error>(())
                };
                if let Err(error) = talking.await {
                    outcome.failed(&error);
                    sleep(Duration::from_millis(20)).await;
                    due = due.max(Instant::now());
                }
            }
            outcome
        });
    }
    let mut outcome = Outcome::default();
    while let Some(done) = tasks.join_next().await {
        outcome.merge(done.expect("an echo task"));
    }
    outcome
}

/// `transfer`: `n` transfers of `bytes`, one after another. Delay is each
/// one's whole time.
async fn transfer(
    client: Arc<Client>,
    bodies: Arc<Bodies>,
    options: HashMap<String, String>,
) -> (Outcome, Window) {
    let bytes = number(&options, "bytes", 10_000_000);
    let down = options
        .get("dir")
        .is_none_or(|direction| direction == "down");
    let (input, output) = if down { (0, bytes) } else { (bytes, 0) };
    let path = format!("/call?out={output}");
    let mut outcome = Outcome::default();
    let start = Instant::now();
    for _ in 0..number(&options, "n", 3) {
        let began = Instant::now();
        match call(&client, &bodies, &path, input as usize, true).await {
            Ok(moved) => {
                outcome.delays.push(began.elapsed().as_micros() as u32);
                outcome.bytes += moved;
            }
            Err(error) => outcome.failed(&error),
        }
        sleep(Duration::from_millis(number(&options, "pause", 0))).await;
    }
    let window = Window {
        start,
        end: Instant::now(),
    };
    (outcome, window)
}

/// `setup`: a new pool and one small call on it, `n` times.
async fn setup(
    options: &Options,
    bodies: &Bodies,
    phase: &HashMap<String, String>,
) -> Result<(Outcome, Window), Error> {
    let mut outcome = Outcome::default();
    let start = Instant::now();
    for _ in 0..number(phase, "n", 20) {
        let client = Client::new(options, options.text("peer", "").parse()?)?;
        let began = Instant::now();
        match call(&client, bodies, "/call?out=1024", 256, false).await {
            Ok(_) => outcome.delays.push(began.elapsed().as_micros() as u32),
            Err(error) => outcome.failed(&error),
        }
        client.drop_connections(true).await;
    }
    let window = Window {
        start,
        end: Instant::now(),
    };
    Ok((outcome, window))
}

pub async fn run(options: &Options, phases: &[String]) -> Result<(), Error> {
    let bodies = Arc::new(Bodies {
        envelope: Bytes::from(vec![0x61_u8; ENVELOPE]),
        record: Bytes::from(vec![0x62_u8; record_bytes()]),
    });
    let server = options.text("server-pid", "0");
    // Several relays: this one spreads its load over every `--peer`.
    let peers = options.text("peer", "");
    let mut clients = Vec::new();
    for peer in peers.split(',') {
        clients.push(Arc::new(Client::new(options, peer.parse()?)?));
    }
    for client in &clients {
        client.warm().await?;
        call(client, &bodies, "/call?out=1024", 256, true).await?;
    }
    for phase in phases {
        let seconds = phase
            .split('+')
            .map(|load| number(&parse(load), "dur", 5))
            .max()
            .unwrap_or(5);
        let warm = phase
            .split('+')
            .map(|load| number(&parse(load), "warm", 1_000))
            .max()
            .unwrap_or(1_000);
        let start = Instant::now() + Duration::from_millis(warm);
        let window = Window {
            start,
            end: start + Duration::from_secs(seconds),
        };
        let mut loads = JoinSet::new();
        let whole = Processor::now(&server);
        let whole_start = Instant::now();
        for (index, load) in phase.split('+').enumerate() {
            let name = load.split(',').next().unwrap_or("").trim().to_owned();
            let values = parse(load);
            let bodies = bodies.clone();
            // `on=1` runs a load on the second peer's connections alone.
            let on = values.get("on").and_then(|on| on.parse::<usize>().ok());
            for (_, client) in clients
                .iter()
                .enumerate()
                .filter(|(place, _)| on.is_none_or(|on| on == *place))
            {
                let (client, name, values, bodies) =
                    (client.clone(), name.clone(), values.clone(), bodies.clone());
                let options = options.clone();
                loads.spawn(async move {
                    let (outcome, window) = match name.as_str() {
                        "call" => (calls(client, bodies, values, window).await, window),
                        "bulk" => (bulk(client, bodies, values, window).await, window),
                        "echo" => (echo(client, values, window).await, window),
                        "transfer" => transfer(client, bodies, values).await,
                        "setup" => setup(&options, &bodies, &values).await.expect("setup"),
                        // Close every connection `at` milliseconds in.
                        "drop" => {
                            sleep_until(
                                window.start + Duration::from_millis(number(&values, "at", 0)),
                            )
                            .await;
                            client.drop_connections(true).await;
                            (Outcome::default(), window)
                        }
                        name => panic!("unknown load {name}"),
                    };
                    (index, name, outcome, window)
                });
            }
        }
        let timed = !phase.starts_with("transfer") && !phase.starts_with("setup");
        let (before, during) = if timed {
            sleep_until(window.start).await;
            let before = Processor::now(&server);
            sleep_until(window.end).await;
            (before, Some(Processor::now(&server)))
        } else {
            (whole, None)
        };
        let memory = (memory_kib("self"), memory_kib(&server), tcp_memory_kib());
        let mut results: Vec<Option<(String, Outcome, Window)>> =
            (0..phase.split('+').count()).map(|_| None).collect();
        while let Some(done) = loads.join_next().await {
            let (index, name, outcome, window) = done?;
            match &mut results[index] {
                Some((_, total, _)) => total.merge(outcome),
                slot => *slot = Some((name, outcome, window)),
            }
        }
        let (used, elapsed) = match during {
            Some(during) => (during, window.seconds()),
            None => (Processor::now(&server), whole_start.elapsed().as_secs_f64()),
        };
        let (client_seconds, server_seconds, machine_seconds) = used.seconds_since(before);
        let loads: Vec<String> = results
            .into_iter()
            .flatten()
            .map(|(name, outcome, window)| outcome.json(&name, window))
            .collect();
        println!(
            "{{\"mode\":\"{}\",\"phase\":\"{phase}\",\"seconds\":{elapsed:.3},\
             \"client_cpu_s\":{client_seconds:.3},\"server_cpu_s\":{server_seconds:.3},\
             \"machine_cpu_s\":{machine_seconds:.3},\"client_rss_kib\":{},\"server_rss_kib\":{},\
             \"tcp_kib\":{},\"dials\":{},\"loads\":[{}]}}",
            options.text("mode", "h3"),
            memory.0,
            memory.1,
            memory.2,
            clients
                .iter()
                .map(|client| client.dials.load(Ordering::Relaxed))
                .sum::<usize>(),
            loads.join(",")
        );
    }
    Ok(())
}
