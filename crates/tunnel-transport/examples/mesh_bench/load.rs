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
pub(super) const ENVELOPE: usize = 1_200;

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

// Per-request query parsing is part of the measured server path. Match
// the phase parser's last-value rule without building a map for one number.
fn query_number(query: &str, key: &str, default: u64) -> u64 {
    query
        .rsplit([',', '&'])
        .filter_map(|part| part.split_once('='))
        .find(|(name, _)| *name == key)
        .map_or(default, |(_, value)| value.parse().expect("a number"))
}

// Charge cumulative bytes against a single clock. Sleeping for one chunk
// at a time would apply the timer's rounding cost to every frame, which
// penalizes carriers that deliver more, smaller pieces of the same input.
async fn pace(start: Instant, bytes: u64, rate: u64) {
    let target = start + Duration::from_secs_f64(bytes as f64 / rate as f64);
    if target > Instant::now() {
        sleep_until(target).await;
    }
}

// A mismatch must be visible even when the successful response would
// be empty. Send the opposite length class so all carriers fail the
// client's reply check, including HTTP/1.1 where dropping can look like EOF.
fn reply_len(input: u64, output: u64, received: u64) -> u64 {
    if input.checked_add(ENVELOPE as u64) == Some(received) {
        output
    } else {
        u64::from(output == 0)
    }
}

/// The owner's side of one exchange. Include bytes consumed before the
/// response head, including any body coalesced into the envelope read.
pub async fn answer(
    uri: http::Uri,
    mut received: u64,
    mut send: Send,
    mut receive: Receive,
) -> Result<(), Error> {
    let route = uri.path();
    let query = uri.query().unwrap_or_default();
    // All responses use the same immutable fixture. Uploads and echoes
    // must not allocate or fill a 64 KiB download record.
    let record = Bytes::from_static(&[0x5a_u8; record_bytes()]);
    match route {
        // Read the whole request, then answer with `out` bytes.
        "/call" | "/seen" | "/done" => {
            // /done consumed the request FIN before it sent its status.
            if route != "/done" {
                while let Some(part) = receive.receive().await? {
                    received += part.len() as u64;
                }
            }
            let mut left = usize::try_from(reply_len(
                query_number(query, "in", 256),
                query_number(query, "out", 1_024),
                received,
            ))?;
            while left > 0 {
                let part = left.min(record.len());
                send.send(record.slice(..part)).await?;
                left -= part;
            }
            send.finish().await
        }
        // Read at most `rate` bytes a second (0: as fast as they come).
        "/up" => {
            let rate = query_number(query, "rate", 0);
            let start = Instant::now();
            let mut total = 0;
            while let Some(part) = receive.receive().await? {
                if rate > 0 {
                    total += part.len() as u64;
                    pace(start, total, rate).await;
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

    fn include(&mut self, other: Self) {
        self.start = self.start.min(other.start);
        self.end = self.end.max(other.end);
    }

    fn seconds(self) -> f64 {
        (self.end - self.start).as_secs_f64()
    }
}

#[derive(Default)]
struct Outcome {
    // Throughput counts completions in the window. For calls, latency
    // follows the cohort started (or due) in it, including slow tails.
    call_completions: u64,
    delays: Vec<u32>,
    bytes: u64,
    errors: u64,
    first_error: Option<String>,
}

impl Outcome {
    fn call_finished(&mut self, window: Window, due: Instant, end: Instant, bytes: u64) {
        if window.holds(end) {
            self.call_completions += 1;
            self.bytes += bytes;
        }
        if window.holds(due) {
            self.delays
                .push((end - due).as_micros().min(u128::from(u32::MAX)) as u32);
        }
    }

    fn merge(&mut self, other: Self) {
        self.call_completions += other.call_completions;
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
        let done = if name == "call" {
            self.call_completions
        } else {
            self.delays.len() as u64
        };
        self.delays.sort_unstable();
        let at = |part: f64| {
            let last = self.delays.len().saturating_sub(1);
            self.delays
                .get(((last as f64) * part).round() as usize)
                .map_or(0.0, |micros| f64::from(*micros) / 1_000.0)
        };
        let mut text = format!(
            "{{\"load\":\"{name}\",\"done\":{},\"latency_samples\":{},\"per_second\":{:.2},\"p50_ms\":{:.3},\
             \"p95_ms\":{:.3},\"p99_ms\":{:.3},\"max_ms\":{:.3},\"mb_per_second\":{:.3},\"errors\":{}",
            done,
            self.delays.len(),
            done as f64 / window.seconds(),
            at(0.50),
            at(0.95),
            at(0.99),
            at(1.0),
            self.bytes as f64 / 1e6 / window.seconds(),
            self.errors,
        );
        let _ = write!(
            text,
            ",\"bytes\":{},\"elapsed_ns\":{}",
            self.bytes,
            (window.end - window.start).as_nanos()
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

// The synthetic admission/response timing is independent of whether the
// caller waits for the status before sending the request body and FIN.
fn call_path(
    mode: &str,
    load: &str,
    options: &HashMap<String, String>,
) -> Result<&'static str, Error> {
    let wait = options.get("wait").map_or("1", String::as_str);
    if !matches!(wait, "0" | "1") {
        return Err("expected wait=0|1".into());
    }
    let Some(head) = options.get("head") else {
        return Ok("/call");
    };
    if !matches!(load, "call" | "transfer") {
        return Err("head applies only to call and transfer".into());
    }
    if !matches!(mode, "h3" | "http3" | "http2" | "http1") {
        return Err("head needs a production peer carrier".into());
    }
    match (head.as_str(), wait) {
        ("early", "0" | "1") => Ok("/call"),
        ("envelope", "0" | "1") => Ok("/seen"),
        ("final", "0") => Ok("/done"),
        ("final", "1") => Err("head=final requires wait=0 to send FIN before the status".into()),
        _ => Err("expected head=early|envelope|final and wait=0|1".into()),
    }
}

async fn call(
    client: &Client,
    bodies: &Bodies,
    path: &str,
    input: usize,
    output: u64,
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
    let mut received = 0;
    while let Some(part) = exchange.receive.receive().await? {
        received += part.len() as u64;
    }
    payload_bytes(input, output, received)
}

// Count application payload only. The envelope and protocol headers are
// separate from the explicit input/output sizes in the requested workload.
fn payload_bytes(input: usize, output: u64, received: u64) -> Result<u64, Error> {
    if received != output {
        return Err(format!("expected {output} reply bytes, received {received}").into());
    }
    (input as u64)
        .checked_add(received)
        .ok_or_else(|| "payload too large".into())
}

/// `call`: small requests, `c` at a time, or `rate` a second on a fixed
/// schedule. With a rate, delay counts from when the request was due.
async fn calls(
    client: Arc<Client>,
    bodies: Arc<Bodies>,
    options: HashMap<String, String>,
    window: Window,
    route: &str,
) -> Outcome {
    let input = number(&options, "in", 256) as usize;
    let output = number(&options, "out", 1_024);
    let wait = number(&options, "wait", 1) == 1;
    let rate = number(&options, "rate", 0);
    let path = Arc::new(format!("{route}?in={input}&out={output}"));
    let mut outcome = Outcome::default();
    let mut tasks = JoinSet::new();
    if rate == 0 {
        for _ in 0..number(&options, "c", 32) {
            let (client, bodies, path) = (client.clone(), bodies.clone(), path.clone());
            tasks.spawn(async move {
                let mut outcome = Outcome::default();
                while Instant::now() < window.end {
                    let began = Instant::now();
                    match call(&client, &bodies, &path, input, output, wait).await {
                        Ok(bytes) => {
                            outcome.call_finished(window, began, Instant::now(), bytes);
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
        assert!(
            !gap.is_zero(),
            "requested call rate exceeds clock precision"
        );
        let mut due = Instant::now();
        while due < window.end {
            if due > Instant::now() {
                sleep_until(due).await;
            } else {
                // Let enqueued calls run even when scheduling falls behind.
                tokio::task::yield_now().await;
            }
            let batch_end = Instant::now();
            while due <= batch_end && due < window.end {
                let (client, bodies, path) = (client.clone(), bodies.clone(), path.clone());
                tasks.spawn(async move {
                    let mut outcome = Outcome::default();
                    match call(&client, &bodies, &path, input, output, wait).await {
                        Ok(bytes) => {
                            outcome.call_finished(window, due, Instant::now(), bytes);
                        }
                        Err(error) => outcome.failed(&error),
                    }
                    outcome
                });
                due += gap;
            }
            while let Some(done) = tasks.try_join_next() {
                outcome.merge(done.expect("a paced call task"));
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
    assert!(!every.is_zero(), "echo period must be positive");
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
                        if due > Instant::now() {
                            sleep_until(due).await;
                        }
                        let began = Instant::now();
                        exchange.send.send(message.clone()).await?;
                        let mut left = size;
                        while left > 0 {
                            let part = exchange.receive.receive().await?.ok_or("ended")?;
                            left = left.checked_sub(part.len()).ok_or("oversize echo reply")?;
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

async fn pause_between(index: u64, pause: Duration) {
    if index > 0 && !pause.is_zero() {
        sleep(pause).await;
    }
}

/// `transfer`: `n` transfers of `bytes`, one after another. Delay is each
/// one's whole time.
async fn transfer(
    client: Arc<Client>,
    bodies: Arc<Bodies>,
    options: HashMap<String, String>,
    route: &str,
) -> (Outcome, Window) {
    let bytes = number(&options, "bytes", 10_000_000);
    let down = options
        .get("dir")
        .is_none_or(|direction| direction == "down");
    let (input, output) = if down { (0, bytes) } else { (bytes, 0) };
    let path = format!("{route}?in={input}&out={output}");
    // Same default as forwarded calls. With wait=0 the body and FIN can
    // leave before the response head reaches the sender.
    let wait = number(&options, "wait", 1) == 1;
    let pause = Duration::from_millis(number(&options, "pause", 0));
    let mut outcome = Outcome::default();
    let start = Instant::now();
    for index in 0..number(&options, "n", 3) {
        pause_between(index, pause).await;
        let began = Instant::now();
        match call(&client, &bodies, &path, input as usize, output, wait).await {
            Ok(moved) => {
                outcome.delays.push(began.elapsed().as_micros() as u32);
                outcome.bytes += moved;
            }
            Err(error) => outcome.failed(&error),
        }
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
        match call(&client, bodies, "/call?out=1024", 256, 1024, false).await {
            Ok(moved) => {
                outcome.delays.push(began.elapsed().as_micros() as u32);
                outcome.bytes += moved;
            }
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
        record: Bytes::from_static(&[0x62_u8; record_bytes()]),
    });
    let mode = options.text("mode", "h3");
    let server = options.text("server-pid", "0");
    // Several relays: this one spreads its load over every `--peer`.
    let peers = options.text("peer", "");
    let mut clients = Vec::new();
    for peer in peers.split(',') {
        clients.push(Arc::new(Client::new(options, peer.parse()?)?));
    }
    for client in &clients {
        client.warm().await?;
        call(client, &bodies, "/call?out=1024", 256, 1024, true).await?;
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
            let route = call_path(&mode, &name, &values)?;
            let bodies = bodies.clone();
            for client in &clients {
                let (client, name, values, bodies) =
                    (client.clone(), name.clone(), values.clone(), bodies.clone());
                let options = options.clone();
                loads.spawn(async move {
                    let (outcome, window) = match name.as_str() {
                        "call" => (calls(client, bodies, values, window, route).await, window),
                        "bulk" => (bulk(client, bodies, values, window).await, window),
                        "echo" => (echo(client, values, window).await, window),
                        "transfer" => transfer(client, bodies, values, route).await,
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
                Some((_, total, counted)) => {
                    // Concurrent finite transfers may finish at different
                    // times. Include the last peer to finish in the divisor.
                    counted.include(window);
                    total.merge(outcome);
                }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn upload_pacing_is_independent_of_chunk_boundaries() {
        let start = Instant::now();
        // 10 ms at 1 MB/s, split into 100 sub-millisecond reads.
        for bytes in (100..=10_000).step_by(100) {
            pace(start, bytes, 1_000_000).await;
        }
        let split = start.elapsed();
        let start = Instant::now();
        pace(start, 10_000, 1_000_000).await;
        assert!(split.abs_diff(start.elapsed()) <= Duration::from_millis(1));
        assert!(split >= Duration::from_millis(10));
    }

    #[test]
    fn truncated_or_oversized_uploads_fail_even_for_empty_replies() {
        for out in [0, 1, 1024] {
            for input in [0, 256, 4 * 1024 * 1024] {
                let full = ENVELOPE as u64 + input;
                let verify = |seen| payload_bytes(input as usize, out, reply_len(input, out, seen));
                assert!(verify(full - 1).is_err());
                assert!(verify(full + 1).is_err());
                assert_eq!(verify(full).unwrap(), input + out);
            }
        }
    }

    #[test]
    fn only_complete_reply_lengths_count_as_payload() {
        assert_eq!(payload_bytes(256, 1024, 1024).unwrap(), 1280);
        assert_eq!(payload_bytes(4096, 0, 0).unwrap(), 4096);
        assert!(payload_bytes(4096, 0, 1).is_err());
        assert!(payload_bytes(0, 4096, 4095).is_err());
        assert!(payload_bytes(0, 4096, 4097).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn transfer_pauses_only_between_operations() {
        let start = Instant::now();
        for index in 0..4 {
            pause_between(index, Duration::ZERO).await;
        }
        assert_eq!(start.elapsed(), Duration::ZERO);
        let gap = Duration::from_millis(10);
        for index in 0..4 {
            pause_between(index, gap).await;
        }
        assert_eq!(start.elapsed(), gap * 3);
    }

    #[test]
    fn a_final_head_cannot_be_a_precondition_of_fin() {
        for mode in ["http1", "http2", "http3"] {
            for load in ["call", "transfer"] {
                let route = |extra: &str| call_path(mode, load, &parse(extra));
                assert_eq!(route("").unwrap(), "/call");
                assert_eq!(route("head=early,wait=0").unwrap(), "/call");
                assert_eq!(route("head=envelope,wait=1").unwrap(), "/seen");
                assert_eq!(route("head=envelope,wait=0").unwrap(), "/seen");
                assert_eq!(route("head=final,wait=0").unwrap(), "/done");
                assert!(route("wait=2").is_err());
                assert!(route("head=final,wait=1").is_err());
                assert!(route("head=final").is_err());
                assert!(route("head=final,wait=2").is_err());
            }
        }
        assert!(call_path("h1", "call", &parse("head=final,wait=0")).is_err());
        assert!(call_path("http3", "bulk", &parse("head=final,wait=0")).is_err());
    }

    #[test]
    fn borrowed_query_options_match_phase_parser() {
        for query in [
            "",
            "out=1",
            "out=42&out=99",
            "out=9,rate=2&out=17",
            "rate=0",
            "timeout=5",
            "out=2&ignored",
        ] {
            for key in ["rate", "out"] {
                assert_eq!(
                    query_number(query, key, 1024),
                    number(&parse(query), key, 1024)
                );
            }
        }
    }

    #[test]
    fn sample_tail_latency_without_crediting_late_throughput() {
        let start = Instant::now() + Duration::from_millis(2);
        let end = start + Duration::from_secs(1);
        let window = Window { start, end };
        let mut total = Outcome::default();
        // Warmup spillover counts in throughput only.
        total.call_finished(window, start - Duration::from_millis(2), start, 10);
        let mut worker = Outcome::default();
        worker.call_finished(window, start, start + Duration::from_millis(1), 20);
        // Finishing exactly at end is outside the half-open interval.
        worker.call_finished(window, start, end, 40);
        worker.call_finished(window, end, end, 80);
        total.merge(worker);
        assert_eq!(total.call_completions, 2);
        assert_eq!(total.bytes, 30);
        assert_eq!(total.delays, [1_000, 1_000_000]);
    }

    #[test]
    fn finite_peer_windows_cover_first_start_to_last_end() {
        let start = Instant::now();
        let mut early = Window {
            start,
            end: start + Duration::from_secs(1),
        };
        let mut late = Window {
            start: start + Duration::from_millis(10),
            end: start + Duration::from_secs(2),
        };
        let original = early;
        early.include(late);
        late.include(original);
        assert_eq!(early.end - early.start, Duration::from_secs(2));
        assert_eq!(late.end - late.start, Duration::from_secs(2));
    }
}
