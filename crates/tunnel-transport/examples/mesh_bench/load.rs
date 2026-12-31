//! What the two relays do: the owner's answers, the ingress's load, and the
//! measurements.

mod admitted;
mod measured;

use mesh_transport::isolation::WorkClass;
use std::{
    collections::{BTreeMap, HashMap},
    fmt::Write as _,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use mesh_test_support::{
    measurement::{
        LoadModel, LogicalOperation, MAX_MEASUREMENT_OPERATIONS, MeasurementCollector,
        MeasurementPlan, MeasurementRecord, compare_matched,
    },
    qualification::{FixtureAvailability, FixtureRecord, RunMetadata},
};
use tokio::{
    task::JoinSet,
    time::{Instant, sleep, sleep_until},
};

use crate::{
    Error, Options,
    carrier::{Client, Exchange, OPERATION, Receive, Send, record_bytes},
    peer_measure::{self, Settings as PeerMeasureSettings},
};

/// A forwarded request starts with one record naming who asks and for what:
/// about this many bytes of JSON for a consumer stream.
pub(super) const ENVELOPE: usize = 1_200;
const REPLY_BYTE: u8 = 0x5a;
pub(super) const MAX_MEASURED_CALLERS: u64 = 4_096;
const MAX_MEASURED_CALL_TIMEOUT: Duration = Duration::from_secs(60);
const MEASURED_CALL_DRAIN_GRACE: Duration = Duration::from_secs(5);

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
    let record = Bytes::from_static(&[REPLY_BYTE; record_bytes()]);
    match route {
        // Read the whole request, then answer with `out` bytes.
        "/call" | "/seen" | "/done" => {
            // /done consumed the request FIN before it sent its status.
            if route != "/done" {
                while let Some(part) = receive.receive().await? {
                    verify_request_chunk(received, &part, 0x62)?;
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
                verify_request_chunk(total, &part, 0x62)?;
                if rate > 0 {
                    total += part.len() as u64;
                    pace(start, total, rate).await;
                } else {
                    total += part.len() as u64;
                }
            }
            send.finish().await
        }
        // Send until the ingress has had enough.
        "/down" => loop {
            send.send(record.clone()).await?;
        },
        "/echo" => {
            let mut received = 0;
            while let Some(part) = receive.receive().await? {
                verify_request_chunk(received, &part, 0x42)?;
                received += part.len() as u64;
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

/// Pages the kernel holds for one socket protocol on the whole machine.
fn socket_memory_kib(protocol: &str) -> u64 {
    std::fs::read_to_string("/proc/net/sockstat")
        .unwrap_or_default()
        .lines()
        .find(|line| line.starts_with(protocol))
        .and_then(|line| line.rsplit(' ').next()?.parse::<u64>().ok())
        .unwrap_or(0)
        * 4
}

fn tcp_memory_kib() -> u64 {
    socket_memory_kib("TCP:")
}

fn udp_memory_kib() -> u64 {
    socket_memory_kib("UDP:")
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
    warmup_completions: u64,
    drained_completions: u64,
    delays: Vec<u32>,
    bytes: u64,
    errors: u64,
    refusals: u64,
    timeouts: u64,
    admission_json: Option<String>,
    first_error: Option<String>,
    verified_replies: u64,
    verified_reply_bytes: u64,
    verified_requests: u64,
    verified_request_bytes: u64,
    measurement_operations: Vec<LogicalOperation>,
    peak_in_flight: u64,
    post_open: Option<PostOpenTotals>,
}

/// Aggregated phase timings for successful operations submitted in the
/// measurement window. Durations are sums, so reporting stays bounded by one
/// fixed-size record per load rather than retaining per-operation samples.
#[derive(Default)]
struct PostOpenTotals {
    successful_started_in_window: u64,
    configured_pause_ns: u128,
    head_upload_finish_total_ns: u128,
    reader_pause_actual_total_ns: u128,
    response_drain_verify_total_ns: u128,
}

impl PostOpenTotals {
    fn new(configured_pause_ns: u128) -> Self {
        Self {
            configured_pause_ns,
            ..Self::default()
        }
    }

    fn record(&mut self, sample: PostOpenSample) {
        self.successful_started_in_window = self.successful_started_in_window.saturating_add(1);
        self.head_upload_finish_total_ns = self
            .head_upload_finish_total_ns
            .saturating_add(sample.head_upload_finish_ns);
        self.reader_pause_actual_total_ns = self
            .reader_pause_actual_total_ns
            .saturating_add(sample.reader_pause_actual_ns);
        self.response_drain_verify_total_ns = self
            .response_drain_verify_total_ns
            .saturating_add(sample.response_drain_verify_ns);
    }

    fn merge(&mut self, other: Self) {
        debug_assert_eq!(self.configured_pause_ns, other.configured_pause_ns);
        self.successful_started_in_window = self
            .successful_started_in_window
            .saturating_add(other.successful_started_in_window);
        self.head_upload_finish_total_ns = self
            .head_upload_finish_total_ns
            .saturating_add(other.head_upload_finish_total_ns);
        self.reader_pause_actual_total_ns = self
            .reader_pause_actual_total_ns
            .saturating_add(other.reader_pause_actual_total_ns);
        self.response_drain_verify_total_ns = self
            .response_drain_verify_total_ns
            .saturating_add(other.response_drain_verify_total_ns);
    }
}

#[derive(Clone, Copy, Default)]
struct PostOpenSample {
    head_upload_finish_ns: u128,
    reader_pause_actual_ns: u128,
    response_drain_verify_ns: u128,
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
        self.warmup_completions += other.warmup_completions;
        self.drained_completions += other.drained_completions;
        self.delays.extend(other.delays);
        self.bytes += other.bytes;
        self.errors += other.errors;
        self.refusals += other.refusals;
        self.timeouts += other.timeouts;
        self.verified_replies += other.verified_replies;
        self.verified_reply_bytes += other.verified_reply_bytes;
        self.verified_requests += other.verified_requests;
        self.verified_request_bytes += other.verified_request_bytes;
        self.measurement_operations
            .extend(other.measurement_operations);
        self.peak_in_flight = self.peak_in_flight.max(other.peak_in_flight);
        if let Some(other_post_open) = other.post_open {
            if let Some(post_open) = &mut self.post_open {
                post_open.merge(other_post_open);
            } else {
                self.post_open = Some(other_post_open);
            }
        }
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

    fn verified_call(&mut self, input_bytes: usize, output_bytes: u64) {
        self.verified_replies += 1;
        self.verified_reply_bytes += output_bytes;
        self.verified_requests += 1;
        self.verified_request_bytes += input_bytes as u64;
    }

    fn json(
        mut self,
        name: &str,
        window: Window,
        measurement: Option<&MeasurementRecord>,
    ) -> String {
        let done = if name == "call" || self.admission_json.is_some() {
            self.call_completions
        } else {
            self.delays.len() as u64
        };
        // Measured records have one source of truth, including the minimum
        // sample rule. Keep the historical estimator for unmeasured loads.
        let (samples, percentiles) = if let Some(record) = measurement {
            let latency = &record.summary.latency;
            let summary = [
                latency.p50_ns,
                latency.p95_ns,
                latency.p99_ns,
                latency.worst_ns,
            ];
            (
                latency.sample_count,
                summary.map(|ns| {
                    ns.map_or_else(
                        || "null".to_owned(),
                        |value| format!("{:.6}", value as f64 / 1e6),
                    )
                }),
            )
        } else {
            self.delays.sort_unstable();
            let last = self.delays.len().saturating_sub(1);
            let values = [0.50, 0.95, 0.99, 1.0].map(|part| {
                let micros = self
                    .delays
                    .get(((last as f64) * part).round() as usize)
                    .copied()
                    .unwrap_or(0);
                format!("{:.3}", f64::from(micros) / 1_000.0)
            });
            (self.delays.len() as u64, values)
        };
        let [p50, p95, p99, maximum] = percentiles;
        let mut text = format!(
            "{{\"load\":\"{name}\",\"done\":{done},\"latency_samples\":{samples},\"per_second\":{:.2},\"p50_ms\":{p50},\
             \"p95_ms\":{p95},\"p99_ms\":{p99},\"max_ms\":{maximum},\"mb_per_second\":{:.3},\"errors\":{}",
            done as f64 / window.seconds(),
            self.bytes as f64 / 1e6 / window.seconds(),
            self.errors,
        );
        let _ = write!(
            text,
            ",\"bytes\":{},\"elapsed_ns\":{},\"verified_replies\":{},\
             \"verified_reply_bytes\":{},\"verified_requests\":{},\"verified_request_bytes\":{}",
            self.bytes,
            (window.end - window.start).as_nanos(),
            self.verified_replies,
            self.verified_reply_bytes,
            self.verified_requests,
            self.verified_request_bytes,
        );
        if let Some(error) = &self.first_error {
            let _ = write!(text, ",\"error\":\"{error}\"");
        }
        if let Some(fields) = self.admission_json {
            text.push_str(&fields);
        }
        if let Some(phases) = self.post_open {
            let _ = write!(
                text,
                ",\"post_open_phases\":{{\"successful_started_in_window\":{},\
                 \"configured_pause_per_operation_ns\":{},\
                 \"head_upload_finish_total_ns\":{},\"reader_pause_actual_total_ns\":{},\
                 \"reader_pause_oversleep_total_ns\":{},\
                 \"response_drain_verify_total_ns\":{}}}",
                phases.successful_started_in_window,
                phases.configured_pause_ns,
                phases.head_upload_finish_total_ns,
                phases.reader_pause_actual_total_ns,
                phases.reader_pause_actual_total_ns.saturating_sub(
                    phases
                        .configured_pause_ns
                        .saturating_mul(u128::from(phases.successful_started_in_window)),
                ),
                phases.response_drain_verify_total_ns,
            );
        }
        if let Some(measurement) = measurement {
            let _ = write!(
                text,
                ",\"warmup_completions\":{},\"drained_completions\":{}",
                self.warmup_completions, self.drained_completions,
            );
            text.push_str(",\"measurement\":");
            text.push_str(&measurement.to_json_line());
        }
        text.push('}');
        text
    }
}

struct CallRecorder {
    next_id: AtomicU64,
    in_flight: AtomicU64,
    peak_in_flight: AtomicU64,
}

impl CallRecorder {
    fn new() -> Self {
        Self {
            next_id: AtomicU64::new(0),
            in_flight: AtomicU64::new(0),
            peak_in_flight: AtomicU64::new(0),
        }
    }

    fn start(&self) -> Option<u64> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if id >= MAX_MEASUREMENT_OPERATIONS {
            return None;
        }
        let in_flight = self.in_flight.fetch_add(1, Ordering::Relaxed) + 1;
        self.peak_in_flight.fetch_max(in_flight, Ordering::Relaxed);
        Some(id)
    }

    fn finish(&self) {
        self.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

struct CallMeasurement {
    plan: MeasurementPlan,
    collector: MeasurementCollector,
    recorder: Arc<CallRecorder>,
    metadata: RunMetadata,
    fixture: FixtureRecord,
}

fn call_measurement(
    options: &Options,
    phase: &HashMap<String, String>,
    mode: &str,
    peer_count: usize,
    started_at: Instant,
    warmup: Duration,
    duration: Duration,
) -> Result<CallMeasurement, Error> {
    if number(phase, "rate", 0) != 0 {
        return Err("measurement reporting currently requires closed-loop call load".into());
    }
    let concurrency_per_peer = number(phase, "c", 32);
    let concurrency = concurrency_per_peer
        .checked_mul(u64::try_from(peer_count)?)
        .ok_or("measured call concurrency overflow")?;
    if concurrency > MAX_MEASURED_CALLERS {
        return Err(format!(
            "measured call concurrency exceeds the {MAX_MEASURED_CALLERS}-caller limit"
        )
        .into());
    }
    let input_bytes = number(phase, "in", 256);
    usize::try_from(input_bytes).map_err(|_| "measured call input does not fit this platform")?;
    let payload_bytes = input_bytes
        .checked_add(number(phase, "out", 1_024))
        .ok_or("measured call payload overflow")?;
    let timeout = warmup
        .checked_add(duration)
        .and_then(|duration| {
            duration
                .checked_add(MAX_MEASURED_CALL_TIMEOUT)?
                .checked_add(MEASURED_CALL_DRAIN_GRACE)
        })
        .ok_or("measured call timeout overflow")?;
    let mode = mode.to_owned();
    let repeat =
        u32::try_from(number(phase, "repeat", 0)).map_err(|_| "measurement repeat exceeds u32")?;
    let variant = phase
        .get("variant")
        .cloned()
        .unwrap_or_else(|| "unpaired".to_owned());
    let bulk = phase.contains_key("bytes") && phase.contains_key("dir");
    let peer_measurement = options.number("peer-measure", 0) == 1;
    let mut resource_limits = BTreeMap::from([
        (
            "max_operations".to_owned(),
            MAX_MEASUREMENT_OPERATIONS.to_string(),
        ),
        (
            "max_concurrent_callers".to_owned(),
            MAX_MEASURED_CALLERS.to_string(),
        ),
        (
            "max_call_timeout_ms".to_owned(),
            MAX_MEASURED_CALL_TIMEOUT.as_millis().to_string(),
        ),
        (
            "call_drain_grace_ms".to_owned(),
            MEASURED_CALL_DRAIN_GRACE.as_millis().to_string(),
        ),
        ("peer_client_count".to_owned(), peer_count.to_string()),
    ]);
    if peer_measurement {
        for (name, key) in [
            ("peer_active_stream_limit", "streams"),
            ("peer_queue_limit", "queue-slots"),
            ("peer_charged_byte_limit", "conn-window"),
            ("peer_rpc_slots", "rpc-slots"),
            ("peer_bulk_slots", "bulk-slots"),
        ] {
            resource_limits.insert(name.to_owned(), options.number(key, 0).to_string());
        }
        resource_limits.insert(
            "peer_isolation_enabled".to_owned(),
            options.number("isolation", 0).to_string(),
        );
        resource_limits.insert("peer_admission_source".to_owned(), "PeerClient".to_owned());
    }
    let plan = MeasurementPlan {
        scenario: if peer_measurement {
            "mesh-bench-actual-peer"
        } else if bulk {
            "mesh-bench-bulk"
        } else {
            "mesh-bench-call"
        }
        .to_owned(),
        operation_class: if peer_measurement && bulk {
            "actual_peer_bulk"
        } else if peer_measurement {
            "actual_peer_rpc"
        } else if bulk {
            "forwarded_peer_bulk"
        } else {
            "forwarded_peer_call"
        }
        .to_owned(),
        load: LoadModel::ClosedLoop { concurrency },
        warmup,
        duration,
        timeout,
        max_operations: MAX_MEASUREMENT_OPERATIONS,
        max_attempts_per_operation: 1,
        payload_bytes,
        connection_count: measured_connection_count(options, &mode, peer_count)?,
        connection_reuse: true,
        minimum_latency_samples: number(phase, "min-samples", 100),
        impairment: BTreeMap::new(),
        resource_limits,
        fixture_control: BTreeMap::from([
            (
                "head".to_owned(),
                phase
                    .get("head")
                    .cloned()
                    .unwrap_or_else(|| "early".to_owned()),
            ),
            (
                "wait".to_owned(),
                phase.get("wait").cloned().unwrap_or_else(|| "1".to_owned()),
            ),
        ]),
        match_id: phase.get("match").cloned(),
        variant,
        repeat,
    };
    let collector = MeasurementCollector::start_at(plan.clone(), started_at.into_std())
        .map_err(std::io::Error::other)?;
    let toolchain_default =
        std::env::var("RUSTUP_TOOLCHAIN").unwrap_or_else(|_| "unknown".to_owned());
    let metadata = RunMetadata {
        seed: options.number("seed", 0),
        revision: options.text("revision", "working-tree"),
        toolchain: options.text("toolchain", &toolchain_default),
        features: Vec::new(),
        environment: BTreeMap::from([
            ("os".to_owned(), std::env::consts::OS.to_owned()),
            ("arch".to_owned(), std::env::consts::ARCH.to_owned()),
            ("mode".to_owned(), mode),
            ("adapter".to_owned(), options.text("adapter", "relay")),
            ("peer_client_count".to_owned(), peer_count.to_string()),
            (
                "workers".to_owned(),
                options.number("workers", 2).to_string(),
            ),
        ]),
    };
    Ok(CallMeasurement {
        plan,
        collector,
        recorder: Arc::new(CallRecorder::new()),
        metadata,
        fixture: FixtureRecord {
            name: "configured_mesh_peer".to_owned(),
            required: true,
            status: FixtureAvailability::Available,
            reason: None,
        },
    })
}

fn measured_connection_count(
    options: &Options,
    mode: &str,
    peer_count: usize,
) -> Result<u64, Error> {
    let connections_per_peer = match mode {
        "h1" | "h1c" => options.number("conns", 128),
        "h2" | "h2c" => options.number("conns", 1),
        _ => 1,
    };
    connections_per_peer
        .checked_mul(u64::try_from(peer_count)?)
        .ok_or_else(|| "measured connection count overflow".into())
}

fn finish_call_measurement(
    mut measurement: CallMeasurement,
    operations: Vec<LogicalOperation>,
    peak_in_flight: u64,
) -> Result<MeasurementRecord, Error> {
    measurement.collector.observe_in_flight(peak_in_flight);
    for operation in operations {
        measurement
            .collector
            .record(operation)
            .map_err(std::io::Error::other)?;
    }
    let summary = measurement
        .collector
        .finish()
        .map_err(std::io::Error::other)?;
    Ok(MeasurementRecord::new(
        measurement.metadata,
        vec![measurement.fixture],
        measurement.plan,
        summary,
    )
    .map_err(std::io::Error::other)?)
}

fn matched_comparisons(records: Vec<MeasurementRecord>) -> (Vec<String>, Vec<String>) {
    let mut groups: BTreeMap<String, BTreeMap<String, Vec<MeasurementRecord>>> = BTreeMap::new();
    for record in records {
        let Some(match_id) = record.plan.match_id.clone() else {
            continue;
        };
        groups
            .entry(match_id)
            .or_default()
            .entry(record.plan.variant.clone())
            .or_default()
            .push(record);
    }
    let mut comparisons = Vec::new();
    let mut errors = Vec::new();
    for (match_id, variants) in groups {
        if variants.len() != 2 {
            errors.push(json_quote(&format!(
                "match {match_id} needs exactly two variants; found {}",
                variants.len()
            )));
            continue;
        }
        let mut variants = variants.into_values();
        let baseline = variants.next().expect("two variants were checked");
        let candidate = variants.next().expect("two variants were checked");
        match compare_matched(&baseline, &candidate) {
            Ok(comparison) => comparisons.push(comparison.to_json_line()),
            Err(error) => errors.push(json_quote(&format!("match {match_id}: {error}"))),
        }
    }
    (comparisons, errors)
}

fn json_quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            character if character.is_control() => {
                let _ = write!(quoted, "\\u{:04x}", character as u32);
            }
            character => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
}

fn append_json_array_field(row: &mut String, key: &str, values: &[String]) {
    if !row.ends_with('}') {
        return;
    }
    row.pop();
    let _ = write!(row, ",\"{key}\":[{}]}}", values.join(","));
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

async fn call<const VERIFY_PAYLOAD: bool>(
    client: &Client,
    bodies: &Bodies,
    path: &str,
    input: usize,
    output: u64,
    wait_for_head: bool,
) -> Result<u64, Error> {
    let exchange = client.open(path).await?;
    exchange_body::<VERIFY_PAYLOAD>(
        exchange,
        bodies,
        input,
        output,
        wait_for_head,
        Duration::ZERO,
        None,
    )
    .await
    .map(|(bytes, _)| bytes)
}

/// Run the existing exchange sequence, optionally timing its three post-open
/// spans. With no timestamp, this path performs no diagnostic clock reads.
async fn exchange_body<const VERIFY_PAYLOAD: bool>(
    mut exchange: Exchange,
    bodies: &Bodies,
    input: usize,
    output: u64,
    wait_for_head: bool,
    pause: Duration,
    opened_at: Option<Instant>,
) -> Result<(u64, Option<PostOpenSample>), Error> {
    let mut sample = opened_at.map(|_| PostOpenSample::default());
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
    if let (Some(opened_at), Some(sample)) = (opened_at, sample.as_mut()) {
        sample.head_upload_finish_ns = opened_at.elapsed().as_nanos();
    }
    if !pause.is_zero() {
        let pause_started = opened_at.map(|_| Instant::now());
        sleep(pause).await;
        if let (Some(pause_started), Some(sample)) = (pause_started, sample.as_mut()) {
            sample.reader_pause_actual_ns = pause_started.elapsed().as_nanos();
        }
    }
    let drain_started = opened_at.map(|_| Instant::now());
    let mut received = 0;
    while let Some(part) = exchange.receive.receive().await? {
        if VERIFY_PAYLOAD {
            verify_reply_chunk(&part)?;
        }
        received += part.len() as u64;
    }
    if let (Some(drain_started), Some(sample)) = (drain_started, sample.as_mut()) {
        sample.response_drain_verify_ns = drain_started.elapsed().as_nanos();
    }
    let bytes = payload_bytes(input, output, received)?;
    Ok((bytes, sample))
}

#[derive(Debug, thiserror::Error)]
#[error("synthetic request pattern differs at byte {offset}")]
struct RequestMismatch {
    offset: u64,
}

/// Verify the synthetic request envelope followed by its operation payload.
/// This is fixture validation, not a digest of user data.
pub(super) fn verify_request_chunk(
    offset: u64,
    chunk: &[u8],
    payload_byte: u8,
) -> Result<(), Error> {
    for (index, byte) in chunk.iter().enumerate() {
        let absolute = offset + index as u64;
        let expected = if absolute < ENVELOPE as u64 {
            0x61
        } else {
            payload_byte
        };
        if *byte != expected {
            return Err(Box::new(RequestMismatch { offset: absolute }));
        }
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
enum ReplyMismatch {
    #[error("expected {expected} reply bytes, received {received}")]
    Length { expected: u64, received: u64 },
    #[error("reply payload differs from the synthetic fixture")]
    Contents,
}

fn verify_reply_chunk(chunk: &[u8]) -> Result<(), ReplyMismatch> {
    if chunk.iter().all(|byte| *byte == REPLY_BYTE) {
        Ok(())
    } else {
        Err(ReplyMismatch::Contents)
    }
}

// Count application payload only. The envelope and protocol headers are
// separate from the explicit input/output sizes in the requested workload.
fn payload_bytes(input: usize, output: u64, received: u64) -> Result<u64, Error> {
    if received != output {
        return Err(Box::new(ReplyMismatch::Length {
            expected: output,
            received,
        }));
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
                    match call::<true>(&client, &bodies, &path, input, output, wait).await {
                        Ok(bytes) => {
                            let completed = Instant::now();
                            if window.holds(completed) {
                                outcome.verified_call(input, output);
                            }
                            outcome.call_finished(window, began, completed, bytes);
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
                    match call::<true>(&client, &bodies, &path, input, output, wait).await {
                        Ok(bytes) => {
                            let completed = Instant::now();
                            if window.holds(completed) {
                                outcome.verified_call(input, output);
                            }
                            outcome.call_finished(window, due, completed, bytes);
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
        match call::<true>(&client, &bodies, &path, input as usize, output, wait).await {
            Ok(moved) => {
                outcome.verified_call(input as usize, output);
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
        let client = Client::new(options, options.text("peer", "").parse()?, None)?;
        let began = Instant::now();
        match call::<true>(&client, bodies, "/call?out=1024", 256, 1024, false).await {
            Ok(moved) => {
                outcome.verified_call(256, 1024);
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

pub(super) async fn run(
    options: &Options,
    phases: &[String],
    peer_measure: Option<PeerMeasureSettings>,
) -> Result<(), Error> {
    let measure = match options.number("measure", 0) {
        0 => false,
        1 => true,
        _ => return Err("--measure must be 0 or 1".into()),
    };
    let post_open_diagnostic = match options.number("post-open-diagnostic", 0) {
        0 => false,
        1 => true,
        _ => return Err("--post-open-diagnostic must be 0 or 1".into()),
    };
    if post_open_diagnostic && (!measure || peer_measure.is_none()) {
        return Err("--post-open-diagnostic requires --measure 1 and --peer-measure 1".into());
    }
    let bodies = Arc::new(Bodies {
        envelope: Bytes::from(vec![0x61_u8; ENVELOPE]),
        record: Bytes::from_static(&[0x62_u8; record_bytes()]),
    });
    let mode = options.text("mode", "h3");
    let adapter = options.text("adapter", "relay");
    if adapter == "standalone"
        && phases
            .iter()
            .flat_map(|phase| phase.split('+'))
            .any(|load| load.split(',').next() == Some("drop"))
    {
        return Err(
            "the standalone adapter comparison does not include reconnection phases".into(),
        );
    }
    let server = options.text("server-pid", "0");
    // Several relays: this one spreads its load over every `--peer`.
    let peers = options.text("peer", "");
    let mut clients = Vec::new();
    for peer in peers.split(',') {
        clients.push(Arc::new(Client::new(options, peer.parse()?, peer_measure)?));
    }
    for client in &clients {
        client.warm().await?;
        if peer_measure.is_none() {
            call::<true>(client, &bodies, "/call?out=1024", 256, 1024, true).await?;
        }
    }
    let mut matched_records = Vec::new();
    for (phase_index, phase) in phases.iter().enumerate() {
        let admission = if peer_measure.is_some() {
            None
        } else {
            admitted::Phase::from_options(options, &mode, clients.len(), phase)?
        };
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
        let warmup = Duration::from_millis(warm);
        let duration = Duration::from_secs(seconds);
        let start = Instant::now() + warmup;
        let phase_started = start - warmup;
        let window = Window {
            start,
            end: start + duration,
        };
        let measurement_started_at = if peer_measure.is_some() {
            start
        } else {
            phase_started
        };
        let measurement_warmup = if peer_measure.is_some() {
            Duration::ZERO
        } else {
            warmup
        };
        let mut loads = JoinSet::new();
        let whole = Processor::now(&server);
        let whole_start = Instant::now();
        let load_count = phase.split('+').count();
        let mut measurements: Vec<Option<CallMeasurement>> =
            (0..load_count).map(|_| None).collect();
        for (index, load) in phase.split('+').enumerate() {
            let name = load.split(',').next().unwrap_or("").trim().to_owned();
            let mut values = parse(load);
            let route = call_path(&mode, &name, &values)?;
            let recording =
                if measure && (name == "call" || admission.is_some() || peer_measure.is_some()) {
                    let (class, pause) = if name == "bulk" {
                        (WorkClass::Bulk, admitted::bulk_config(&mut values)?)
                    } else {
                        (WorkClass::Rpc, Duration::ZERO)
                    };
                    let measurement = call_measurement(
                        options,
                        &values,
                        &mode,
                        clients.len(),
                        measurement_started_at,
                        measurement_warmup,
                        duration,
                    )?;
                    let recording = if peer_measure.is_some() {
                        measured::Measured::peer(
                            class,
                            route,
                            &values,
                            pause,
                            post_open_diagnostic,
                            measurement.recorder.clone(),
                        )?
                    } else {
                        measured::Measured::new(
                            class,
                            route,
                            &values,
                            pause,
                            admission.clone(),
                            measurement.recorder.clone(),
                        )?
                    };
                    let recording = Arc::new(recording);
                    measurements[index] = Some(measurement);
                    Some(recording)
                } else {
                    None
                };
            let bodies = bodies.clone();
            for client in &clients {
                let (client, name, values, bodies) =
                    (client.clone(), name.clone(), values.clone(), bodies.clone());
                let options = options.clone();
                let recording = recording.clone();
                loads.spawn(async move {
                    let (outcome, window) = match name.as_str() {
                        "call" | "bulk" if recording.is_some() => {
                            let plan = recording.expect("measured load");
                            (plan.run(client, bodies, window).await, window)
                        }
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
        let mut results: Vec<Option<(String, Outcome, Window)>> =
            (0..load_count).map(|_| None).collect();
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
        let memory = (
            memory_kib("self"),
            memory_kib(&server),
            tcp_memory_kib(),
            udp_memory_kib(),
        );
        let peer_snapshot = if peer_measure.is_some() {
            let operations = |class: &str| {
                results
                    .iter()
                    .flatten()
                    .find(|(name, _, _)| name == class)
                    .map(|(_, result, _)| result.measurement_operations.as_slice())
                    .unwrap_or_default()
            };
            let overlap = admitted::overlap_count(operations("call"), operations("bulk"), window);
            Some(clients[0].peer_measurement_snapshot(overlap).await?)
        } else {
            None
        };
        let dials = peer_snapshot.as_ref().map_or_else(
            || clients.iter().map(|client| client.dials()).sum::<u64>(),
            |(links, _)| *links,
        );
        let phase_metrics = if let Some(phase) = &admission {
            let operations = |class: &str| {
                results
                    .iter()
                    .flatten()
                    .find(|(name, _, _)| name == class)
                    .map(|(_, result, _)| result.measurement_operations.as_slice())
                    .unwrap_or_default()
            };
            let overlap = admitted::overlap_count(operations("call"), operations("bulk"), window);
            Some(phase.report(dials, overlap)?)
        } else {
            None
        };
        let mut load_json = Vec::new();
        for (index, result) in results.into_iter().enumerate() {
            let Some((name, mut outcome, measured_window)) = result else {
                continue;
            };
            let measurement = if let Some(measurement) = measurements[index].take() {
                let operations = std::mem::take(&mut outcome.measurement_operations);
                if let Some(phase) = &admission {
                    let class = if name == "call" {
                        WorkClass::Rpc
                    } else {
                        WorkClass::Bulk
                    };
                    outcome.admission_json = Some(phase.metrics(class).json(
                        &operations,
                        outcome.refusals,
                        outcome.timeouts,
                    ));
                } else if peer_measure.is_some() {
                    outcome.admission_json = Some(peer_measure::load_queue_json(
                        &operations,
                        outcome.refusals,
                        outcome.timeouts,
                    ));
                }
                Some(finish_call_measurement(
                    measurement,
                    operations,
                    outcome.peak_in_flight,
                )?)
            } else {
                None
            };
            load_json.push(outcome.json(&name, measured_window, measurement.as_ref()));
            // An isolation trial runs a single variant in a fresh process.
            // The paired runner joins both native records after teardown.
            if admission.is_none()
                && peer_measure.is_none()
                && let Some(record) = measurement
                && record.plan.match_id.is_some()
            {
                matched_records.push(record);
            }
        }
        let loads = load_json.join(",");
        let peer_defaults = tunnel_transport::PeerTransportLimits::default();
        let connections_per_peer =
            options.number("conns", if mode.starts_with("h1") { 128 } else { 1 });
        let streams_per_connection =
            options.number("streams", peer_defaults.max_streams_per_connection as u64);
        let configured_connection_body_bytes = options.number("conn-window", 0);
        let connection_body_bytes = if configured_connection_body_bytes == 0 {
            peer_defaults.max_connection_body_bytes as u64
        } else {
            configured_connection_body_bytes
        };
        let resource_json = format!(
            "{{\"client_cpu_s\":{client_seconds:.3},\"server_cpu_s\":{server_seconds:.3},\
             \"machine_cpu_s\":{machine_seconds:.3},\"client_rss_kib\":{},\
             \"server_rss_kib\":{},\"host_tcp_kib\":{},\"host_udp_kib\":{}}}",
            memory.0, memory.1, memory.2, memory.3
        );
        let mut row = format!(
            "{{\"mode\":\"{}\",\"adapter\":\"{}\",\"phase\":\"{phase}\",\"seconds\":{elapsed:.3},\
             \"client_cpu_s\":{client_seconds:.3},\"server_cpu_s\":{server_seconds:.3},\
             \"machine_cpu_s\":{machine_seconds:.3},\"client_rss_kib\":{},\"server_rss_kib\":{},\
             \"tcp_kib\":{},\"udp_kib\":{},\"connections_per_peer\":{},\
             \"streams_per_connection\":{},\"stream_body_bytes\":{},\
             \"connection_body_bytes\":{},\"operation_deadline_ms\":{},\
             \"setup_deadline_ms\":{},\"resources\":{},\"dials\":{},\"loads\":[{}]}}",
            options.text("mode", "h3"),
            adapter,
            memory.0,
            memory.1,
            memory.2,
            memory.3,
            connections_per_peer,
            streams_per_connection,
            peer_defaults.max_stream_body_bytes,
            connection_body_bytes,
            OPERATION.as_millis(),
            peer_defaults.handshake_timeout.as_millis(),
            resource_json,
            dials,
            loads
        );
        if let Some(fields) = phase_metrics {
            row.pop();
            row.push_str(&fields);
            row.push('}');
        }
        if let Some((_, fields)) = peer_snapshot {
            row.pop();
            row.push_str(&fields);
            row.push('}');
        }
        if measure && peer_measure.is_none() && phase_index + 1 == phases.len() {
            let (comparisons, errors) = matched_comparisons(std::mem::take(&mut matched_records));
            append_json_array_field(&mut row, "matched_comparisons", &comparisons);
            append_json_array_field(&mut row, "matched_comparison_errors", &errors);
        }
        println!("{row}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unmeasured_call_json_keeps_legacy_fields_without_the_hook() {
        let start = Instant::now();
        let row = Outcome::default().json(
            "call",
            Window {
                start,
                end: start + Duration::from_secs(1),
            },
            None,
        );
        assert!(row.contains("\"latency_samples\":0"));
        assert!(row.contains("\"mb_per_second\":0.000"));
        assert!(!row.contains("\"measurement\":"));
    }

    #[test]
    fn measured_call_ids_are_unique_and_peak_tracks_active_calls() {
        let recorder = CallRecorder::new();
        let first = recorder.start().unwrap();
        let second = recorder.start().unwrap();
        assert_ne!(first, second);
        assert_eq!(recorder.peak_in_flight.load(Ordering::Relaxed), 2);
        recorder.finish();
        recorder.finish();
        assert_eq!(recorder.in_flight.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn reply_length_mismatch_is_a_corrupt_response() {
        let error = payload_bytes(64, 128, 127).unwrap_err();
        assert!(error.as_ref().downcast_ref::<ReplyMismatch>().is_some());
        assert_eq!(error.to_string(), "expected 128 reply bytes, received 127");
    }

    #[test]
    fn same_length_corrupt_reply_is_rejected_across_chunks() {
        verify_reply_chunk(&[REPLY_BYTE; 4]).unwrap();
        assert!(matches!(
            verify_reply_chunk(&[REPLY_BYTE, REPLY_BYTE, 0, REPLY_BYTE]),
            Err(ReplyMismatch::Contents)
        ));
    }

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
