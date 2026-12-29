//! Bounded end-to-end measurements for named mesh qualification scenarios.
//!
//! Product adapters stay in example or test targets. A workload records one
//! [`LogicalOperation`] after its final response has been validated; this
//! module then counts that logical operation once, even when it used retries.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use crate::qualification::{
    FixtureAvailability, FixtureRecord, REPORT_SCHEMA_VERSION, RunMetadata, Verdict,
};

pub const MAX_MEASUREMENT_OPERATIONS: u64 = 100_000;
pub const MAX_ATTEMPTS_PER_OPERATION: u32 = 128;
pub const MAX_MEASUREMENT_PAYLOAD_BYTES: u64 = 1_073_741_824;
pub const MAX_MEASUREMENT_TIMEOUT: Duration = Duration::from_secs(3_600);

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LoadModel {
    ClosedLoop {
        concurrency: u64,
    },
    OpenLoop {
        operations_per_second: u64,
        max_in_flight: u64,
    },
}

impl LoadModel {
    fn capacity(&self) -> u64 {
        match self {
            Self::ClosedLoop { concurrency } => *concurrency,
            Self::OpenLoop { max_in_flight, .. } => *max_in_flight,
        }
    }
}

/// All conditions needed to reproduce and match one measured run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MeasurementPlan {
    pub scenario: String,
    pub operation_class: String,
    pub load: LoadModel,
    /// Warmup is performed by the workload and excluded from measured samples.
    pub warmup: Duration,
    /// Maximum submission window. The workload may stop sooner at
    /// `max_operations`, then drain those operations within `timeout`.
    pub duration: Duration,
    /// Hard wall-clock budget including warmup and drain.
    pub timeout: Duration,
    /// Hard cap on retained logical-operation observations.
    pub max_operations: u64,
    pub max_attempts_per_operation: u32,
    /// Expected useful application bytes for one verified logical operation.
    pub payload_bytes: u64,
    /// Zero for an in-memory or otherwise connectionless fixture.
    pub connection_count: u64,
    pub connection_reuse: bool,
    pub minimum_latency_samples: u64,
    pub impairment: BTreeMap<String, String>,
    pub resource_limits: BTreeMap<String, String>,
    /// Named synthetic fixture controls. These may differ in a matched pair;
    /// all other plan fields must match.
    pub fixture_control: BTreeMap<String, String>,
    /// Shared by matched baseline/candidate runs.
    pub match_id: Option<String>,
    pub variant: String,
    pub repeat: u32,
}

impl MeasurementPlan {
    pub fn validate(&self) -> Result<(), String> {
        if self.scenario.trim().is_empty() {
            return Err("measurement scenario is empty".to_owned());
        }
        if self.operation_class.trim().is_empty() {
            return Err("measurement operation class is empty".to_owned());
        }
        if self.variant.trim().is_empty() {
            return Err("measurement variant is empty".to_owned());
        }
        if self.duration.is_zero() || self.timeout.is_zero() {
            return Err("measurement duration and timeout must be greater than zero".to_owned());
        }
        if self.timeout > MAX_MEASUREMENT_TIMEOUT {
            return Err("measurement timeout exceeds the one-hour hard limit".to_owned());
        }
        if self
            .warmup
            .checked_add(self.duration)
            .is_none_or(|required| required > self.timeout)
        {
            return Err("warmup plus measurement duration exceeds the run timeout".to_owned());
        }
        if self.max_operations == 0 || self.max_operations > MAX_MEASUREMENT_OPERATIONS {
            return Err(format!(
                "max_operations must be in 1..={MAX_MEASUREMENT_OPERATIONS}"
            ));
        }
        if self.payload_bytes > MAX_MEASUREMENT_PAYLOAD_BYTES {
            return Err(format!(
                "payload_bytes exceeds the {MAX_MEASUREMENT_PAYLOAD_BYTES}-byte limit"
            ));
        }
        if self.max_attempts_per_operation == 0
            || self.max_attempts_per_operation > MAX_ATTEMPTS_PER_OPERATION
        {
            return Err(format!(
                "max_attempts_per_operation must be in 1..={MAX_ATTEMPTS_PER_OPERATION}"
            ));
        }
        if self.minimum_latency_samples == 0 || self.minimum_latency_samples > self.max_operations {
            return Err("minimum_latency_samples must be in 1..=max_operations".to_owned());
        }
        match &self.load {
            LoadModel::ClosedLoop { concurrency } if *concurrency == 0 => {
                return Err("closed-loop concurrency must be greater than zero".to_owned());
            }
            LoadModel::OpenLoop {
                operations_per_second,
                max_in_flight,
            } if *operations_per_second == 0 || *max_in_flight == 0 => {
                return Err("open-loop rate and max_in_flight must be greater than zero".to_owned());
            }
            _ => {}
        }
        if self
            .match_id
            .as_deref()
            .is_some_and(|match_id| match_id.trim().is_empty())
        {
            return Err("match_id must not be empty".to_owned());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OperationOutcome {
    Verified,
    TimedOut,
    Rejected,
    Error,
    CorruptResponse,
}

/// One logical operation, recorded once after its attempts have settled.
/// `completed_at` is the instant a successful response was verified, or the
/// terminal failure was observed. Only `Verified` contributes useful bytes
/// and end-to-end success latency.
#[derive(Clone, Debug)]
pub struct LogicalOperation {
    pub id: u64,
    pub submitted_at: Instant,
    pub completed_at: Instant,
    pub queue_delay: Option<Duration>,
    pub outcome: OperationOutcome,
    pub attempts: u32,
    pub retries: u32,
    pub duplicate_attempts: u32,
    pub corrupt_responses: u32,
    /// `None` means the workload cannot account for wire bytes.
    pub attempted_wire_bytes: Option<u64>,
    /// Application payload bytes credited once, only after full validation.
    pub useful_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SampleStatus {
    Empty,
    Insufficient,
    Sufficient,
}

impl SampleStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Insufficient => "insufficient",
            Self::Sufficient => "sufficient",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LatencySummary {
    pub status: SampleStatus,
    pub sample_count: u64,
    pub minimum_sample_count: u64,
    pub p50_ns: Option<u64>,
    pub p95_ns: Option<u64>,
    pub p99_ns: Option<u64>,
    pub worst_ns: Option<u64>,
    /// Sorted integer-nanosecond samples keep the JSONL record independently
    /// inspectable and make the percentile calculation reproducible.
    pub samples_ns: Vec<u64>,
}

impl LatencySummary {
    fn from_samples(mut samples: Vec<u64>, minimum_sample_count: u64) -> Self {
        samples.sort_unstable();
        let sample_count = samples.len() as u64;
        let status = if sample_count == 0 {
            SampleStatus::Empty
        } else if sample_count < minimum_sample_count {
            SampleStatus::Insufficient
        } else {
            SampleStatus::Sufficient
        };
        let quantile = |numerator: u64| {
            let rank = (sample_count * numerator).div_ceil(100).max(1);
            samples.get((rank - 1) as usize).copied()
        };
        let (p50_ns, p95_ns, p99_ns, worst_ns) = if status == SampleStatus::Sufficient {
            (
                quantile(50),
                quantile(95),
                quantile(99),
                samples.last().copied(),
            )
        } else {
            (None, None, None, None)
        };
        Self {
            status,
            sample_count,
            minimum_sample_count,
            p50_ns,
            p95_ns,
            p99_ns,
            worst_ns,
            samples_ns: samples,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CpuMeasurementStatus {
    Unsupported,
    NoSamples,
    Insufficient,
    Measured,
}

impl CpuMeasurementStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::NoSamples => "no_samples",
            Self::Insufficient => "insufficient",
            Self::Measured => "measured",
        }
    }
}

/// Counter evidence for one repeatable CPU-cost workload.
///
/// Counter totals are kept separate from wall-clock latency. The denominator
/// is the number of successfully verified logical operations in each repeat.
#[derive(Clone, Debug, PartialEq)]
pub struct CpuMeasurementSummary {
    pub status: CpuMeasurementStatus,
    pub counter: String,
    pub unit: String,
    pub verified_operations: u64,
    pub operations_per_repeat: u64,
    pub totals_by_repeat: Vec<u64>,
    pub per_operation_by_repeat: Vec<f64>,
    pub minimum_per_operation: Option<f64>,
    pub median_per_operation: Option<f64>,
    pub maximum_per_operation: Option<f64>,
    pub reason: Option<String>,
}

impl CpuMeasurementSummary {
    pub fn unsupported(
        counter: impl Into<String>,
        unit: impl Into<String>,
        verified_operations: u64,
        operations_per_repeat: u64,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            status: CpuMeasurementStatus::Unsupported,
            counter: counter.into(),
            unit: unit.into(),
            verified_operations,
            operations_per_repeat,
            totals_by_repeat: Vec::new(),
            per_operation_by_repeat: Vec::new(),
            minimum_per_operation: None,
            median_per_operation: None,
            maximum_per_operation: None,
            reason: Some(reason.into()),
        }
    }

    pub fn from_repeat_totals(
        counter: impl Into<String>,
        unit: impl Into<String>,
        verified_operations: u64,
        operations_per_repeat: u64,
        totals_by_repeat: Vec<u64>,
    ) -> Self {
        let counter = counter.into();
        let unit = unit.into();
        if totals_by_repeat.is_empty() {
            return Self {
                status: CpuMeasurementStatus::NoSamples,
                counter,
                unit,
                verified_operations,
                operations_per_repeat,
                totals_by_repeat,
                per_operation_by_repeat: Vec::new(),
                minimum_per_operation: None,
                median_per_operation: None,
                maximum_per_operation: None,
                reason: Some("no CPU counter observations were collected".to_owned()),
            };
        }
        let expected_operations = operations_per_repeat.checked_mul(totals_by_repeat.len() as u64);
        let invalid_count =
            operations_per_repeat == 0 || expected_operations != Some(verified_operations);
        if invalid_count {
            return Self {
                status: CpuMeasurementStatus::Insufficient,
                counter,
                unit,
                verified_operations,
                operations_per_repeat,
                totals_by_repeat,
                per_operation_by_repeat: Vec::new(),
                minimum_per_operation: None,
                median_per_operation: None,
                maximum_per_operation: None,
                reason: Some("counter repeats do not match verified operation count".to_owned()),
            };
        }
        if totals_by_repeat.iter().all(|total| *total == 0) {
            return Self {
                status: CpuMeasurementStatus::NoSamples,
                counter,
                unit,
                verified_operations,
                operations_per_repeat,
                totals_by_repeat,
                per_operation_by_repeat: Vec::new(),
                minimum_per_operation: None,
                median_per_operation: None,
                maximum_per_operation: None,
                reason: Some("the CPU counter produced no nonzero samples".to_owned()),
            };
        }
        if totals_by_repeat.contains(&0) {
            return Self {
                status: CpuMeasurementStatus::Insufficient,
                counter,
                unit,
                verified_operations,
                operations_per_repeat,
                totals_by_repeat,
                per_operation_by_repeat: Vec::new(),
                minimum_per_operation: None,
                median_per_operation: None,
                maximum_per_operation: None,
                reason: Some("one or more CPU counter repeats had no sample".to_owned()),
            };
        }
        let per_operation_by_repeat = totals_by_repeat
            .iter()
            .map(|total| *total as f64 / operations_per_repeat as f64)
            .collect::<Vec<_>>();
        let range = RangeSummary::from_values(per_operation_by_repeat.clone());
        let Some(range) = range else {
            return Self {
                status: CpuMeasurementStatus::NoSamples,
                counter,
                unit,
                verified_operations,
                operations_per_repeat,
                totals_by_repeat,
                per_operation_by_repeat: Vec::new(),
                minimum_per_operation: None,
                median_per_operation: None,
                maximum_per_operation: None,
                reason: Some("the CPU counter produced no samples".to_owned()),
            };
        };
        Self {
            status: CpuMeasurementStatus::Measured,
            counter,
            unit,
            verified_operations,
            operations_per_repeat,
            totals_by_repeat,
            per_operation_by_repeat,
            minimum_per_operation: Some(range.minimum),
            median_per_operation: Some(range.median),
            maximum_per_operation: Some(range.maximum),
            reason: None,
        }
    }

    /// String-valued fields for the schema-version-1 qualification `evidence`
    /// map. The established #346 report envelope remains unchanged.
    pub fn evidence(&self) -> BTreeMap<String, String> {
        let optional = |value: Option<f64>| value.map_or_else(|| "none".to_owned(), number);
        let mut evidence = BTreeMap::from([
            ("cpu_status".to_owned(), self.status.as_str().to_owned()),
            ("cpu_counter".to_owned(), self.counter.clone()),
            ("cpu_unit".to_owned(), self.unit.clone()),
            (
                "cpu_verified_operations".to_owned(),
                self.verified_operations.to_string(),
            ),
            (
                "cpu_operations_per_repeat".to_owned(),
                self.operations_per_repeat.to_string(),
            ),
            (
                "cpu_sample_count".to_owned(),
                self.totals_by_repeat.len().to_string(),
            ),
            (
                "cpu_total_by_repeat".to_owned(),
                self.totals_by_repeat
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            (
                "cpu_cost_per_verified_operation_by_repeat".to_owned(),
                self.per_operation_by_repeat
                    .iter()
                    .map(|value| format!("{value:.6}"))
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            (
                "cpu_cost_min_per_verified_operation".to_owned(),
                optional(self.minimum_per_operation),
            ),
            (
                "cpu_cost_median_per_verified_operation".to_owned(),
                optional(self.median_per_operation),
            ),
            (
                "cpu_cost_max_per_verified_operation".to_owned(),
                optional(self.maximum_per_operation),
            ),
        ]);
        if let Some(reason) = &self.reason {
            evidence.insert("cpu_reason".to_owned(), reason.clone());
        }
        evidence
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MeasurementSummary {
    pub elapsed_ns: u64,
    /// Full measured wall time after warmup, including any drain past the
    /// submission window.
    pub run_wall_time_ns: u64,
    pub deadline_met: bool,
    pub offered_operations: u64,
    pub attempted_operations: u64,
    pub operations_without_attempts: u64,
    pub verified_operations: u64,
    pub failed_operations: u64,
    pub retries: u64,
    pub duplicate_attempts: u64,
    pub corrupt_responses: u64,
    pub timeouts: u64,
    pub rejections: u64,
    pub errors: u64,
    pub useful_bytes: u64,
    /// Present only when every observed logical operation supplied wire-byte
    /// accounting. Partial coverage is reported separately below.
    pub attempted_wire_bytes: Option<u64>,
    pub attempted_wire_bytes_known: u64,
    pub wire_accounted_operations: u64,
    pub wire_unaccounted_operations: u64,
    pub operations_per_second: Option<f64>,
    pub useful_bytes_per_second: Option<f64>,
    pub latency: LatencySummary,
    pub queue_delay: LatencySummary,
    pub in_flight_capacity: u64,
    pub peak_in_flight: u64,
    pub in_flight_capacity_reached: bool,
}

pub struct MeasurementCollector {
    plan: MeasurementPlan,
    started_at: Instant,
    ids: BTreeSet<u64>,
    operations: Vec<LogicalOperation>,
    peak_in_flight: u64,
}

impl MeasurementCollector {
    pub fn new(plan: MeasurementPlan) -> Result<Self, String> {
        Self::start_at(plan, Instant::now())
    }

    pub fn start_at(plan: MeasurementPlan, started_at: Instant) -> Result<Self, String> {
        plan.validate()?;
        Ok(Self {
            plan,
            started_at,
            ids: BTreeSet::new(),
            operations: Vec::new(),
            peak_in_flight: 0,
        })
    }

    /// Record the peak concurrency observed by the workload. The configured
    /// limit and this peak are emitted separately so reaching capacity is
    /// visible alongside queue and latency results.
    pub fn observe_in_flight(&mut self, in_flight: u64) {
        self.peak_in_flight = self.peak_in_flight.max(in_flight);
    }

    /// Start of the measured submission window, after the configured warmup.
    pub fn measurement_start(&self) -> Instant {
        self.started_at + self.plan.warmup
    }

    /// End of the measured submission window.
    pub fn measurement_window_end(&self) -> Instant {
        self.measurement_start() + self.plan.duration
    }

    /// Absolute hard deadline, including warmup and operation drain.
    pub fn deadline(&self) -> Instant {
        self.started_at + self.plan.timeout
    }

    /// Remaining wall-clock budget for an adapter to pass to the next bounded
    /// operation or wait.
    pub fn remaining(&self) -> Duration {
        self.deadline().saturating_duration_since(Instant::now())
    }

    pub fn record(&mut self, operation: LogicalOperation) -> Result<(), String> {
        if self.operations.len() as u64 >= self.plan.max_operations {
            return Err("measurement exceeded max_operations".to_owned());
        }
        if self.ids.contains(&operation.id) {
            return Err(format!("duplicate logical operation id {}", operation.id));
        }
        let measurement_start = self.measurement_start();
        if operation.submitted_at < measurement_start
            || operation.submitted_at.duration_since(measurement_start) >= self.plan.duration
        {
            return Err("operation submission is outside the measurement window".to_owned());
        }
        if operation.completed_at < operation.submitted_at {
            return Err("operation completion precedes submission".to_owned());
        }
        if operation.queue_delay.is_some_and(|delay| {
            delay
                > operation
                    .completed_at
                    .duration_since(operation.submitted_at)
        }) {
            return Err("queue delay exceeds end-to-end operation latency".to_owned());
        }
        if operation.attempts > self.plan.max_attempts_per_operation {
            return Err("operation exceeded max_attempts_per_operation".to_owned());
        }
        if operation.retries != operation.attempts.saturating_sub(1) {
            return Err("retries must equal attempts after the first attempt".to_owned());
        }
        if operation
            .duplicate_attempts
            .saturating_add(operation.corrupt_responses)
            > operation.attempts
        {
            return Err("duplicate and corrupt responses exceed attempt count".to_owned());
        }
        if operation.outcome == OperationOutcome::Verified {
            if operation.attempts == 0 {
                return Err("verified operation must have at least one attempt".to_owned());
            }
            if operation.useful_bytes != self.plan.payload_bytes {
                return Err(format!(
                    "verified operation useful bytes {} do not match configured payload {}",
                    operation.useful_bytes, self.plan.payload_bytes
                ));
            }
        } else if operation.useful_bytes != 0 {
            return Err("unverified operation cannot credit useful bytes".to_owned());
        }
        if operation.outcome == OperationOutcome::CorruptResponse
            && operation.corrupt_responses == 0
        {
            return Err("corrupt-response outcome must record a corrupt response".to_owned());
        }
        self.ids.insert(operation.id);
        self.operations.push(operation);
        Ok(())
    }

    pub fn finish(self) -> Result<MeasurementSummary, String> {
        self.finish_at(Instant::now())
    }

    pub fn finish_at(self, finished_at: Instant) -> Result<MeasurementSummary, String> {
        if finished_at < self.started_at {
            return Err("measurement finish precedes its start".to_owned());
        }
        let run_elapsed = finished_at.duration_since(self.started_at);
        let measurement_elapsed = finished_at.saturating_duration_since(self.measurement_start());
        let elapsed_ns = duration_ns(measurement_elapsed.min(self.plan.duration));
        if elapsed_ns == 0 && !self.operations.is_empty() {
            return Err("measurement elapsed time is below clock resolution".to_owned());
        }
        let mut attempted_operations = 0u64;
        let mut operations_without_attempts = 0u64;
        let mut verified_operations = 0u64;
        let mut retries = 0u64;
        let mut duplicate_attempts = 0u64;
        let mut corrupt_responses = 0u64;
        let mut timeouts = 0u64;
        let mut rejections = 0u64;
        let mut errors = 0u64;
        let mut useful_bytes = 0u64;
        let mut attempted_wire_bytes_known = 0u64;
        let mut wire_accounted_operations = 0u64;
        let mut wire_unaccounted_operations = 0u64;
        let mut latency_samples = Vec::new();
        let mut queue_samples = Vec::new();
        for operation in &self.operations {
            if operation.completed_at > finished_at {
                return Err("operation completion is after measurement finish".to_owned());
            }
            attempted_operations =
                attempted_operations.saturating_add(u64::from(operation.attempts));
            if operation.attempts == 0 {
                operations_without_attempts = operations_without_attempts.saturating_add(1);
            }
            retries = retries.saturating_add(u64::from(operation.retries));
            duplicate_attempts =
                duplicate_attempts.saturating_add(u64::from(operation.duplicate_attempts));
            corrupt_responses =
                corrupt_responses.saturating_add(u64::from(operation.corrupt_responses));
            match operation.outcome {
                OperationOutcome::Verified => {
                    verified_operations = verified_operations.saturating_add(1);
                    useful_bytes = useful_bytes
                        .checked_add(operation.useful_bytes)
                        .ok_or_else(|| "useful byte counter overflow".to_owned())?;
                    latency_samples.push(duration_ns(
                        operation
                            .completed_at
                            .duration_since(operation.submitted_at),
                    ));
                }
                OperationOutcome::TimedOut => timeouts = timeouts.saturating_add(1),
                OperationOutcome::Rejected => rejections = rejections.saturating_add(1),
                OperationOutcome::Error => errors = errors.saturating_add(1),
                OperationOutcome::CorruptResponse => errors = errors.saturating_add(1),
            }
            if let Some(delay) = operation.queue_delay {
                queue_samples.push(duration_ns(delay));
            }
            if let Some(bytes) = operation.attempted_wire_bytes {
                wire_accounted_operations = wire_accounted_operations.saturating_add(1);
                attempted_wire_bytes_known = attempted_wire_bytes_known
                    .checked_add(bytes)
                    .ok_or_else(|| "attempted wire byte counter overflow".to_owned())?;
            } else {
                wire_unaccounted_operations = wire_unaccounted_operations.saturating_add(1);
            }
        }
        let failed_operations = (self.operations.len() as u64).saturating_sub(verified_operations);
        let seconds = elapsed_ns as f64 / 1_000_000_000.0;
        let rate = (seconds > 0.0).then_some(verified_operations as f64 / seconds);
        let byte_rate = (seconds > 0.0).then_some(useful_bytes as f64 / seconds);
        let attempted_wire_bytes =
            if wire_unaccounted_operations == 0 && !self.operations.is_empty() {
                Some(attempted_wire_bytes_known)
            } else {
                None
            };
        let in_flight_capacity = self.plan.load.capacity();
        Ok(MeasurementSummary {
            elapsed_ns,
            run_wall_time_ns: duration_ns(run_elapsed),
            deadline_met: run_elapsed <= self.plan.timeout,
            offered_operations: self.operations.len() as u64,
            attempted_operations,
            operations_without_attempts,
            verified_operations,
            failed_operations,
            retries,
            duplicate_attempts,
            corrupt_responses,
            timeouts,
            rejections,
            errors,
            useful_bytes,
            attempted_wire_bytes,
            attempted_wire_bytes_known,
            wire_accounted_operations,
            wire_unaccounted_operations,
            operations_per_second: rate,
            useful_bytes_per_second: byte_rate,
            latency: LatencySummary::from_samples(
                latency_samples,
                self.plan.minimum_latency_samples,
            ),
            queue_delay: LatencySummary::from_samples(
                queue_samples,
                self.plan.minimum_latency_samples,
            ),
            in_flight_capacity,
            peak_in_flight: self.peak_in_flight,
            in_flight_capacity_reached: self.peak_in_flight >= in_flight_capacity,
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MeasurementRecord {
    pub metadata: RunMetadata,
    pub fixtures: Vec<FixtureRecord>,
    pub plan: MeasurementPlan,
    pub summary: MeasurementSummary,
}

impl MeasurementRecord {
    pub fn new(
        metadata: RunMetadata,
        fixtures: Vec<FixtureRecord>,
        plan: MeasurementPlan,
        summary: MeasurementSummary,
    ) -> Result<Self, String> {
        plan.validate()?;
        if summary.offered_operations > plan.max_operations {
            return Err("summary exceeded max_operations".to_owned());
        }
        let measurement_elapsed = summary
            .run_wall_time_ns
            .saturating_sub(duration_ns(plan.warmup));
        if summary.elapsed_ns != measurement_elapsed.min(duration_ns(plan.duration)) {
            return Err(
                "summary elapsed time is inconsistent with the measurement window".to_owned(),
            );
        }
        let within_deadline = summary.run_wall_time_ns <= duration_ns(plan.timeout);
        if summary.deadline_met != within_deadline {
            return Err("summary deadline status is inconsistent with its wall time".to_owned());
        }
        if summary.offered_operations
            != summary
                .verified_operations
                .saturating_add(summary.failed_operations)
        {
            return Err("summary logical-operation counts do not add up".to_owned());
        }
        if summary
            .attempted_operations
            .saturating_add(summary.operations_without_attempts)
            != summary.offered_operations.saturating_add(summary.retries)
        {
            return Err("summary attempt and retry counts do not add up".to_owned());
        }
        if summary
            .timeouts
            .saturating_add(summary.rejections)
            .saturating_add(summary.errors)
            != summary.failed_operations
        {
            return Err("summary failure counters do not add up".to_owned());
        }
        if summary
            .duplicate_attempts
            .saturating_add(summary.corrupt_responses)
            > summary.attempted_operations
        {
            return Err("summary duplicate and corrupt counts exceed attempts".to_owned());
        }
        if summary.latency.sample_count != summary.verified_operations {
            return Err("latency sample count does not match verified operations".to_owned());
        }
        if summary.latency.minimum_sample_count != plan.minimum_latency_samples
            || summary.queue_delay.minimum_sample_count != plan.minimum_latency_samples
        {
            return Err("summary sample floor does not match the measurement plan".to_owned());
        }
        if summary.latency
            != LatencySummary::from_samples(
                summary.latency.samples_ns.clone(),
                plan.minimum_latency_samples,
            )
            || summary.queue_delay
                != LatencySummary::from_samples(
                    summary.queue_delay.samples_ns.clone(),
                    plan.minimum_latency_samples,
                )
        {
            return Err("summary latency statistics do not match their raw samples".to_owned());
        }
        if summary.useful_bytes
            != summary
                .verified_operations
                .checked_mul(plan.payload_bytes)
                .ok_or_else(|| "useful byte expectation overflow".to_owned())?
        {
            return Err("summary useful bytes do not match verified operations".to_owned());
        }
        if summary
            .wire_accounted_operations
            .saturating_add(summary.wire_unaccounted_operations)
            != summary.offered_operations
        {
            return Err("summary wire-byte coverage does not match offered operations".to_owned());
        }
        let wire_bytes_complete =
            summary.offered_operations > 0 && summary.wire_unaccounted_operations == 0;
        if summary.attempted_wire_bytes.is_some() != wire_bytes_complete {
            return Err("summary attempted wire-byte total has inconsistent coverage".to_owned());
        }
        if summary
            .attempted_wire_bytes
            .is_some_and(|bytes| bytes != summary.attempted_wire_bytes_known)
        {
            return Err("summary attempted wire-byte total does not match known bytes".to_owned());
        }
        Ok(Self {
            metadata,
            fixtures,
            plan,
            summary,
        })
    }

    pub fn verdict(&self) -> Verdict {
        if self
            .fixtures
            .iter()
            .any(|fixture| fixture.required && fixture.status != FixtureAvailability::Available)
            || self.summary.failed_operations > 0
            || !self.summary.deadline_met
            || self.summary.latency.status != SampleStatus::Sufficient
        {
            Verdict::Failed
        } else {
            Verdict::Passed
        }
    }

    pub fn failure(&self) -> Option<String> {
        if let Some(fixture) = self
            .fixtures
            .iter()
            .find(|fixture| fixture.required && fixture.status != FixtureAvailability::Available)
        {
            return Some(format!(
                "required fixture unavailable: {} ({})",
                fixture.name,
                fixture
                    .reason
                    .as_deref()
                    .unwrap_or_else(|| fixture_status(&fixture.status))
            ));
        }
        if !self.summary.deadline_met {
            return Some(format!(
                "measurement exceeded its wall-clock timeout ({} ms after warmup)",
                self.summary.run_wall_time_ns / 1_000_000
            ));
        }
        if self.summary.failed_operations > 0 {
            return Some(format!(
                "{} logical operation(s) did not complete with a verified response",
                self.summary.failed_operations
            ));
        }
        if self.summary.latency.status != SampleStatus::Sufficient {
            return Some(format!(
                "latency sample status is {}; got {} verified samples, need at least {}",
                self.summary.latency.status.as_str(),
                self.summary.latency.sample_count,
                self.summary.latency.minimum_sample_count
            ));
        }
        None
    }

    /// Stable compact JSON suitable for one line in the #346 JSONL stream.
    /// Nanoseconds are the canonical latency unit; the raw samples are kept.
    pub fn to_json_line(&self) -> String {
        let concurrency = self.plan.load.capacity();
        let offered_rate = match &self.plan.load {
            LoadModel::ClosedLoop { .. } => "null".to_owned(),
            LoadModel::OpenLoop {
                operations_per_second,
                ..
            } => operations_per_second.to_string(),
        };
        let model = match &self.plan.load {
            LoadModel::ClosedLoop { .. } => "closed_loop",
            LoadModel::OpenLoop { .. } => "open_loop",
        };
        let fixtures = self
            .fixtures
            .iter()
            .map(|fixture| {
                format!(
                    "{{\"name\":{},\"required\":{},\"status\":{},\"reason\":{}}}",
                    json_string(&fixture.name),
                    fixture.required,
                    json_string(fixture_status(&fixture.status)),
                    json_option(fixture.reason.as_deref())
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let failure = self.failure();
        let failure_count = self.summary.failed_operations.saturating_add(u64::from(
            failure.is_some() && self.summary.failed_operations == 0,
        ));
        format!(
            "{{\"schema_version\":{REPORT_SCHEMA_VERSION},\"scenario\":{},\"seed\":{},\"revision\":{},\"toolchain\":{},\"features\":{},\"environment\":{},\"fixtures\":[{fixtures}],\"load\":{{\"offered\":{},\"completed\":{},\"concurrency\":{concurrency},\"duration_ms\":{},\"model\":{},\"offered_rate_per_second\":{},\"warmup_ms\":{},\"measurement_limit_ms\":{},\"timeout_ms\":{},\"max_operations\":{},\"max_attempts_per_operation\":{},\"payload_bytes\":{},\"connection_count\":{},\"connection_reuse\":{},\"minimum_latency_samples\":{},\"impairment\":{},\"resource_limits\":{},\"fixture_control\":{},\"match_id\":{},\"variant\":{},\"repeat\":{}}},\"units\":\"verified logical operations\",\"timeout_ms\":{},\"success_count\":{},\"failure_count\":{},\"verdict\":{},\"failure\":{},\"measurement\":{{\"operation_class\":{},\"elapsed_ns\":{},\"run_wall_time_ns\":{},\"deadline_met\":{},\"attempted_operations\":{},\"operations_without_attempts\":{},\"verified_operations\":{},\"failed_operations\":{},\"retries\":{},\"duplicate_attempts\":{},\"corrupt_responses\":{},\"timeouts\":{},\"rejections\":{},\"refusals\":{},\"errors\":{},\"useful_bytes\":{},\"useful_bytes_per_second\":{},\"attempted_wire_bytes\":{},\"attempted_wire_bytes_known\":{},\"wire_accounted_operations\":{},\"wire_unaccounted_operations\":{},\"operations_per_second\":{},\"latency\":{},\"queue_delay\":{},\"in_flight_capacity\":{},\"peak_in_flight\":{},\"in_flight_capacity_reached\":{}}}}}",
            json_string(&self.plan.scenario),
            self.metadata.seed,
            json_string(&self.metadata.revision),
            json_string(&self.metadata.toolchain),
            json_array(self.metadata.features.iter().map(String::as_str)),
            json_string_map(&self.metadata.environment),
            self.summary.offered_operations,
            self.summary.verified_operations,
            self.summary.elapsed_ns / 1_000_000,
            json_string(model),
            offered_rate,
            duration_ms(self.plan.warmup),
            duration_ms(self.plan.duration),
            duration_ms(self.plan.timeout),
            self.plan.max_operations,
            self.plan.max_attempts_per_operation,
            self.plan.payload_bytes,
            self.plan.connection_count,
            self.plan.connection_reuse,
            self.plan.minimum_latency_samples,
            json_pairs(&self.plan.impairment),
            json_pairs(&self.plan.resource_limits),
            json_pairs(&self.plan.fixture_control),
            json_option(self.plan.match_id.as_deref()),
            json_string(&self.plan.variant),
            self.plan.repeat,
            duration_ms(self.plan.timeout),
            self.summary.verified_operations,
            failure_count,
            json_string(self.verdict().as_str()),
            json_option(failure.as_deref()),
            json_string(&self.plan.operation_class),
            self.summary.elapsed_ns,
            self.summary.run_wall_time_ns,
            self.summary.deadline_met,
            self.summary.attempted_operations,
            self.summary.operations_without_attempts,
            self.summary.verified_operations,
            self.summary.failed_operations,
            self.summary.retries,
            self.summary.duplicate_attempts,
            self.summary.corrupt_responses,
            self.summary.timeouts,
            self.summary.rejections,
            self.summary.rejections,
            self.summary.errors,
            self.summary.useful_bytes,
            json_number(self.summary.useful_bytes_per_second),
            json_number_u64(self.summary.attempted_wire_bytes),
            self.summary.attempted_wire_bytes_known,
            self.summary.wire_accounted_operations,
            self.summary.wire_unaccounted_operations,
            json_number(self.summary.operations_per_second),
            latency_json(&self.summary.latency),
            latency_json(&self.summary.queue_delay),
            self.summary.in_flight_capacity,
            self.summary.peak_in_flight,
            self.summary.in_flight_capacity_reached,
        )
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RangeSummary {
    pub count: u64,
    pub minimum: f64,
    pub median: f64,
    pub maximum: f64,
}

impl RangeSummary {
    fn from_values(mut values: Vec<f64>) -> Option<Self> {
        if values.is_empty() {
            return None;
        }
        values.sort_by(f64::total_cmp);
        let median = if values.len().is_multiple_of(2) {
            let right = values.len() / 2;
            (values[right - 1] + values[right]) / 2.0
        } else {
            values[values.len() / 2]
        };
        Some(Self {
            count: values.len() as u64,
            minimum: values[0],
            median,
            maximum: *values.last().expect("non-empty values were checked"),
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MatchedMetricSummary {
    pub baseline: RangeSummary,
    pub candidate: RangeSummary,
    pub paired_delta: RangeSummary,
    pub paired_change_percent: Option<RangeSummary>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MatchedComparison {
    pub match_id: String,
    pub baseline_variant: String,
    pub candidate_variant: String,
    pub repeat_count: u64,
    pub operations_per_second: MatchedMetricSummary,
    pub useful_bytes_per_second: MatchedMetricSummary,
    /// Candidate minus baseline, in nanoseconds, summarized across pairs.
    pub p50_latency_delta_ns: Option<RangeSummary>,
    pub p95_latency_delta_ns: Option<RangeSummary>,
    pub p99_latency_delta_ns: Option<RangeSummary>,
    pub worst_latency_delta_ns: Option<RangeSummary>,
}

impl MatchedComparison {
    pub fn to_json_line(&self) -> String {
        format!(
            "{{\"schema_version\":{REPORT_SCHEMA_VERSION},\"record_type\":\"matched_comparison\",\"match_id\":{},\"baseline_variant\":{},\"candidate_variant\":{},\"repeat_count\":{},\"operations_per_second\":{},\"useful_bytes_per_second\":{},\"p50_latency_delta_ns\":{},\"p95_latency_delta_ns\":{},\"p99_latency_delta_ns\":{},\"worst_latency_delta_ns\":{}}}",
            json_string(&self.match_id),
            json_string(&self.baseline_variant),
            json_string(&self.candidate_variant),
            self.repeat_count,
            matched_metric_json(&self.operations_per_second),
            matched_metric_json(&self.useful_bytes_per_second),
            range_json(self.p50_latency_delta_ns.as_ref()),
            range_json(self.p95_latency_delta_ns.as_ref()),
            range_json(self.p99_latency_delta_ns.as_ref()),
            range_json(self.worst_latency_delta_ns.as_ref()),
        )
    }
}

/// Compare repeated runs only when every pair has the same fixture, seed,
/// load, payload, connection, resource and impairment controls. Revision and
/// variant are expected to differ.
pub fn compare_matched(
    baseline: &[MeasurementRecord],
    candidate: &[MeasurementRecord],
) -> Result<MatchedComparison, String> {
    if baseline.is_empty() || baseline.len() != candidate.len() {
        return Err(
            "matched comparison needs the same non-zero repeat count on both sides".to_owned(),
        );
    }
    let first = &baseline[0];
    let match_id = first
        .plan
        .match_id
        .clone()
        .ok_or_else(|| "matched comparison requires a match_id".to_owned())?;
    let baseline_variant = first.plan.variant.clone();
    let candidate_variant = candidate[0].plan.variant.clone();
    if baseline_variant == candidate_variant {
        return Err("matched comparison variants must have different names".to_owned());
    }
    let mut baseline_by_repeat = std::collections::BTreeMap::new();
    let mut candidate_by_repeat = std::collections::BTreeMap::new();
    for record in baseline {
        if record.plan.match_id.as_deref() != Some(match_id.as_str())
            || record.plan.variant != baseline_variant
            || record.verdict() != Verdict::Passed
        {
            return Err("baseline records do not share a sufficient matched plan".to_owned());
        }
        if !same_run_conditions(first, record) {
            return Err("baseline conditions changed across repeats".to_owned());
        }
        if baseline_by_repeat
            .insert(record.plan.repeat, record)
            .is_some()
        {
            return Err("baseline contains a duplicate repeat index".to_owned());
        }
    }
    for record in candidate {
        if record.plan.match_id.as_deref() != Some(match_id.as_str())
            || record.plan.variant != candidate_variant
            || record.verdict() != Verdict::Passed
        {
            return Err("candidate records do not share a sufficient matched plan".to_owned());
        }
        if !same_run_conditions(&candidate[0], record) {
            return Err("candidate conditions changed across repeats".to_owned());
        }
        if candidate_by_repeat
            .insert(record.plan.repeat, record)
            .is_some()
        {
            return Err("candidate contains a duplicate repeat index".to_owned());
        }
    }
    let mut base_rates = Vec::new();
    let mut candidate_rates = Vec::new();
    let mut base_bytes = Vec::new();
    let mut candidate_bytes = Vec::new();
    let mut rate_deltas = Vec::new();
    let mut rate_percent = Vec::new();
    let mut byte_deltas = Vec::new();
    let mut byte_percent = Vec::new();
    let mut p50_deltas = Vec::new();
    let mut p95_deltas = Vec::new();
    let mut p99_deltas = Vec::new();
    let mut worst_deltas = Vec::new();
    for (repeat, baseline_record) in &baseline_by_repeat {
        let candidate_record = candidate_by_repeat
            .get(repeat)
            .ok_or_else(|| format!("candidate is missing repeat {repeat}"))?;
        if !same_conditions(baseline_record, candidate_record) {
            return Err(format!("repeat {repeat} does not have matched conditions"));
        }
        let base_rate = baseline_record.summary.operations_per_second.unwrap_or(0.0);
        let candidate_rate = candidate_record
            .summary
            .operations_per_second
            .unwrap_or(0.0);
        let base_byte_rate = baseline_record
            .summary
            .useful_bytes_per_second
            .unwrap_or(0.0);
        let candidate_byte_rate = candidate_record
            .summary
            .useful_bytes_per_second
            .unwrap_or(0.0);
        base_rates.push(base_rate);
        candidate_rates.push(candidate_rate);
        base_bytes.push(base_byte_rate);
        candidate_bytes.push(candidate_byte_rate);
        rate_deltas.push(candidate_rate - base_rate);
        if base_rate != 0.0 {
            rate_percent.push((candidate_rate - base_rate) / base_rate * 100.0);
        }
        byte_deltas.push(candidate_byte_rate - base_byte_rate);
        if base_byte_rate != 0.0 {
            byte_percent.push((candidate_byte_rate - base_byte_rate) / base_byte_rate * 100.0);
        }
        if let (Some(base), Some(candidate)) = (
            baseline_record.summary.latency.p50_ns,
            candidate_record.summary.latency.p50_ns,
        ) {
            p50_deltas.push(candidate as f64 - base as f64);
        }
        if let (Some(base), Some(candidate)) = (
            baseline_record.summary.latency.p95_ns,
            candidate_record.summary.latency.p95_ns,
        ) {
            p95_deltas.push(candidate as f64 - base as f64);
        }
        if let (Some(base), Some(candidate)) = (
            baseline_record.summary.latency.p99_ns,
            candidate_record.summary.latency.p99_ns,
        ) {
            p99_deltas.push(candidate as f64 - base as f64);
        }
        if let (Some(base), Some(candidate)) = (
            baseline_record.summary.latency.worst_ns,
            candidate_record.summary.latency.worst_ns,
        ) {
            worst_deltas.push(candidate as f64 - base as f64);
        }
    }
    let metric = |baseline_values: Vec<f64>,
                  candidate_values: Vec<f64>,
                  deltas: Vec<f64>,
                  percentages: Vec<f64>|
     -> Result<MatchedMetricSummary, String> {
        Ok(MatchedMetricSummary {
            baseline: RangeSummary::from_values(baseline_values)
                .ok_or_else(|| "matched comparison has no baseline values".to_owned())?,
            candidate: RangeSummary::from_values(candidate_values)
                .ok_or_else(|| "matched comparison has no candidate values".to_owned())?,
            paired_delta: RangeSummary::from_values(deltas)
                .ok_or_else(|| "matched comparison has no paired deltas".to_owned())?,
            paired_change_percent: RangeSummary::from_values(percentages),
        })
    };
    Ok(MatchedComparison {
        match_id,
        baseline_variant,
        candidate_variant,
        repeat_count: baseline.len() as u64,
        operations_per_second: metric(base_rates, candidate_rates, rate_deltas, rate_percent)?,
        useful_bytes_per_second: metric(base_bytes, candidate_bytes, byte_deltas, byte_percent)?,
        p50_latency_delta_ns: RangeSummary::from_values(p50_deltas),
        p95_latency_delta_ns: RangeSummary::from_values(p95_deltas),
        p99_latency_delta_ns: RangeSummary::from_values(p99_deltas),
        worst_latency_delta_ns: RangeSummary::from_values(worst_deltas),
    })
}

fn same_conditions(left: &MeasurementRecord, right: &MeasurementRecord) -> bool {
    same_pair_conditions(left, right) && left.plan.repeat == right.plan.repeat
}

fn same_run_conditions(left: &MeasurementRecord, right: &MeasurementRecord) -> bool {
    left.plan.scenario == right.plan.scenario
        && left.plan.operation_class == right.plan.operation_class
        && left.plan.load == right.plan.load
        && left.plan.warmup == right.plan.warmup
        && left.plan.duration == right.plan.duration
        && left.plan.timeout == right.plan.timeout
        && left.plan.max_operations == right.plan.max_operations
        && left.plan.max_attempts_per_operation == right.plan.max_attempts_per_operation
        && left.plan.payload_bytes == right.plan.payload_bytes
        && left.plan.connection_count == right.plan.connection_count
        && left.plan.connection_reuse == right.plan.connection_reuse
        && left.plan.minimum_latency_samples == right.plan.minimum_latency_samples
        && left.plan.impairment == right.plan.impairment
        && left.plan.resource_limits == right.plan.resource_limits
        && left.plan.fixture_control == right.plan.fixture_control
        && left.plan.match_id == right.plan.match_id
        && left.metadata.seed == right.metadata.seed
        && left.metadata.toolchain == right.metadata.toolchain
        && left.metadata.features == right.metadata.features
        && left.metadata.environment == right.metadata.environment
        && left.fixtures == right.fixtures
}

fn same_pair_conditions(left: &MeasurementRecord, right: &MeasurementRecord) -> bool {
    left.plan.scenario == right.plan.scenario
        && left.plan.operation_class == right.plan.operation_class
        && left.plan.load == right.plan.load
        && left.plan.warmup == right.plan.warmup
        && left.plan.duration == right.plan.duration
        && left.plan.timeout == right.plan.timeout
        && left.plan.max_operations == right.plan.max_operations
        && left.plan.max_attempts_per_operation == right.plan.max_attempts_per_operation
        && left.plan.payload_bytes == right.plan.payload_bytes
        && left.plan.connection_count == right.plan.connection_count
        && left.plan.connection_reuse == right.plan.connection_reuse
        && left.plan.minimum_latency_samples == right.plan.minimum_latency_samples
        && left.plan.impairment == right.plan.impairment
        && left.plan.resource_limits == right.plan.resource_limits
        && left.plan.match_id == right.plan.match_id
        && left.metadata.seed == right.metadata.seed
        && left.metadata.toolchain == right.metadata.toolchain
        && left.metadata.features == right.metadata.features
        && left.metadata.environment == right.metadata.environment
        && left.fixtures == right.fixtures
}

fn duration_ns(duration: Duration) -> u64 {
    duration.as_nanos().min(u128::from(u64::MAX)) as u64
}

fn duration_ms(duration: Duration) -> u64 {
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}

fn fixture_status(status: &FixtureAvailability) -> &'static str {
    match status {
        FixtureAvailability::Available => "available",
        FixtureAvailability::Unavailable => "unavailable",
        FixtureAvailability::Skipped => "skipped",
    }
}

fn latency_json(summary: &LatencySummary) -> String {
    format!(
        "{{\"status\":{},\"sample_count\":{},\"minimum_sample_count\":{},\"p50_ns\":{},\"p95_ns\":{},\"p99_ns\":{},\"worst_ns\":{},\"samples_ns\":[{}]}}",
        json_string(summary.status.as_str()),
        summary.sample_count,
        summary.minimum_sample_count,
        json_number_u64(summary.p50_ns),
        json_number_u64(summary.p95_ns),
        json_number_u64(summary.p99_ns),
        json_number_u64(summary.worst_ns),
        summary
            .samples_ns
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(","),
    )
}

fn matched_metric_json(summary: &MatchedMetricSummary) -> String {
    format!(
        "{{\"baseline\":{},\"candidate\":{},\"paired_delta\":{},\"paired_change_percent\":{}}}",
        range_json(Some(&summary.baseline)),
        range_json(Some(&summary.candidate)),
        range_json(Some(&summary.paired_delta)),
        range_json(summary.paired_change_percent.as_ref()),
    )
}

fn range_json(summary: Option<&RangeSummary>) -> String {
    summary.map_or_else(
        || "null".to_owned(),
        |summary| {
            format!(
                "{{\"count\":{},\"min\":{},\"median\":{},\"max\":{}}}",
                summary.count,
                number(summary.minimum),
                number(summary.median),
                number(summary.maximum),
            )
        },
    )
}

fn number(value: f64) -> String {
    if value.is_finite() {
        format!("{value:.6}")
    } else {
        "null".to_owned()
    }
}

fn json_number(value: Option<f64>) -> String {
    value.map_or_else(|| "null".to_owned(), number)
}

fn json_number_u64(value: Option<u64>) -> String {
    value.map_or_else(|| "null".to_owned(), |value| value.to_string())
}

fn json_option(value: Option<&str>) -> String {
    value.map_or_else(|| "null".to_owned(), json_string)
}

fn json_array<'a>(items: impl Iterator<Item = &'a str>) -> String {
    format!("[{}]", items.map(json_string).collect::<Vec<_>>().join(","))
}

fn json_string_map(items: &std::collections::BTreeMap<String, String>) -> String {
    format!(
        "{{{}}}",
        items
            .iter()
            .map(|(key, value)| format!("{}:{}", json_string(key), json_string(value)))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn json_pairs(items: &BTreeMap<String, String>) -> String {
    format!(
        "{{{}}}",
        items
            .iter()
            .map(|(key, value)| format!("{}:{}", json_string(key), json_string(value)))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn json_string(value: &str) -> String {
    let mut result = String::with_capacity(value.len() + 2);
    result.push('"');
    for character in value.chars() {
        match character {
            '"' => result.push_str("\\\""),
            '\\' => result.push_str("\\\\"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            character if character.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(result, "\\u{:04x}", character as u32);
            }
            character => result.push(character),
        }
    }
    result.push('"');
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn cpu_cost_reports_counter_units_and_repeat_variation_per_verified_operation() {
        let summary = CpuMeasurementSummary::from_repeat_totals(
            "test counter",
            "retired_instructions",
            30,
            10,
            vec![120, 100, 110],
        );

        assert_eq!(summary.status, CpuMeasurementStatus::Measured);
        assert_eq!(summary.per_operation_by_repeat, vec![12.0, 10.0, 11.0]);
        assert_eq!(summary.minimum_per_operation, Some(10.0));
        assert_eq!(summary.median_per_operation, Some(11.0));
        assert_eq!(summary.maximum_per_operation, Some(12.0));
        let evidence = summary.evidence();
        assert_eq!(evidence["cpu_unit"], "retired_instructions");
        assert_eq!(evidence["cpu_verified_operations"], "30");
        assert_eq!(evidence["cpu_total_by_repeat"], "120,100,110");
        assert_eq!(
            evidence["cpu_cost_per_verified_operation_by_repeat"],
            "12.000000,10.000000,11.000000"
        );
    }

    #[test]
    fn cpu_cost_distinguishes_unsupported_and_missing_samples() {
        let unsupported = CpuMeasurementSummary::unsupported(
            "host process counter",
            "retired_instructions",
            20,
            10,
            "counter is unavailable on this target",
        );
        assert_eq!(unsupported.status, CpuMeasurementStatus::Unsupported);
        assert!(unsupported.per_operation_by_repeat.is_empty());
        assert_eq!(
            unsupported.evidence()["cpu_cost_median_per_verified_operation"],
            "none"
        );

        let no_samples = CpuMeasurementSummary::from_repeat_totals(
            "host process counter",
            "retired_instructions",
            0,
            0,
            Vec::new(),
        );
        assert_eq!(no_samples.status, CpuMeasurementStatus::NoSamples);
        assert_eq!(no_samples.evidence()["cpu_sample_count"], "0");
        assert_eq!(no_samples.evidence()["cpu_total_by_repeat"], "");
    }

    #[test]
    fn cpu_cost_rejects_a_denominator_that_does_not_match_verified_operations() {
        let summary = CpuMeasurementSummary::from_repeat_totals(
            "test counter",
            "retired_instructions",
            11,
            10,
            vec![120],
        );

        assert_eq!(summary.status, CpuMeasurementStatus::Insufficient);
        assert!(summary.reason.is_some());
        assert_eq!(summary.evidence()["cpu_sample_count"], "1");
        assert_eq!(
            summary.evidence()["cpu_cost_median_per_verified_operation"],
            "none"
        );
    }

    fn plan(variant: &str) -> MeasurementPlan {
        MeasurementPlan {
            scenario: "fixture-echo".to_owned(),
            operation_class: "peer_echo".to_owned(),
            load: LoadModel::ClosedLoop { concurrency: 2 },
            warmup: Duration::from_millis(1),
            duration: Duration::from_millis(20),
            timeout: Duration::from_millis(100),
            max_operations: 10,
            max_attempts_per_operation: 4,
            payload_bytes: 64,
            connection_count: 1,
            connection_reuse: true,
            minimum_latency_samples: 4,
            impairment: BTreeMap::from([("response_delay_ms".to_owned(), "0".to_owned())]),
            resource_limits: BTreeMap::from([("max_operations".to_owned(), "10".to_owned())]),
            fixture_control: BTreeMap::new(),
            match_id: Some("fixture-pair".to_owned()),
            variant: variant.to_owned(),
            repeat: 0,
        }
    }

    fn operation(
        id: u64,
        started_at: Instant,
        latency: Duration,
        outcome: OperationOutcome,
    ) -> LogicalOperation {
        LogicalOperation {
            id,
            submitted_at: started_at + Duration::from_millis(1),
            completed_at: started_at + Duration::from_millis(1) + latency,
            queue_delay: Some(latency / 4),
            outcome,
            attempts: 1,
            retries: 0,
            duplicate_attempts: 0,
            corrupt_responses: u32::from(outcome == OperationOutcome::CorruptResponse),
            attempted_wire_bytes: Some(80),
            useful_bytes: if outcome == OperationOutcome::Verified {
                64
            } else {
                0
            },
        }
    }

    fn collect(plan: MeasurementPlan, latencies: &[u64]) -> MeasurementSummary {
        let start = Instant::now();
        let mut collector = MeasurementCollector::start_at(plan, start).unwrap();
        for (id, latency_ms) in latencies.iter().copied().enumerate() {
            collector
                .record(operation(
                    id as u64,
                    start,
                    Duration::from_millis(latency_ms),
                    OperationOutcome::Verified,
                ))
                .unwrap();
        }
        collector
            .finish_at(start + Duration::from_millis(50))
            .unwrap()
    }

    fn metadata() -> RunMetadata {
        RunMetadata {
            seed: 741,
            revision: "fixture-revision".to_owned(),
            toolchain: "1.95.0".to_owned(),
            features: Vec::new(),
            environment: BTreeMap::from([("fixture".to_owned(), "memory".to_owned())]),
        }
    }

    fn record(variant: &str, repeat: u32, latency_ms: u64) -> MeasurementRecord {
        let mut plan = plan(variant);
        plan.repeat = repeat;
        let summary = collect(plan.clone(), &[latency_ms; 4]);
        MeasurementRecord::new(metadata(), Vec::new(), plan, summary).unwrap()
    }

    #[test]
    fn nearest_rank_quantiles_match_a_known_sample() {
        let summary = collect(plan("baseline"), &[1, 2, 3, 4, 5]);
        assert_eq!(summary.latency.status, SampleStatus::Sufficient);
        assert_eq!(
            summary.latency.samples_ns,
            [1_000_000, 2_000_000, 3_000_000, 4_000_000, 5_000_000]
        );
        assert_eq!(summary.latency.p50_ns, Some(3_000_000));
        assert_eq!(summary.latency.p95_ns, Some(5_000_000));
        assert_eq!(summary.latency.p99_ns, Some(5_000_000));
        assert_eq!(summary.latency.worst_ns, Some(5_000_000));
    }

    #[test]
    fn empty_and_insufficient_samples_never_emit_tail_values() {
        let empty = collect(plan("baseline"), &[]);
        assert_eq!(empty.latency.status, SampleStatus::Empty);
        assert!(empty.latency.p50_ns.is_none());
        assert!(empty.latency.worst_ns.is_none());
        let insufficient = collect(plan("baseline"), &[2, 3]);
        assert_eq!(insufficient.latency.status, SampleStatus::Insufficient);
        assert_eq!(insufficient.latency.sample_count, 2);
        assert!(insufficient.latency.p99_ns.is_none());
    }

    #[test]
    fn delayed_fixture_changes_the_verified_end_to_end_distribution() {
        let start = Instant::now();
        let mut baseline = MeasurementCollector::start_at(plan("baseline"), start).unwrap();
        let mut delayed = MeasurementCollector::start_at(plan("candidate"), start).unwrap();
        for id in 0..4 {
            baseline
                .record(operation(
                    id,
                    start,
                    Duration::from_millis(1),
                    OperationOutcome::Verified,
                ))
                .unwrap();
            delayed
                .record(operation(
                    id,
                    start,
                    Duration::from_millis(3),
                    OperationOutcome::Verified,
                ))
                .unwrap();
        }
        let baseline = baseline
            .finish_at(start + Duration::from_millis(10))
            .unwrap();
        let delayed = delayed
            .finish_at(start + Duration::from_millis(10))
            .unwrap();
        assert_eq!(baseline.latency.p50_ns, Some(1_000_000));
        assert_eq!(delayed.latency.p50_ns, Some(3_000_000));
        assert!(delayed.latency.p50_ns > baseline.latency.p50_ns);
    }

    #[test]
    fn warmup_is_outside_the_measurement_window_but_inside_the_deadline() {
        let start = Instant::now();
        let plan = plan("candidate");
        let mut collector = MeasurementCollector::start_at(plan, start).unwrap();
        assert_eq!(
            collector.measurement_start(),
            start + Duration::from_millis(1)
        );
        assert_eq!(collector.deadline(), start + Duration::from_millis(100));
        collector
            .record(operation(
                1,
                start,
                Duration::from_millis(1),
                OperationOutcome::Verified,
            ))
            .unwrap();
        let summary = collector
            .finish_at(start + Duration::from_millis(10))
            .unwrap();
        assert_eq!(summary.elapsed_ns, 9_000_000);
        assert_eq!(summary.run_wall_time_ns, 10_000_000);
        assert!(summary.deadline_met);
    }

    #[test]
    fn real_delayed_memory_fixture_is_measured_through_verified_completion() {
        // This fixture measures real sleep through completion. Its four
        // submissions need not fit the 20 ms synthetic-clock test window.
        let mut fixture = plan("candidate");
        fixture.warmup = Duration::ZERO;
        fixture.duration = Duration::from_secs(2);
        fixture.timeout = Duration::from_secs(5);
        let mut collector = MeasurementCollector::start_at(fixture, Instant::now()).unwrap();
        for id in 0..4 {
            let submitted_at = Instant::now();
            std::thread::sleep(Duration::from_millis(2));
            let completed_at = Instant::now();
            collector
                .record(LogicalOperation {
                    id,
                    submitted_at,
                    completed_at,
                    queue_delay: None,
                    outcome: OperationOutcome::Verified,
                    attempts: 1,
                    retries: 0,
                    duplicate_attempts: 0,
                    corrupt_responses: 0,
                    attempted_wire_bytes: None,
                    useful_bytes: 64,
                })
                .unwrap();
        }
        let summary = collector.finish().unwrap();
        assert_eq!(summary.verified_operations, 4);
        assert!(summary.deadline_met);
        assert_eq!(summary.latency.status, SampleStatus::Sufficient);
        assert!(summary.latency.p50_ns.unwrap() >= 2_000_000);
        assert_eq!(summary.queue_delay.status, SampleStatus::Empty);
    }

    #[test]
    fn deadline_overrun_is_kept_as_failed_measurement_evidence() {
        let mut plan = plan("candidate");
        plan.minimum_latency_samples = 1;
        let start = Instant::now();
        let mut collector = MeasurementCollector::start_at(plan.clone(), start).unwrap();
        collector
            .record(operation(
                1,
                start,
                Duration::from_millis(1),
                OperationOutcome::Verified,
            ))
            .unwrap();
        let summary = collector
            .finish_at(start + Duration::from_millis(150))
            .unwrap();
        assert!(!summary.deadline_met);
        assert_eq!(
            summary.elapsed_ns,
            Duration::from_millis(20).as_nanos() as u64
        );
        assert_eq!(
            summary.run_wall_time_ns,
            Duration::from_millis(150).as_nanos() as u64
        );
        let record = MeasurementRecord::new(metadata(), Vec::new(), plan, summary).unwrap();
        assert_eq!(record.verdict(), Verdict::Failed);
        assert!(
            record
                .failure()
                .unwrap()
                .contains("exceeded its wall-clock timeout")
        );
        assert!(record.to_json_line().contains("\"deadline_met\":false"));
    }

    #[test]
    fn useful_bytes_count_verified_logical_operations_once() {
        let start = Instant::now();
        let mut collector = MeasurementCollector::start_at(plan("candidate"), start).unwrap();
        let mut retried = operation(
            7,
            start,
            Duration::from_millis(4),
            OperationOutcome::Verified,
        );
        retried.attempts = 3;
        retried.retries = 2;
        retried.duplicate_attempts = 1;
        retried.corrupt_responses = 1;
        retried.attempted_wire_bytes = Some(3 * 80);
        collector.record(retried).unwrap();
        let mut corrupt = operation(
            8,
            start,
            Duration::from_millis(3),
            OperationOutcome::CorruptResponse,
        );
        corrupt.corrupt_responses = 1;
        collector.record(corrupt).unwrap();
        collector.observe_in_flight(2);
        let summary = collector
            .finish_at(start + Duration::from_millis(10))
            .unwrap();
        assert_eq!(summary.offered_operations, 2);
        assert_eq!(summary.attempted_operations, 4);
        assert_eq!(summary.verified_operations, 1);
        assert_eq!(summary.useful_bytes, 64);
        assert_eq!(summary.retries, 2);
        assert_eq!(summary.duplicate_attempts, 1);
        assert_eq!(summary.corrupt_responses, 2);
        assert_eq!(summary.attempted_wire_bytes, Some(320));
        assert!(summary.in_flight_capacity_reached);
    }

    #[test]
    fn timeouts_refusals_and_errors_remain_separate_from_verified_work() {
        let start = Instant::now();
        let mut collector = MeasurementCollector::start_at(plan("candidate"), start).unwrap();
        collector
            .record(operation(
                1,
                start,
                Duration::from_millis(1),
                OperationOutcome::Verified,
            ))
            .unwrap();
        collector
            .record(operation(
                2,
                start,
                Duration::from_millis(5),
                OperationOutcome::TimedOut,
            ))
            .unwrap();
        let mut refused = operation(
            3,
            start,
            Duration::from_millis(1),
            OperationOutcome::Rejected,
        );
        refused.attempts = 0;
        refused.attempted_wire_bytes = Some(0);
        collector.record(refused).unwrap();
        collector
            .record(operation(
                4,
                start,
                Duration::from_millis(1),
                OperationOutcome::Error,
            ))
            .unwrap();
        let summary = collector
            .finish_at(start + Duration::from_millis(10))
            .unwrap();
        assert_eq!(summary.verified_operations, 1);
        assert_eq!(summary.failed_operations, 3);
        assert_eq!(summary.timeouts, 1);
        assert_eq!(summary.rejections, 1);
        assert_eq!(summary.errors, 1);
        assert_eq!(summary.operations_without_attempts, 1);
        assert_eq!(summary.useful_bytes, 64);
    }

    #[test]
    fn duplicate_logical_ids_and_invalid_retry_counts_are_rejected() {
        let start = Instant::now();
        let mut collector = MeasurementCollector::start_at(plan("candidate"), start).unwrap();
        collector
            .record(operation(
                7,
                start,
                Duration::from_millis(1),
                OperationOutcome::Verified,
            ))
            .unwrap();
        assert!(
            collector
                .record(operation(
                    7,
                    start,
                    Duration::from_millis(1),
                    OperationOutcome::Verified
                ))
                .unwrap_err()
                .contains("duplicate logical operation id")
        );
        let mut invalid = operation(
            8,
            start,
            Duration::from_millis(1),
            OperationOutcome::Verified,
        );
        invalid.attempts = 2;
        assert!(collector.record(invalid).unwrap_err().contains("retries"));
    }

    #[test]
    fn matched_comparison_allows_declared_fixture_controls_and_reports_repeat_range() {
        let baseline = vec![record("baseline", 0, 2), record("baseline", 1, 4)];
        let candidate = vec![record("candidate", 0, 3), record("candidate", 1, 6)];
        let mut controlled_baseline = baseline.clone();
        let mut controlled_candidate = candidate.clone();
        for record in &mut controlled_baseline {
            record
                .plan
                .fixture_control
                .insert("response_delay_ms".to_owned(), "0".to_owned());
        }
        for record in &mut controlled_candidate {
            record
                .plan
                .fixture_control
                .insert("response_delay_ms".to_owned(), "2".to_owned());
        }
        let comparison = compare_matched(&controlled_baseline, &controlled_candidate).unwrap();
        assert_eq!(comparison.repeat_count, 2);
        let p50_delta = comparison.p50_latency_delta_ns.as_ref().unwrap();
        assert_eq!(p50_delta.minimum, 1_000_000.0);
        assert_eq!(p50_delta.maximum, 2_000_000.0);
        assert_eq!(
            comparison.p99_latency_delta_ns.as_ref().unwrap().minimum,
            1_000_000.0
        );
        assert_eq!(
            comparison.worst_latency_delta_ns.as_ref().unwrap().maximum,
            2_000_000.0
        );
        assert!(comparison.to_json_line().contains("matched_comparison"));

        let mut varied_control = controlled_baseline.clone();
        varied_control[1]
            .plan
            .fixture_control
            .insert("response_delay_ms".to_owned(), "1".to_owned());
        assert!(
            compare_matched(&varied_control, &controlled_candidate)
                .unwrap_err()
                .contains("baseline conditions changed")
        );

        let mut unavailable_fixture = controlled_candidate.clone();
        unavailable_fixture[0].fixtures.push(FixtureRecord {
            name: "peer".to_owned(),
            required: true,
            status: FixtureAvailability::Unavailable,
            reason: Some("fixture is unavailable".to_owned()),
        });
        assert!(
            compare_matched(&controlled_baseline, &unavailable_fixture)
                .unwrap_err()
                .contains("candidate records do not share")
        );

        let mut changed = candidate;
        for record in &mut changed {
            record.plan.payload_bytes += 1;
        }
        assert!(
            compare_matched(&baseline, &changed)
                .unwrap_err()
                .contains("matched conditions")
        );
    }

    #[test]
    fn measurement_json_marks_insufficient_samples_and_uses_explicit_units() {
        let mut plan = plan("candidate");
        plan.max_operations = 2;
        plan.minimum_latency_samples = 2;
        let start = Instant::now();
        let mut collector = MeasurementCollector::start_at(plan.clone(), start).unwrap();
        collector
            .record(operation(
                1,
                start,
                Duration::from_millis(1),
                OperationOutcome::Verified,
            ))
            .unwrap();
        let summary = collector
            .finish_at(start + Duration::from_millis(10))
            .unwrap();
        let record = MeasurementRecord::new(metadata(), Vec::new(), plan, summary).unwrap();
        let json = record.to_json_line();
        assert!(json.contains("\"status\":\"insufficient\""));
        assert!(json.contains("\"p99_ns\":null"));
        assert!(json.contains("\"useful_bytes_per_second\""));
        assert_eq!(record.verdict(), Verdict::Failed);
    }
}
