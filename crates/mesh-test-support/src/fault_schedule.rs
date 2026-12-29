//! Bounded, replayable step schedules for concurrent fault tests.
//!
//! Each participant blocks at a named step until the controller releases that
//! step in the plan's order. The controller uses bounded waits and fails every
//! registered participant if a step is missing or arrives outside the plan.
//! This module has no production or async-runtime dependencies.

use std::error::Error;
use std::fmt::{Display, Formatter};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::time::{Duration, Instant};

const MAX_SCHEDULE_STEPS: usize = 128;
const MAX_LABEL_BYTES: usize = 64;
const MAX_REAL_TIME_DEPENDENCIES: usize = 16;
const MAX_TRACE_BYTES: usize = 20_000;
const TRACE_HEADER: &str = "agentuplink-fault-schedule-v1";

/// One named synchronization point in a fault schedule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FaultStep {
    participant: String,
    event: String,
}

impl FaultStep {
    /// Construct one step. Labels are short ASCII identifiers so trace files
    /// stay unambiguous and easy to paste into an issue report.
    pub fn new(
        participant: impl Into<String>,
        event: impl Into<String>,
    ) -> Result<Self, ScheduleConfigError> {
        let participant = participant.into();
        let event = event.into();
        if !valid_label(&participant) || !valid_label(&event) {
            return Err(ScheduleConfigError::InvalidLabel);
        }
        Ok(Self { participant, event })
    }

    /// The participant which reaches this step.
    pub fn participant(&self) -> &str {
        &self.participant
    }

    /// The participant-local event name.
    pub fn event(&self) -> &str {
        &self.event
    }
}

impl Display for FaultStep {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.participant, self.event)
    }
}

/// A seed and ordered event trace. A trace can be saved as text and supplied
/// to [`FaultSchedule::replay`] to reproduce the same release order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FaultTrace {
    seed: u64,
    steps: Vec<FaultStep>,
    real_time_dependencies: Vec<String>,
}

impl FaultTrace {
    /// Seed attached to this reproducible scenario.
    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// Ordered steps in the trace.
    pub fn steps(&self) -> &[FaultStep] {
        &self.steps
    }

    /// External timing sources that remain real during this schedule, such as
    /// Redis TTL expiry or socket deadlines.
    pub fn real_time_dependencies(&self) -> &[String] {
        &self.real_time_dependencies
    }

    /// Serialize the trace in a stable, line-oriented format.
    pub fn to_text(&self) -> String {
        let mut text = format!("{TRACE_HEADER}\nseed={}\n", self.seed);
        for step in &self.steps {
            text.push_str("step=");
            text.push_str(&step.participant);
            text.push('\t');
            text.push_str(&step.event);
            text.push('\n');
        }
        for dependency in &self.real_time_dependencies {
            text.push_str("real-time=");
            text.push_str(dependency);
            text.push('\n');
        }
        text
    }

    /// Parse a trace emitted by [`Self::to_text`].
    pub fn parse(text: &str) -> Result<Self, TraceParseError> {
        if text.len() > MAX_TRACE_BYTES {
            return Err(TraceParseError::TooLarge);
        }
        let mut lines = text.lines();
        if lines.next() != Some(TRACE_HEADER) {
            return Err(TraceParseError::InvalidHeader);
        }
        let seed = lines
            .next()
            .and_then(|line| line.strip_prefix("seed="))
            .ok_or(TraceParseError::InvalidSeed)?
            .parse::<u64>()
            .map_err(|_| TraceParseError::InvalidSeed)?;
        let mut steps = Vec::new();
        let mut real_time_dependencies = Vec::new();
        for line in lines {
            if let Some(fields) = line.strip_prefix("step=") {
                let (participant, event) = fields
                    .split_once('\t')
                    .ok_or(TraceParseError::InvalidStep)?;
                if steps.len() == MAX_SCHEDULE_STEPS {
                    return Err(TraceParseError::TooManySteps);
                }
                steps.push(
                    FaultStep::new(participant, event).map_err(|_| TraceParseError::InvalidStep)?,
                );
            } else if let Some(dependency) = line.strip_prefix("real-time=") {
                if real_time_dependencies.len() == MAX_REAL_TIME_DEPENDENCIES {
                    return Err(TraceParseError::TooManyDependencies);
                }
                if !valid_label(dependency) {
                    return Err(TraceParseError::InvalidDependency);
                }
                real_time_dependencies.push(dependency.to_owned());
            } else {
                return Err(TraceParseError::InvalidStep);
            }
        }
        Ok(Self {
            seed,
            steps,
            real_time_dependencies,
        })
    }
}

/// Configuration error while constructing a schedule or participant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScheduleConfigError {
    /// A label is empty, too long, or contains characters outside the trace
    /// format's ASCII identifier set.
    InvalidLabel,
    /// A schedule cannot contain more than 128 barriers.
    TooManySteps,
    /// A trace cannot record more than 16 real-time dependencies.
    TooManyDependencies,
    /// The participant does not occur in the schedule.
    UnknownParticipant,
    /// A participant control handle was already created.
    DuplicateParticipant,
    /// The controller has been completed or failed.
    ScheduleClosed,
}

impl Display for ScheduleConfigError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "fault schedule configuration error: {self:?}")
    }
}

impl Error for ScheduleConfigError {}

/// Error while parsing a saved trace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TraceParseError {
    /// The first line did not identify this trace format.
    InvalidHeader,
    /// The seed was missing or was not an unsigned integer.
    InvalidSeed,
    /// A step row was malformed or contained an invalid label.
    InvalidStep,
    /// The trace exceeded the supported schedule length.
    TooManySteps,
    /// The serialized trace exceeded the byte bound.
    TooLarge,
    /// The trace recorded too many real-time dependencies.
    TooManyDependencies,
    /// A real-time dependency label was malformed.
    InvalidDependency,
}

impl Display for TraceParseError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "fault schedule trace parse error: {self:?}")
    }
}

impl Error for TraceParseError {}

/// Reason a bounded schedule stopped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScheduleErrorKind {
    /// The controller did not observe the next planned step before its bound.
    TimedOut,
    /// A participant did not receive a release before its bound.
    ParticipantTimedOut,
    /// A participant reached a step absent from the remaining plan.
    UnexpectedStep,
    /// The schedule was stopped after another participant failed.
    ScheduleFailed,
    /// The controller was dropped before all planned steps were released.
    Incomplete,
    /// A control channel could not deliver a release or failure signal.
    ControlUnavailable,
}

/// Reproducible context for a failed schedule barrier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScheduleError {
    kind: ScheduleErrorKind,
    seed: u64,
    expected: Option<Box<FaultStep>>,
    observed: Option<Box<FaultStep>>,
    last_observed: Option<Box<FaultStep>>,
    pending: Vec<FaultStep>,
}

impl ScheduleError {
    /// Why the barrier stopped.
    pub fn kind(&self) -> ScheduleErrorKind {
        self.kind
    }

    /// Seed associated with the schedule.
    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// Step the controller was waiting to release.
    pub fn expected(&self) -> Option<&FaultStep> {
        self.expected.as_deref()
    }

    /// Unexpected step that caused a failure, if one was observed.
    pub fn observed(&self) -> Option<&FaultStep> {
        self.observed.as_deref()
    }

    /// Last step released before the failure.
    pub fn last_observed(&self) -> Option<&FaultStep> {
        self.last_observed.as_deref()
    }

    /// Future steps that had arrived at their barriers when the schedule
    /// stopped. They are included in timeout diagnostics and released with an
    /// error so their threads can exit.
    pub fn pending(&self) -> &[FaultStep] {
        &self.pending
    }
}

impl Display for ScheduleError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "fault schedule seed={} {:?}", self.seed, self.kind)?;
        if let Some(expected) = &self.expected {
            write!(f, "; expected {expected}")?;
        }
        if let Some(observed) = &self.observed {
            write!(f, "; observed {observed}")?;
        }
        if let Some(last_observed) = &self.last_observed {
            write!(f, "; last observed {last_observed}")?;
        } else {
            f.write_str("; no step released yet")?;
        }
        if !self.pending.is_empty() {
            write!(f, "; pending {:?}", self.pending)?;
        }
        Ok(())
    }
}

impl Error for ScheduleError {}

/// An explicit ordered plan for deterministic fault injection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FaultSchedule {
    seed: u64,
    steps: Vec<FaultStep>,
    real_time_dependencies: Vec<String>,
}

impl FaultSchedule {
    /// Start an empty schedule with the supplied reproducibility seed.
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            steps: Vec::new(),
            real_time_dependencies: vec!["barrier-timeout".to_owned()],
        }
    }

    /// Append one participant barrier to the planned order.
    pub fn push_step(
        &mut self,
        participant: impl Into<String>,
        event: impl Into<String>,
    ) -> Result<(), ScheduleConfigError> {
        if self.steps.len() == MAX_SCHEDULE_STEPS {
            return Err(ScheduleConfigError::TooManySteps);
        }
        self.steps.push(FaultStep::new(participant, event)?);
        Ok(())
    }

    /// Record a clock that remains wall-clock driven for this scenario. Use
    /// this for evidence involving real Redis TTLs or socket deadlines.
    pub fn note_real_time_dependency(
        &mut self,
        dependency: impl Into<String>,
    ) -> Result<(), ScheduleConfigError> {
        let dependency = dependency.into();
        if !valid_label(&dependency) {
            return Err(ScheduleConfigError::InvalidLabel);
        }
        if self.real_time_dependencies.contains(&dependency) {
            return Ok(());
        }
        if self.real_time_dependencies.len() == MAX_REAL_TIME_DEPENDENCIES {
            return Err(ScheduleConfigError::TooManyDependencies);
        }
        self.real_time_dependencies.push(dependency);
        Ok(())
    }

    /// Return this plan as a replayable trace.
    pub fn trace(&self) -> FaultTrace {
        FaultTrace {
            seed: self.seed,
            steps: self.steps.clone(),
            real_time_dependencies: self.real_time_dependencies.clone(),
        }
    }

    /// Rebuild a schedule from a previously saved trace.
    pub fn replay(trace: FaultTrace) -> Self {
        Self {
            seed: trace.seed,
            steps: trace.steps,
            real_time_dependencies: trace.real_time_dependencies,
        }
    }

    /// Start the controller for this plan.
    pub fn start(self) -> FaultScheduleRun {
        let plan: Arc<[FaultStep]> = Arc::from(self.steps);
        let (sender, receiver) = mpsc::sync_channel(MAX_SCHEDULE_STEPS * 2);
        FaultScheduleRun {
            seed: self.seed,
            plan,
            real_time_dependencies: self.real_time_dependencies,
            sender,
            receiver,
            state: Arc::new(ScheduleState {
                next: AtomicUsize::new(0),
                failure: AtomicU8::new(0),
                closed: std::sync::atomic::AtomicBool::new(false),
            }),
            controls: Vec::new(),
            pending: Vec::new(),
            observed: Vec::new(),
            closed: false,
        }
    }
}

/// Controller for one running schedule.
pub struct FaultScheduleRun {
    seed: u64,
    plan: Arc<[FaultStep]>,
    real_time_dependencies: Vec<String>,
    sender: SyncSender<Message>,
    receiver: Receiver<Message>,
    state: Arc<ScheduleState>,
    controls: Vec<ParticipantControl>,
    pending: Vec<FaultStep>,
    observed: Vec<FaultStep>,
    closed: bool,
}

impl FaultScheduleRun {
    /// Create the single control handle for a named participant. Create all
    /// handles before starting their threads so a failed barrier can release
    /// every participant.
    pub fn participant(
        &mut self,
        name: impl Into<String>,
        timeout: Duration,
    ) -> Result<FaultParticipant, ScheduleConfigError> {
        let name = name.into();
        if !valid_label(&name) {
            return Err(ScheduleConfigError::InvalidLabel);
        }
        if !self.plan.iter().any(|step| step.participant == name) {
            return Err(ScheduleConfigError::UnknownParticipant);
        }
        if self.controls.iter().any(|control| control.name == name) {
            return Err(ScheduleConfigError::DuplicateParticipant);
        }
        if self.closed || self.state.failure().is_some() {
            return Err(ScheduleConfigError::ScheduleClosed);
        }

        let (control_sender, control_receiver) = mpsc::sync_channel(1);
        self.controls.push(ParticipantControl {
            name: name.clone(),
            sender: control_sender,
        });
        Ok(FaultParticipant {
            name,
            timeout,
            sender: self.sender.clone(),
            control: control_receiver,
            plan: self.plan.clone(),
            seed: self.seed,
            state: self.state.clone(),
        })
    }

    /// Wait for and release the next planned barrier. Valid later steps may
    /// arrive early; they remain blocked until their position in the plan.
    pub fn release_next(&mut self, timeout: Duration) -> Result<FaultStep, ScheduleError> {
        if let Some(kind) = self.state.failure() {
            return Err(self.fail_and_release(kind, None));
        }
        let Some(expected) = self.plan.get(self.observed.len()).cloned() else {
            return Err(self.fail_and_release(ScheduleErrorKind::UnexpectedStep, None));
        };

        if let Some(position) = self.pending.iter().position(|step| step == &expected) {
            let step = self.pending.remove(position);
            return self.release(step);
        }

        let started = Instant::now();
        loop {
            let Some(remaining) = timeout.checked_sub(started.elapsed()) else {
                return Err(self.fail_and_release(ScheduleErrorKind::TimedOut, None));
            };
            if remaining.is_zero() {
                return Err(self.fail_and_release(ScheduleErrorKind::TimedOut, None));
            }
            match self.receiver.recv_timeout(remaining) {
                Ok(Message::Step(step)) => {
                    if let Some(kind) = self.state.failure() {
                        return Err(self.fail_and_release(kind, Some(step)));
                    }
                    if step == expected {
                        return self.release(step);
                    }
                    let is_later = self
                        .plan
                        .iter()
                        .skip(self.observed.len() + 1)
                        .any(|planned| planned == &step);
                    if is_later && !self.pending.contains(&step) {
                        self.pending.push(step);
                        continue;
                    }
                    return Err(
                        self.fail_and_release(ScheduleErrorKind::UnexpectedStep, Some(step))
                    );
                }
                Ok(Message::Aborted(step)) => {
                    return Err(self.fail_and_release(
                        self.state
                            .failure()
                            .unwrap_or(ScheduleErrorKind::ParticipantTimedOut),
                        Some(step),
                    ));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    return Err(self.fail_and_release(ScheduleErrorKind::TimedOut, None));
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(self.fail_and_release(ScheduleErrorKind::ControlUnavailable, None));
                }
            }
        }
    }

    /// The full planned trace, including steps not reached by a failed run.
    pub fn plan_trace(&self) -> FaultTrace {
        FaultTrace {
            seed: self.seed,
            steps: self.plan.to_vec(),
            real_time_dependencies: self.real_time_dependencies.clone(),
        }
    }

    /// The ordered sequence released so far.
    pub fn observed_trace(&self) -> FaultTrace {
        FaultTrace {
            seed: self.seed,
            steps: self.observed.clone(),
            real_time_dependencies: self.real_time_dependencies.clone(),
        }
    }

    /// Fail an incomplete run, or return the exact released trace after every
    /// planned step has completed.
    pub fn finish(&mut self) -> Result<FaultTrace, ScheduleError> {
        if let Some(kind) = self.state.failure() {
            return Err(self.fail_and_release(kind, None));
        }
        if self.observed.len() != self.plan.len() {
            return Err(self.fail_and_release(ScheduleErrorKind::Incomplete, None));
        }
        self.closed = true;
        self.state.closed.store(true, Ordering::Release);
        Ok(self.observed_trace())
    }

    fn release(&mut self, step: FaultStep) -> Result<FaultStep, ScheduleError> {
        if let Some(kind) = self.state.failure() {
            return Err(self.fail_and_release(kind, Some(step)));
        }
        let Some(sender) = self
            .controls
            .iter()
            .find(|control| control.name == step.participant)
            .map(|control| control.sender.clone())
        else {
            return Err(self.fail_and_release(ScheduleErrorKind::ControlUnavailable, Some(step)));
        };

        self.observed.push(step.clone());
        self.state
            .next
            .store(self.observed.len(), Ordering::Release);
        match sender.try_send(Control::Release(step.clone())) {
            Ok(()) => Ok(step),
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.observed.pop();
                self.state
                    .next
                    .store(self.observed.len(), Ordering::Release);
                Err(self.fail_and_release(ScheduleErrorKind::ControlUnavailable, Some(step)))
            }
        }
    }

    fn fail_and_release(
        &mut self,
        requested_kind: ScheduleErrorKind,
        observed: Option<FaultStep>,
    ) -> ScheduleError {
        self.state.fail(requested_kind);
        let kind = self.state.failure().unwrap_or(requested_kind);
        let mut pending = std::mem::take(&mut self.pending);
        while let Ok(message) = self.receiver.try_recv() {
            match message {
                Message::Step(step) | Message::Aborted(step) => pending.push(step),
            }
        }
        let error = self.error(kind, observed, pending);
        for control in &self.controls {
            let _ = control.sender.try_send(Control::Fail(kind));
        }
        self.closed = true;
        self.state.closed.store(true, Ordering::Release);
        error
    }

    fn error(
        &self,
        kind: ScheduleErrorKind,
        observed: Option<FaultStep>,
        pending: Vec<FaultStep>,
    ) -> ScheduleError {
        ScheduleError {
            kind,
            seed: self.seed,
            expected: self.plan.get(self.observed.len()).cloned().map(Box::new),
            observed: observed.map(Box::new),
            last_observed: self.observed.last().cloned().map(Box::new),
            pending,
        }
    }
}

impl Drop for FaultScheduleRun {
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.fail_and_release(ScheduleErrorKind::Incomplete, None);
        }
    }
}

/// A participant blocks in [`Self::step`] until the controller releases its
/// next planned barrier or fails the schedule.
pub struct FaultParticipant {
    name: String,
    timeout: Duration,
    sender: SyncSender<Message>,
    control: Receiver<Control>,
    plan: Arc<[FaultStep]>,
    seed: u64,
    state: Arc<ScheduleState>,
}

/// A manually advanced monotonic clock for components that accept an injected
/// test clock. Real Redis TTLs and operating-system socket deadlines are not
/// affected; record them with [`FaultSchedule::note_real_time_dependency`].
#[derive(Clone, Debug, Default)]
pub struct ControlledClock {
    nanoseconds: Arc<AtomicU64>,
}

impl ControlledClock {
    /// Start at monotonic time zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Current simulated monotonic time.
    pub fn now(&self) -> Duration {
        Duration::from_nanos(self.nanoseconds.load(Ordering::Acquire))
    }

    /// Move simulated time forward by a bounded duration.
    pub fn advance_by(&self, duration: Duration) -> Result<Duration, ClockAdvanceError> {
        let increment =
            u64::try_from(duration.as_nanos()).map_err(|_| ClockAdvanceError::Overflow)?;
        let mut current = self.nanoseconds.load(Ordering::Acquire);
        loop {
            let next = current
                .checked_add(increment)
                .ok_or(ClockAdvanceError::Overflow)?;
            match self.nanoseconds.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(Duration::from_nanos(next)),
                Err(observed) => current = observed,
            }
        }
    }
}

/// Failure to advance a controlled monotonic clock within its nanosecond
/// representation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClockAdvanceError {
    /// The requested duration or accumulated time exceeded `u64` nanoseconds.
    Overflow,
}

impl Display for ClockAdvanceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "controlled clock error: {self:?}")
    }
}

impl Error for ClockAdvanceError {}

impl FaultParticipant {
    /// Enter a named barrier and wait for the controller's ordered release.
    pub fn step(&self, event: impl Into<String>) -> Result<(), ScheduleError> {
        let step = FaultStep::new(self.name.clone(), event)
            .map_err(|_| self.error(ScheduleErrorKind::UnexpectedStep, None))?;
        if let Some(kind) = self.state.failure() {
            return Err(self.error(kind, Some(step)));
        }
        if self.state.closed.load(Ordering::Acquire)
            || self.state.next.load(Ordering::Acquire) >= self.plan.len()
        {
            return Err(self.error(ScheduleErrorKind::UnexpectedStep, Some(step)));
        }
        match self.sender.try_send(Message::Step(step.clone())) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.state.fail(ScheduleErrorKind::ControlUnavailable);
                return Err(self.error(ScheduleErrorKind::ControlUnavailable, Some(step)));
            }
        }
        match self.control.recv_timeout(self.timeout) {
            Ok(Control::Release(released)) if released == step => Ok(()),
            Ok(Control::Release(_)) => {
                Err(self.error(ScheduleErrorKind::UnexpectedStep, Some(step)))
            }
            Ok(Control::Fail(kind)) => Err(self.error(kind, Some(step))),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.state.fail(ScheduleErrorKind::ParticipantTimedOut);
                let _ = self.sender.try_send(Message::Aborted(step.clone()));
                Err(self.error(ScheduleErrorKind::ParticipantTimedOut, Some(step)))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                Err(self.error(ScheduleErrorKind::ControlUnavailable, Some(step)))
            }
        }
    }

    fn error(&self, kind: ScheduleErrorKind, observed: Option<FaultStep>) -> ScheduleError {
        let next = self.state.next.load(Ordering::Acquire);
        ScheduleError {
            kind,
            seed: self.seed,
            expected: self.plan.get(next).cloned().map(Box::new),
            observed: observed.map(Box::new),
            last_observed: next
                .checked_sub(1)
                .and_then(|index| self.plan.get(index))
                .cloned()
                .map(Box::new),
            pending: Vec::new(),
        }
    }
}

struct ScheduleState {
    next: AtomicUsize,
    failure: AtomicU8,
    closed: std::sync::atomic::AtomicBool,
}

impl ScheduleState {
    fn fail(&self, kind: ScheduleErrorKind) {
        let code = failure_code(kind);
        let _ = self
            .failure
            .compare_exchange(0, code, Ordering::AcqRel, Ordering::Acquire);
    }

    fn failure(&self) -> Option<ScheduleErrorKind> {
        failure_from_code(self.failure.load(Ordering::Acquire))
    }
}

struct ParticipantControl {
    name: String,
    sender: SyncSender<Control>,
}

enum Message {
    Step(FaultStep),
    Aborted(FaultStep),
}

enum Control {
    Release(FaultStep),
    Fail(ScheduleErrorKind),
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL_BYTES
        && label.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'/')
        })
}

fn failure_code(kind: ScheduleErrorKind) -> u8 {
    match kind {
        ScheduleErrorKind::TimedOut => 1,
        ScheduleErrorKind::ParticipantTimedOut => 2,
        ScheduleErrorKind::UnexpectedStep => 3,
        ScheduleErrorKind::ScheduleFailed => 4,
        ScheduleErrorKind::Incomplete => 5,
        ScheduleErrorKind::ControlUnavailable => 6,
    }
}

fn failure_from_code(code: u8) -> Option<ScheduleErrorKind> {
    match code {
        0 => None,
        1 => Some(ScheduleErrorKind::TimedOut),
        2 => Some(ScheduleErrorKind::ParticipantTimedOut),
        3 => Some(ScheduleErrorKind::UnexpectedStep),
        4 => Some(ScheduleErrorKind::ScheduleFailed),
        5 => Some(ScheduleErrorKind::Incomplete),
        6 => Some(ScheduleErrorKind::ControlUnavailable),
        _ => Some(ScheduleErrorKind::ScheduleFailed),
    }
}
