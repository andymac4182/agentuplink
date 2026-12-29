//! Resource snapshots and bounded evidence for cancellation qualifications.
//!
//! This module only tracks resources owned by a test fixture. It adds no
//! counters or hooks to production transports. Pair [`ResourceLedger`] with
//! [`crate::fault_schedule::FaultSchedule`] so each snapshot names an event
//! that the fixture actually observed.

use std::{
    collections::BTreeMap,
    error::Error,
    fmt::{self, Display, Formatter},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use crate::fault_schedule::FaultTrace;

const MAX_CHECKPOINTS: usize = 16;
const MAX_LABEL_BYTES: usize = 64;
const MAX_EVIDENCE_BYTES: usize = 8 * 1024;

/// A resource measured by the cancellation fixture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub enum ResourceKind {
    /// Active client and server stream handles owned by the fixture.
    Streams,
    /// Send/open operations currently waiting for progress.
    QueuedSends,
    /// Fixture-owned asynchronous tasks.
    Tasks,
    /// Private stage files that have not been published.
    StagingFiles,
    /// Bytes held by fixture-owned body buffers.
    BodyBytes,
    /// Live fixture-owned byte or stage reservations.
    Reservations,
}

const RESOURCE_KINDS: usize = 6;

struct Counters([AtomicUsize; RESOURCE_KINDS]);

/// Shared, lock-free resource counts for one cancellation qualification.
#[derive(Clone)]
pub struct ResourceLedger(Arc<Counters>);

impl Default for ResourceLedger {
    fn default() -> Self {
        Self(Arc::new(Counters(std::array::from_fn(|_| {
            AtomicUsize::new(0)
        }))))
    }
}

impl ResourceLedger {
    /// Hold a measured amount until the returned guard is dropped.
    pub fn hold(
        &self,
        kind: ResourceKind,
        amount: usize,
    ) -> Result<ResourceLease, ResourceCountError> {
        let counter = &self.0.0[kind as usize];
        counter
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.checked_add(amount)
            })
            .map_err(|_| ResourceCountError::Overflow)?;
        Ok(ResourceLease {
            counters: Arc::clone(&self.0),
            kind,
            amount,
        })
    }

    /// Snapshot every tracked count with acquire ordering.
    pub fn snapshot(&self) -> ResourceSnapshot {
        let load = |kind: ResourceKind| self.0.0[kind as usize].load(Ordering::Acquire);
        ResourceSnapshot {
            streams: load(ResourceKind::Streams),
            queued_sends: load(ResourceKind::QueuedSends),
            tasks: load(ResourceKind::Tasks),
            staging_files: load(ResourceKind::StagingFiles),
            body_bytes: load(ResourceKind::BodyBytes),
            reservations: load(ResourceKind::Reservations),
        }
    }
}

/// RAII accounting for one test-owned resource or byte charge.
#[must_use = "dropping the lease releases its measured resource"]
pub struct ResourceLease {
    counters: Arc<Counters>,
    kind: ResourceKind,
    amount: usize,
}

impl Drop for ResourceLease {
    fn drop(&mut self) {
        let previous = self.counters.0[self.kind as usize].fetch_sub(self.amount, Ordering::AcqRel);
        debug_assert!(previous >= self.amount, "resource lease underflow");
    }
}

/// A point-in-time view of the fixture's resource ownership.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResourceSnapshot {
    pub streams: usize,
    pub queued_sends: usize,
    pub tasks: usize,
    pub staging_files: usize,
    pub body_bytes: usize,
    pub reservations: usize,
}

impl ResourceSnapshot {
    /// Whether every measured resource has returned to its baseline.
    pub const fn is_baseline(self) -> bool {
        self.streams == 0
            && self.queued_sends == 0
            && self.tasks == 0
            && self.staging_files == 0
            && self.body_bytes == 0
            && self.reservations == 0
    }
}

impl Display for ResourceSnapshot {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "streams={},queued_sends={},tasks={},staging_files={},body_bytes={},reservations={}",
            self.streams,
            self.queued_sends,
            self.tasks,
            self.staging_files,
            self.body_bytes,
            self.reservations
        )
    }
}

/// One event-backed resource observation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CancellationCheckpoint {
    pub name: String,
    pub resources: ResourceSnapshot,
}

/// Bounded event and resource evidence for one carrier's cancellation run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CancellationEvidence {
    scenario: String,
    carrier: String,
    trace: FaultTrace,
    checkpoints: Vec<CancellationCheckpoint>,
}

impl CancellationEvidence {
    /// Start an evidence record from the controller's observed trace.
    pub fn new(
        scenario: impl Into<String>,
        carrier: impl Into<String>,
        trace: FaultTrace,
    ) -> Result<Self, EvidenceError> {
        let scenario = scenario.into();
        let carrier = carrier.into();
        if !valid_label(&scenario) || !valid_label(&carrier) {
            return Err(EvidenceError::InvalidLabel);
        }
        Ok(Self {
            scenario,
            carrier,
            trace,
            checkpoints: Vec::new(),
        })
    }

    /// Record one named snapshot at an observed fixture boundary.
    pub fn checkpoint(
        &mut self,
        name: impl Into<String>,
        resources: ResourceSnapshot,
    ) -> Result<(), EvidenceError> {
        let name = name.into();
        if !valid_label(&name) {
            return Err(EvidenceError::InvalidLabel);
        }
        if self.checkpoints.len() == MAX_CHECKPOINTS {
            return Err(EvidenceError::TooManyCheckpoints);
        }
        if self
            .checkpoints
            .iter()
            .any(|checkpoint| checkpoint.name == name)
        {
            return Err(EvidenceError::DuplicateCheckpoint);
        }
        self.checkpoints
            .push(CancellationCheckpoint { name, resources });
        Ok(())
    }

    pub fn trace(&self) -> &FaultTrace {
        &self.trace
    }

    pub fn checkpoints(&self) -> &[CancellationCheckpoint] {
        &self.checkpoints
    }

    /// Compact fields suitable for `qualification::Scenario::evidence`.
    pub fn fields(&self) -> Result<BTreeMap<String, String>, EvidenceError> {
        let events = self.trace.to_text();
        let resources = self
            .checkpoints
            .iter()
            .map(|checkpoint| format!("{}:{}", checkpoint.name, checkpoint.resources))
            .collect::<Vec<_>>()
            .join(";");
        if events.len() > MAX_EVIDENCE_BYTES || resources.len() > MAX_EVIDENCE_BYTES {
            return Err(EvidenceError::EvidenceTooLarge);
        }
        Ok(BTreeMap::from([
            ("scenario".to_owned(), self.scenario.clone()),
            ("carrier".to_owned(), self.carrier.clone()),
            ("event_trace".to_owned(), events),
            ("resource_checkpoints".to_owned(), resources),
        ]))
    }
}

/// Invalid size or label in a cancellation evidence record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvidenceError {
    InvalidLabel,
    TooManyCheckpoints,
    DuplicateCheckpoint,
    EvidenceTooLarge,
}

impl Display for EvidenceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "cancellation evidence error: {self:?}")
    }
}

impl Error for EvidenceError {}

/// Resource accounting overflowed `usize`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceCountError {
    Overflow,
}

impl Display for ResourceCountError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "cancellation resource counter error: {self:?}")
    }
}

impl Error for ResourceCountError {}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL_BYTES
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fault_schedule::FaultSchedule;

    #[test]
    fn dropping_resource_leases_returns_every_counter_to_baseline() {
        let ledger = ResourceLedger::default();
        let streams = ledger.hold(ResourceKind::Streams, 2).unwrap();
        let body = ledger.hold(ResourceKind::BodyBytes, 4096).unwrap();
        assert_eq!(ledger.snapshot().streams, 2);
        assert_eq!(ledger.snapshot().body_bytes, 4096);
        drop(streams);
        drop(body);
        assert!(ledger.snapshot().is_baseline());
    }

    #[test]
    fn evidence_keeps_the_observed_replay_trace_and_named_snapshots() {
        let mut schedule = FaultSchedule::new(360);
        schedule.push_step("client", "cancelled").unwrap();
        let trace = schedule.trace();
        let mut evidence = CancellationEvidence::new("cache_cancel", "h3", trace.clone())
            .expect("valid evidence labels");
        evidence
            .checkpoint("baseline", ResourceSnapshot::default())
            .unwrap();
        let fields = evidence.fields().unwrap();
        assert_eq!(fields.get("event_trace"), Some(&trace.to_text()));
        assert!(fields["resource_checkpoints"].contains("baseline:"));
        assert_eq!(evidence.trace(), &trace);
    }
}
