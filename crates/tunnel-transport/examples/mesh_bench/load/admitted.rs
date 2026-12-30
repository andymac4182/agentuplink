//! One closed-loop workload on a shared connection. Both policies reserve
//! the same number of streams, queued operations and in-flight payload bytes.
use std::{collections::HashMap, sync::Arc, time::Duration};

use mesh_test_support::measurement::{LogicalOperation, OperationOutcome};
use mesh_transport::{
    admission::{
        AdmissionBudget, AdmissionBudgetDirectory, AdmissionError, AdmissionLimits,
        AdmissionReservation, AdmissionResource,
    },
    isolation::{IsolationBudget, IsolationError, IsolationLimits, IsolationPermit, WorkClass},
};
use tokio::time::Instant;

use super::{
    ENVELOPE, Error, MAX_MEASURED_CALL_TIMEOUT, MAX_MEASURED_CALLERS, Options, Window, number,
};

/// Holds the one warmed connection's admission charge for this phase.
/// The actual dial count is checked independently on both carriers.
pub(super) struct Phase {
    budget: AdmissionBudget,
    lanes: Option<IsolationBudget>,
    _connection: AdmissionReservation,
    limits: IsolationLimits,
}

struct Charges {
    _stream: AdmissionReservation,
    _lane: Option<IsolationPermit>,
    _bytes: AdmissionReservation,
}

impl Phase {
    pub(super) fn from_options(
        options: &Options,
        mode: &str,
        peers: usize,
        phase: &str,
    ) -> Result<Option<Arc<Self>>, Error> {
        let Some(policy) = options.0.get("isolation") else {
            return Ok(None);
        };
        if options.number("measure", 0) != 1
            || peers != 1
            || options.number("conns", 1) != 1
            || !matches!(mode, "h2" | "h3")
        {
            return Err("--isolation requires --measure 1 and a single HTTP/2 or HTTP/3 connection to one peer".into());
        }
        let mut rpc = false;
        let mut bulk = false;
        for load in phase.split('+') {
            match load.split(',').next() {
                Some("call") if !rpc => rpc = true,
                Some("bulk") if !bulk => bulk = true,
                _ => return Err("isolation accepts one call load, one bulk load, or both".into()),
            }
        }
        let streams = usize::try_from(options.number("streams", 128))?;
        let lanes = IsolationLimits::new(
            usize::try_from(options.number("rpc-slots", (streams / 2) as u64))?,
            usize::try_from(options.number("bulk-slots", (streams - streams / 2) as u64))?,
        );
        let bytes = match options.number("conn-window", 0) {
            0 => tunnel_transport::PeerTransportLimits::default().max_connection_body_bytes,
            value => usize::try_from(value)?,
        };
        let queued = usize::try_from(options.number("queue-slots", 2 * MAX_MEASURED_CALLERS))?;
        let limits = AdmissionLimits::new(1, streams, queued, bytes);
        let budget = AdmissionBudgetDirectory::new(limits, limits, 1)?.budget_for(())?;
        let connection = budget.try_reserve(AdmissionResource::Connections, 1)?;
        // Validate the exact same configuration on both sides of a pair.
        let partitioned = IsolationBudget::new(budget.clone(), lanes)?;
        let lanes_enabled = match policy.as_str() {
            "0" => None,
            "1" => Some(partitioned),
            _ => return Err("--isolation must be 0 or 1".into()),
        };
        Ok(Some(Arc::new(Self {
            budget,
            lanes: lanes_enabled,
            _connection: connection,
            limits: lanes,
        })))
    }

    async fn reserve(
        &self,
        class: WorkClass,
        bytes: usize,
        deadline: Instant,
    ) -> Result<Charges, IsolationError> {
        let stream = AdmissionResource::ActiveStreams;
        let (stream, lane) = if let Some(lanes) = &self.lanes {
            let (slot, permit) = lanes.reserve_until(class, deadline).await?.into_parts();
            (slot, Some(permit))
        } else {
            let slot = match self.budget.try_reserve(stream, 1) {
                Ok(slot) => slot,
                Err(AdmissionError::BudgetExceeded { .. }) => {
                    let queued = self.budget.try_reserve(AdmissionResource::QueuedWork, 1);
                    match queued {
                        Ok(_waiting) => self.budget.reserve_until(stream, 1, deadline).await?,
                        Err(error) => self.budget.try_reserve(stream, 1).map_err(|_| error)?,
                    }
                }
                Err(error) => return Err(error.into()),
            };
            (slot, None)
        };
        // Charge the entire finite exchange, including the envelope, until
        // the response is validated. This is an application occupancy bound,
        // separate from each carrier's own flow-control and receive windows.
        let payload = self
            .budget
            .try_reserve(AdmissionResource::ChargedBytes, bytes)?;
        Ok(Charges {
            _stream: stream,
            _lane: lane,
            _bytes: payload,
        })
    }

    pub(super) fn report(&self, dial_count: u64, overlaps: usize) -> Result<String, Error> {
        let usage = self.budget.usage();
        for scope in [usage.peer, usage.global] {
            if scope.active_streams.used != 0
                || scope.queued_work.used != 0
                || scope.charged_bytes.used != 0
                || scope.connections.used != 1
            {
                return Err("the measured phase retained admission charges".into());
            }
        }
        if dial_count != 1 {
            return Err("an isolation trial requires exactly one physical dial".into());
        }
        let total = usage.global;
        Ok(format!(
            ",\"actual_dials\":{dial_count},\"isolation\":{},\"rpc_slots\":{},\"bulk_slots\":{},\"overlapped_operations\":{},\
             \"peak_active_streams\":{},\"peak_charged_bytes\":{},\"peak_queue\":{},\"queue_slots\":{}",
            u8::from(self.lanes.is_some()),
            self.limits.rpc_slots,
            self.limits.bulk_slots,
            overlaps,
            total.active_streams.high_water,
            total.charged_bytes.high_water,
            total.queued_work.high_water,
            total.queued_work.maximum,
        ))
    }

    pub(super) fn metrics(&self, class: WorkClass) -> Metrics {
        let usage = self.budget.usage().global;
        let mut stats = Metrics {
            peak_charged_bytes: usage.charged_bytes.high_water,
            peak_queue: usage.queued_work.high_water,
            ..Metrics::default()
        };
        if let Some(lanes) = &self.lanes {
            let lane = match class {
                WorkClass::Rpc => lanes.usage().rpc,
                WorkClass::Bulk => lanes.usage().bulk,
            };
            stats.saturation_count = lane.saturation_count;
            stats.class_peak_queue = Some(lane.queued_high_water);
        }
        stats
    }
}

#[derive(Default)]
pub(super) struct Metrics {
    peak_charged_bytes: usize,
    peak_queue: usize,
    class_peak_queue: Option<usize>,
    saturation_count: usize,
}

impl Metrics {
    pub(super) fn json(
        &self,
        operations: &[LogicalOperation],
        refusals: u64,
        timeouts: u64,
    ) -> String {
        let waits = operations.iter().filter_map(|op| op.queue_delay);
        let total: Duration = waits.clone().sum();
        let longest = waits.max().unwrap_or_default();
        let mut fields = format!(
            ",\"refusals\":{refusals},\"timeouts\":{timeouts},\"peak_charged_bytes\":{},\
             \"peak_queue\":{},\"queue_delay_total_ms\":{:.6},\"queue_delay_max_ms\":{:.6}",
            self.peak_charged_bytes,
            self.peak_queue,
            total.as_secs_f64() * 1000.0,
            longest.as_secs_f64() * 1000.0
        );
        if let Some(peak) = self.class_peak_queue {
            fields.push_str(&format!(
                ",\"class_peak_queue\":{peak},\"saturation_count\":{}",
                self.saturation_count
            ));
        }
        fields
    }
}

/// Bulk progress counts only entire exchanges with a verified request,
/// response and end-of-stream. Never credit bytes left in the socket.
pub(super) fn bulk_config(values: &mut HashMap<String, String>) -> Result<Duration, Error> {
    let bytes = number(values, "bytes", 0);
    let pause = Duration::from_millis(number(values, "pause-ms", 0));
    let concurrency = number(values, "k", 1);
    if bytes == 0 || pause >= MAX_MEASURED_CALL_TIMEOUT || values.contains_key("rate") {
        return Err(
            "measured bulk requires positive bytes, bounded pause and closed-loop load".into(),
        );
    }
    let (input, output) = match values.get("dir").map(String::as_str) {
        Some("up") if pause.is_zero() => (bytes, 0),
        Some("down") => (0, bytes),
        _ => return Err("measured bulk needs dir=up|down and only downloads can pause".into()),
    };
    for (key, value) in [
        ("in", input),
        ("out", output),
        ("c", concurrency),
        ("wait", 1),
    ] {
        if values.insert(key.to_owned(), value.to_string()).is_some() {
            return Err(format!("{key} conflicts with measured bulk settings").into());
        }
    }
    Ok(pause)
}

pub(super) fn charge(input: usize, output: u64) -> Result<usize, Error> {
    input
        .checked_add(usize::try_from(output)?)
        .and_then(|bytes| bytes.checked_add(ENVELOPE))
        .ok_or_else(|| "in-flight byte charge overflow".into())
}

pub(super) struct Admission {
    _charges: Option<Charges>,
    pub(super) queued: Option<Duration>,
}

pub(super) async fn admit(
    phase: Option<&Phase>,
    class: WorkClass,
    bytes: usize,
    submitted: Instant,
    deadline: Instant,
) -> Result<Admission, IsolationError> {
    match phase {
        None => Ok(Admission {
            _charges: None,
            queued: None,
        }),
        Some(phase) => Ok(Admission {
            _charges: Some(phase.reserve(class, bytes, deadline).await?),
            queued: Some(submitted.elapsed()),
        }),
    }
}

pub(super) fn refusal(error: &IsolationError) -> OperationOutcome {
    match error {
        IsolationError::ClassDeadline { .. }
        | IsolationError::Admission(
            AdmissionError::Deadline { .. } | AdmissionError::DeadlinePassed { .. },
        ) => OperationOutcome::TimedOut,
        _ => OperationOutcome::Rejected,
    }
}

/// Count verified RPCs overlapping at least one verified bulk exchange after
/// admission. Submissions waiting in either queue cannot establish overlap.
pub(super) fn overlap_count(
    rpcs: &[LogicalOperation],
    bulk: &[LogicalOperation],
    window: Window,
) -> usize {
    let intervals = |operations: &[LogicalOperation]| {
        let mut items = operations
            .iter()
            .filter_map(|op| {
                let start = op.submitted_at.checked_add(op.queue_delay?)?;
                let end = op.completed_at;
                (op.outcome == OperationOutcome::Verified
                    && start < end
                    && window.holds(start.into())
                    && window.holds(end.into()))
                .then_some((start, end))
            })
            .collect::<Vec<_>>();
        items.sort_unstable();
        items
    };
    let mut pending = intervals(bulk).into_iter().peekable();
    let mut latest = None;
    let mut overlapping = 0;
    for (rpc_start, rpc_end) in intervals(rpcs) {
        while let Some((_, end)) = pending.next_if(|(start, _)| *start <= rpc_start) {
            latest = Some(latest.map_or(end, |prior: std::time::Instant| prior.max(end)));
        }
        if latest.is_some_and(|end| end > rpc_start)
            || pending.peek().is_some_and(|(start, _)| *start < rpc_end)
        {
            overlapping += 1;
        }
    }
    overlapping
}

#[cfg(test)]
mod tests;
