//! Repeated, finite, fully validated calls for the closed-loop collector.
use std::{
    collections::HashMap,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use mesh_test_support::measurement::{LogicalOperation, OperationOutcome};
use mesh_transport::isolation::WorkClass;
use tokio::{
    task::JoinSet,
    time::{Instant, sleep, timeout_at},
};

use super::{
    Bodies, CallRecorder, Client, Error, MAX_MEASURED_CALL_TIMEOUT, Outcome, PostOpenSample,
    ReplyMismatch, Window, admitted, exchange_body, number,
};

pub(super) struct Measured {
    callers: u64,
    class: WorkClass,
    input: usize,
    output: u64,
    charge: usize,
    wait: bool,
    pause: Duration,
    path: String,
    admission: Option<Arc<admitted::Phase>>,
    peer_classified: bool,
    post_open_diagnostic: bool,
    recorder: Arc<CallRecorder>,
}

struct Attempt {
    result: Result<u64, Error>,
    outcome: OperationOutcome,
    queue_delay: Option<Duration>,
    attempts: u32,
    post_open: Option<PostOpenSample>,
}

impl Measured {
    pub(super) fn new(
        class: WorkClass,
        route: &str,
        values: &HashMap<String, String>,
        pause: Duration,
        admission: Option<Arc<admitted::Phase>>,
        recorder: Arc<CallRecorder>,
    ) -> Result<Self, Error> {
        let input = usize::try_from(number(values, "in", 256))?;
        let output = number(values, "out", 1024);
        Ok(Self {
            callers: number(values, "c", 32),
            class,
            input,
            output,
            pause,
            admission,
            peer_classified: false,
            post_open_diagnostic: false,
            recorder,
            charge: admitted::charge(input, output)?,
            wait: number(values, "wait", 1) == 1,
            path: format!("{route}?in={input}&out={output}"),
        })
    }

    pub(super) fn peer(
        class: WorkClass,
        route: &str,
        values: &HashMap<String, String>,
        pause: Duration,
        post_open_diagnostic: bool,
        recorder: Arc<CallRecorder>,
    ) -> Result<Self, Error> {
        let mut measured = Self::new(class, route, values, pause, None, recorder)?;
        measured.peer_classified = true;
        measured.post_open_diagnostic = post_open_diagnostic;
        Ok(measured)
    }

    async fn perform(&self, client: &Client, bodies: &Bodies, submitted: Instant) -> Attempt {
        let deadline = submitted + MAX_MEASURED_CALL_TIMEOUT;
        let permit = if self.peer_classified {
            None
        } else {
            match admitted::admit(
                self.admission.as_deref(),
                self.class,
                self.charge,
                submitted,
                deadline,
            )
            .await
            {
                Ok(permit) => Some(permit),
                Err(error) => {
                    return Attempt {
                        outcome: admitted::refusal(&error),
                        result: Err(error.into()),
                        queue_delay: Some(submitted.elapsed()),
                        attempts: 0,
                        post_open: None,
                    };
                }
            }
        };
        let mut queue_delay = permit.as_ref().and_then(|permit| permit.queued);
        let response = timeout_at(deadline, async {
            let (exchange, opened_at) = if self.peer_classified {
                let opened = client.open_classified(&self.path, self.class).await;
                let opened_at = self.post_open_diagnostic.then(Instant::now);
                queue_delay = Some(submitted.elapsed());
                (opened?, opened_at)
            } else {
                (client.open(&self.path).await?, None)
            };
            exchange_body::<true>(
                exchange,
                bodies,
                self.input,
                self.output,
                self.wait,
                self.pause,
                opened_at,
            )
            .await
        })
        .await;
        drop(permit);
        let queue_delay = queue_delay.or_else(|| self.peer_classified.then(|| submitted.elapsed()));
        let (result, outcome, post_open) = match response {
            Ok(Ok((bytes, phases))) => (Ok(bytes), OperationOutcome::Verified, phases),
            Ok(Err(error)) if error.as_ref().downcast_ref::<ReplyMismatch>().is_some() => {
                (Err(error), OperationOutcome::CorruptResponse, None)
            }
            Ok(Err(error)) => {
                let outcome = if self.peer_classified {
                    error
                        .as_ref()
                        .downcast_ref::<tunnel_transport::PeerTransportError>()
                        .map_or(OperationOutcome::Error, peer_error_outcome)
                } else {
                    OperationOutcome::Error
                };
                (Err(error), outcome, None)
            }
            Err(_) => (
                Err("measured operation exceeded its deadline".into()),
                OperationOutcome::TimedOut,
                None,
            ),
        };
        Attempt {
            result,
            outcome,
            queue_delay,
            attempts: 1,
            post_open,
        }
    }

    async fn worker(&self, client: &Client, bodies: &Bodies, window: Window) -> Outcome {
        let mut outcome = Outcome::default();
        if self.post_open_diagnostic {
            outcome.post_open = Some(super::PostOpenTotals::new(self.pause.as_nanos()));
        }
        if self.peer_classified && Instant::now() < window.start {
            tokio::time::sleep_until(window.start).await;
        }
        loop {
            let submitted_at = Instant::now();
            if submitted_at >= window.end {
                break;
            }
            let id = if window.holds(submitted_at) {
                let Some(id) = self.recorder.start() else {
                    break;
                };
                Some(id)
            } else {
                None
            };
            let attempt = self.perform(client, bodies, submitted_at).await;
            let completed_at = Instant::now();
            let useful_bytes = match &attempt.result {
                Ok(bytes) => {
                    if id.is_some()
                        && let (Some(totals), Some(sample)) =
                            (&mut outcome.post_open, attempt.post_open)
                    {
                        totals.record(sample);
                    }
                    if window.holds(completed_at) {
                        outcome.verified_call(self.input, self.output);
                        outcome.call_completions += 1;
                        outcome.bytes += *bytes;
                        outcome.warmup_completions += u64::from(id.is_none());
                    } else if id.is_some() {
                        outcome.drained_completions += 1;
                    }
                    *bytes
                }
                Err(error) => {
                    outcome.failed(error);
                    outcome.refusals += u64::from(attempt.outcome == OperationOutcome::Rejected);
                    outcome.timeouts += u64::from(attempt.outcome == OperationOutcome::TimedOut);
                    0
                }
            };
            if let Some(id) = id {
                outcome.measurement_operations.push(LogicalOperation {
                    id,
                    submitted_at: submitted_at.into_std(),
                    completed_at: completed_at.into_std(),
                    queue_delay: attempt.queue_delay,
                    outcome: attempt.outcome,
                    attempts: attempt.attempts,
                    retries: 0,
                    duplicate_attempts: 0,
                    corrupt_responses: u32::from(
                        attempt.outcome == OperationOutcome::CorruptResponse,
                    ),
                    attempted_wire_bytes: None,
                    useful_bytes,
                });
                self.recorder.finish();
            }
            if attempt.result.is_err() {
                sleep(Duration::from_millis(5)).await;
            }
        }
        outcome
    }

    pub(super) async fn run(
        self: Arc<Self>,
        client: Arc<Client>,
        bodies: Arc<Bodies>,
        window: Window,
    ) -> Outcome {
        let mut tasks = JoinSet::new();
        for _ in 0..self.callers {
            let (client, bodies, plan) = (client.clone(), bodies.clone(), self.clone());
            tasks.spawn(async move { plan.worker(&client, &bodies, window).await });
        }
        let mut outcome = Outcome::default();
        while let Some(done) = tasks.join_next().await {
            outcome.merge(done.expect("a measured exchange task"));
        }
        outcome.peak_in_flight = self.recorder.peak_in_flight.load(Ordering::Relaxed);
        outcome
    }
}

fn peer_error_outcome(error: &tunnel_transport::PeerTransportError) -> OperationOutcome {
    use tunnel_transport::PeerTransportError;
    match error {
        PeerTransportError::Capacity
        | PeerTransportError::PolicyRejected
        | PeerTransportError::PinsUnavailable
        | PeerTransportError::GoAway => OperationOutcome::Rejected,
        PeerTransportError::Timeout => OperationOutcome::TimedOut,
        _ => OperationOutcome::Error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Options,
        load::{call_measurement, finish_call_measurement, parse},
    };

    #[test]
    fn headline_percentiles_follow_nearest_rank_and_the_sample_threshold() {
        // A single 2.979s tail out of 66 must be the nearest-rank p99.
        let start = Instant::now() - Duration::from_secs(5);
        let window = Window {
            start,
            end: start + Duration::from_secs(4),
        };
        for (minimum, expected) in [(5, "2979.000000"), (100, "null")] {
            let controls = parse(&format!("c=2,in=1,out=1,min-samples={minimum}"));
            let measurement = call_measurement(
                &Options::default(),
                &controls,
                "h3",
                1,
                start,
                Duration::ZERO,
                Duration::from_secs(4),
            )
            .unwrap();
            let operations = (0..66)
                .map(|id| {
                    let submitted = start.into_std() + Duration::from_millis(id * 10);
                    let latency = Duration::from_millis(if id == 65 { 2979 } else { 3 });
                    LogicalOperation {
                        id,
                        submitted_at: submitted,
                        completed_at: submitted + latency,
                        queue_delay: Some(Duration::ZERO),
                        outcome: OperationOutcome::Verified,
                        attempts: 1,
                        retries: 0,
                        duplicate_attempts: 0,
                        corrupt_responses: 0,
                        attempted_wire_bytes: None,
                        useful_bytes: 2,
                    }
                })
                .collect();
            let record = finish_call_measurement(measurement, operations, 1).unwrap();
            let json = Outcome::default().json("call", window, Some(&record));
            assert!(json.contains("\"latency_samples\":66,"));
            assert!(json.contains(&format!("\"p99_ms\":{expected},")));
        }
    }
}
