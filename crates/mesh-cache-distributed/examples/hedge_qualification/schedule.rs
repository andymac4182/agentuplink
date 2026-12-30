//! Deterministic peer start barriers. One worker handles each role.
use mesh_test_support::fault_schedule::{FaultSchedule, FaultScheduleRun, FaultTrace};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
        mpsc::{self, SyncSender},
    },
    thread,
    time::Duration,
};
use tokio::sync::Notify;

const SCHEDULE_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) struct StartGate {
    request: SyncSender<()>,
    state: AtomicU8,
    notify: Notify,
}

impl StartGate {
    fn new() -> (Arc<Self>, mpsc::Receiver<()>) {
        let (request, receiver) = mpsc::sync_channel(1);
        (
            Arc::new(Self {
                request,
                state: AtomicU8::new(0),
                notify: Notify::new(),
            }),
            receiver,
        )
    }

    pub(super) async fn wait_for_start(&self) -> Result<(), io::Error> {
        self.request
            .try_send(())
            .map_err(|error| io::Error::other(format!("fault gate request failed: {error}")))?;
        loop {
            match self.state.load(Ordering::Acquire) {
                1 => return Ok(()),
                2 => return Err(io::Error::other("fault schedule rejected peer start")),
                _ => self.notify.notified().await,
            }
        }
    }

    fn release(&self, succeeded: bool) {
        self.state
            .store(if succeeded { 1 } else { 2 }, Ordering::Release);
        self.notify.notify_one();
    }
}

type GateWorker = thread::JoinHandle<Result<(), String>>;
type GateSequence = (Vec<Arc<StartGate>>, GateWorker);

pub(super) struct StartSchedule {
    pub(super) primary_gates: Vec<Arc<StartGate>>,
    pub(super) alternate_gates: Option<Vec<Arc<StartGate>>>,
    workers: Vec<GateWorker>,
    controller: thread::JoinHandle<Result<FaultTrace, String>>,
    planned: FaultTrace,
}

impl StartSchedule {
    pub(super) fn new(
        seed: u64,
        operations: usize,
        include_alternate: bool,
    ) -> Result<Self, String> {
        let mut schedule = FaultSchedule::new(seed);
        for dependency in ["peer-deadline", "first-byte-delay", "midstream-stall"] {
            schedule
                .note_real_time_dependency(dependency)
                .map_err(|error| error.to_string())?;
        }
        for operation in 0..operations {
            schedule
                .push_step("primary", format!("request-{operation}"))
                .map_err(|error| error.to_string())?;
            if include_alternate {
                schedule
                    .push_step("alternate", format!("request-{operation}"))
                    .map_err(|error| error.to_string())?;
            }
        }
        let planned = schedule.trace();
        let step_count = planned.steps().len();
        let mut run = schedule.start();
        let (primary_gates, primary_worker) =
            schedule_gate_sequence(&mut run, "primary", operations)?;
        let (alternate_gates, alternate_worker) = if include_alternate {
            let (gates, worker) = schedule_gate_sequence(&mut run, "alternate", operations)?;
            (Some(gates), Some(worker))
        } else {
            (None, None)
        };
        let controller = thread::Builder::new()
            .name("hedge-fault-schedule".to_owned())
            .spawn(move || {
                for _ in 0..step_count {
                    run.release_next(SCHEDULE_TIMEOUT)
                        .map_err(|error| error.to_string())?;
                }
                run.finish().map_err(|error| error.to_string())
            })
            .map_err(|error| format!("could not start fault schedule: {error}"))?;
        let mut workers = vec![primary_worker];
        if let Some(worker) = alternate_worker {
            workers.push(worker);
        }
        Ok(Self {
            primary_gates,
            alternate_gates,
            workers,
            controller,
            planned,
        })
    }

    pub(super) fn finish(self) -> Result<String, String> {
        let mut worker_error = None;
        for participant in self.workers {
            match participant.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    worker_error.get_or_insert(error);
                }
                Err(_) => {
                    worker_error
                        .get_or_insert_with(|| "fault schedule participant panicked".to_owned());
                }
            }
        }
        let observed = self
            .controller
            .join()
            .map_err(|_| "fault schedule controller panicked".to_owned())??;
        if let Some(error) = worker_error {
            return Err(error);
        }
        if observed != self.planned {
            return Err("observed fault schedule differs from its replay plan".to_owned());
        }
        Ok(observed.to_text())
    }
}

fn schedule_gate_sequence(
    run: &mut FaultScheduleRun,
    name: &'static str,
    operations: usize,
) -> Result<GateSequence, String> {
    let participant = run
        .participant(name, SCHEDULE_TIMEOUT)
        .map_err(|error| error.to_string())?;
    let mut gates = Vec::with_capacity(operations);
    let mut receivers = Vec::with_capacity(operations);
    for _ in 0..operations {
        let (gate, receiver) = StartGate::new();
        gates.push(gate);
        receivers.push(receiver);
    }
    let worker_gates = gates.clone();
    let worker = thread::Builder::new()
        .name(format!("hedge-fault-{name}"))
        .spawn(move || {
            for (index, (receiver, gate)) in receivers.into_iter().zip(worker_gates).enumerate() {
                let result = receiver
                    .recv_timeout(SCHEDULE_TIMEOUT)
                    .map_err(|error| format!("{name} request {index} was not reached: {error}"))
                    .and_then(|()| {
                        participant
                            .step(format!("request-{index}"))
                            .map_err(|error| error.to_string())
                    });
                gate.release(result.is_ok());
                result?;
            }
            Ok(())
        })
        .map_err(|error| format!("could not start {name} schedule participant: {error}"))?;
    Ok((gates, worker))
}
