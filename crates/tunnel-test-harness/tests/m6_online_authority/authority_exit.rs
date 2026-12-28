//! Closed diagnostics for the real authority. A state failure takes precedence
//! even if shutdown or a Redis conflict won the supervisor's exit race.
use super::{Duration, GateResult, ManagedProcess, PROCESS_BOUND, require};
use rustix::process::{Pid, Signal, kill_process};
use std::{collections::BTreeMap, os::unix::process::ExitStatusExt, process::ExitStatus};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Expected {
    RequestedStop,
    ChangedRun,
}

#[derive(Clone, Copy)]
enum Action {
    AlreadyExited(ExitStatus),
    AwaitRefusal,
    ExitedDuringInterrupt,
    InterruptSent,
}

// ManagedProcess::request_stop is intentionally idempotent. A successful
// no-op there would let an exit between two polls pass as a requested stop.
// Make one decision on the owned, unreaped child and issue SIGINT directly,
// without yielding, spawning a helper or treating a missing process as success.
fn begin(child: &mut ManagedProcess, expected: Expected) -> GateResult<Action> {
    let id = child.id();
    decide(
        expected,
        || child.try_wait().map_err(|_| "read authority status"),
        || {
            let pid = id
                .and_then(|id| i32::try_from(id).ok())
                .and_then(Pid::from_raw)
                .ok_or("no live authority to interrupt")?;
            kill_process(pid, Signal::INT).map_err(|_| "signal authority stop")
        },
    )
}

fn decide(
    expected: Expected,
    mut status: impl FnMut() -> GateResult<Option<ExitStatus>>,
    interrupt: impl FnOnce() -> GateResult,
) -> GateResult<Action> {
    if let Some(status) = status()? {
        return Ok(Action::AlreadyExited(status));
    }
    if expected == Expected::ChangedRun {
        return Ok(Action::AwaitRefusal);
    }
    interrupt()?;
    // A successful kill(2) alone cannot prove a child was still running.
    // If already waitable now, the order of stop and exit is ambiguous.
    match status()? {
        Some(_) => Ok(Action::ExitedDuringInterrupt),
        None => Ok(Action::InterruptSent),
    }
}

const RUN_REFUSAL: &str = "tunnel-authority: Redis run differs from independent durable approval; recovery required. Use approve-redis-restart only after an in-place restart with the old run unreachable";
const CONFLICT: &str = "tunnel-authority: membership publication conflict; independent authority state review required";

#[derive(Debug, Default)]
struct Events<'a> {
    confirmed: usize,
    connect_failed: usize,
    reserve_failed: usize,
    publish_failed: usize,
    run_refused: usize,
    conflict: usize,
    other_error: usize,
    state_failure: Option<BTreeMap<&'a str, &'a str>>,
}

impl<'a> Events<'a> {
    fn read(stderr: &'a str) -> Self {
        let mut events = Self::default();
        for line in stderr.lines() {
            match line {
                "authority_publication_confirmed" => events.confirmed += 1,
                "authority_publication_unavailable: stage=connect" => events.connect_failed += 1,
                "authority_publication_unavailable: stage=reserve" => events.reserve_failed += 1,
                "authority_publication_unavailable: stage=publish" => events.publish_failed += 1,
                RUN_REFUSAL => events.run_refused += 1,
                CONFLICT => events.conflict += 1,
                _ if line.starts_with("authority_state_failure") => {
                    events.state_failure.get_or_insert_with(|| {
                        line.split_ascii_whitespace()
                            .filter_map(|field| field.split_once('='))
                            .filter(|&(name, value)| match name {
                                "operation" => matches!(
                                    value,
                                    "checkpoint" | "reserve" | "confirm" | "readiness"
                                ),
                                "cause" => {
                                    matches!(value, "timeout" | "worker_lost" | "state_write")
                                }
                                "worker" => matches!(
                                    value,
                                    "pending" | "returned" | "lost" | "state_write_failed"
                                ),
                                "elapsed_ms"
                                | "budget_ms"
                                | "spawn_to_start_ms"
                                | "worker_ms"
                                | "completion_scheduling_ms"
                                | "load_ms"
                                | "file_write_ms"
                                | "file_sync_ms"
                                | "recheck_ms"
                                | "rename_ms"
                                | "parent_sync_ms" => {
                                    value.len() <= 10 && value.parse::<u32>().is_ok()
                                }
                                _ => false,
                            })
                            .collect()
                    });
                }
                _ if line.starts_with("tunnel-authority:") => events.other_error += 1,
                _ => {}
            }
        }
        events
    }

    fn check(
        &self,
        expected: Expected,
        action: Action,
        code: Option<i32>,
        forced: bool,
    ) -> GateResult {
        require(
            self.state_failure.is_none(),
            "authority state operation failed",
        )?;
        require(!forced, "authority required a forced kill")?;
        // A failed publisher worker also emits CONFLICT. It cannot identify
        // a Redis run change, even when the process exits with status one.
        require(self.conflict == 0, "authority publication conflict")?;
        match expected {
            Expected::ChangedRun => require(
                matches!(action, Action::AlreadyExited(_) | Action::AwaitRefusal)
                    && code == Some(1)
                    && self.run_refused == 1
                    && self.other_error == 0,
                "authority did not exit with the expected changed-run refusal",
            ),
            Expected::RequestedStop => {
                require(
                    !matches!(action, Action::ExitedDuringInterrupt),
                    "authority exit raced the stop request",
                )?;
                require(
                    matches!(action, Action::InterruptSent),
                    "authority exited before the stop request",
                )?;
                require(
                    code == Some(0) && self.run_refused == 0 && self.other_error == 0,
                    "authority did not stop cleanly after the request",
                )
            }
        }
    }
}

pub(super) async fn finish(mut child: ManagedProcess, expected: Expected) -> GateResult {
    // Even a failed signal must leave final status and drained diagnostics.
    let action = begin(&mut child, expected);
    let before = match action {
        Ok(Action::AlreadyExited(status)) => Some(status),
        _ => None,
    };
    let grace = match expected {
        Expected::ChangedRun => Duration::from_secs(50),
        Expected::RequestedStop => PROCESS_BOUND,
    };
    let (status, forced, stderr) = child
        .shutdown_with_stderr(grace)
        .await
        .map_err(|_| "reap authority and drain stderr")?;
    let stderr = String::from_utf8_lossy(&stderr);
    let events = Events::read(&stderr);
    eprintln!(
        "authority_exit expected={expected:?} already_exited={} prior_code={:?} prior_signal={:?} stop_requested={} exit_raced_stop={} code={:?} signal={:?} forced={forced} events={events:?}",
        before.is_some(),
        before.and_then(|status| status.code()),
        before.and_then(|status| status.signal()),
        matches!(
            action,
            Ok(Action::InterruptSent | Action::ExitedDuringInterrupt)
        ),
        matches!(action, Ok(Action::ExitedDuringInterrupt)),
        status.code(),
        status.signal()
    );
    events.check(expected, action?, status.code(), forced)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::{AlreadyExited, AwaitRefusal, ExitedDuringInterrupt, InterruptSent};
    use Expected::{ChangedRun, RequestedStop};

    #[test]
    fn only_a_single_exact_refusal_with_exit_one_is_a_run_fence() {
        let events = Events::read(RUN_REFUSAL);
        let exited = AlreadyExited(ExitStatus::from_raw(1 << 8));
        events.check(ChangedRun, exited, Some(1), false).unwrap();
        events
            .check(ChangedRun, AwaitRefusal, Some(1), false)
            .unwrap();
        assert!(
            events
                .check(ChangedRun, InterruptSent, Some(1), false)
                .is_err()
        );
        for code in [Some(0), Some(2), None] {
            assert!(events.check(ChangedRun, exited, code, false).is_err());
        }
        assert!(events.check(ChangedRun, exited, Some(1), true).is_err());
        for bad in [
            format!("prefix {RUN_REFUSAL}"),
            format!("{RUN_REFUSAL}\n{RUN_REFUSAL}"),
            format!("{RUN_REFUSAL}\ntunnel-authority: publisher task failed"),
            CONFLICT.to_owned(),
            format!("{RUN_REFUSAL}\n{CONFLICT}"),
        ] {
            for action in [exited, AwaitRefusal] {
                assert!(
                    Events::read(&bad)
                        .check(ChangedRun, action, Some(1), false)
                        .is_err()
                );
            }
        }
        assert!(
            Events::default()
                .check(ChangedRun, AwaitRefusal, Some(1), false)
                .is_err()
        );
    }

    #[test]
    fn only_a_live_child_can_be_stopped_cleanly() {
        let events = Events::read(
            "authority_publication_confirmed\nauthority_publication_unavailable: stage=publish",
        );
        assert_eq!((events.confirmed, events.publish_failed), (1, 1));
        let clean = ExitStatus::from_raw(0);
        let live = decide(RequestedStop, || Ok(None), || Ok(())).unwrap();
        events.check(RequestedStop, live, Some(0), false).unwrap();
        // The child exits after the first poll, even though signalling
        // reports success. The second status must win over that success.
        let mut polls = [None, Some(clean)].into_iter();
        let raced = decide(RequestedStop, || Ok(polls.next().unwrap()), || Ok(())).unwrap();
        assert!(matches!(raced, ExitedDuringInterrupt));
        assert!(matches!(
            decide(RequestedStop, || Ok(None), || Err("signal failed")),
            Err("signal failed")
        ));
        assert!(matches!(
            decide(
                RequestedStop,
                || Ok(Some(clean)),
                || panic!("signalled an exited child")
            ),
            Ok(AlreadyExited(_))
        ));
        for absent in [AlreadyExited(clean), AwaitRefusal, raced] {
            assert!(events.check(RequestedStop, absent, Some(0), false).is_err());
        }
        assert!(
            events
                .check(RequestedStop, InterruptSent, Some(1), false)
                .is_err()
        );
        assert!(
            events
                .check(RequestedStop, InterruptSent, None, true)
                .is_err()
        );
    }

    #[test]
    fn a_state_fault_overrides_refusal_and_shutdown_without_leaking_text() {
        let fault = "authority_state_failure operation=checkpoint cause=timeout elapsed_ms=1003 budget_ms=1000 worker=returned file_sync_ms=1211 parent_sync_ms=8 spawn_to_start_ms=2 completion_scheduling_ms=3 rename_ms=private path=private";
        let mixed = format!("{fault}\n{RUN_REFUSAL}");
        let events = Events::read(&mixed);
        assert!(
            events
                .check(ChangedRun, AwaitRefusal, Some(1), false)
                .is_err()
        );
        assert!(
            Events::read(fault)
                .check(RequestedStop, InterruptSent, Some(0), false)
                .is_err()
        );
        let fields = events.state_failure.as_ref().unwrap();
        assert_eq!(fields["cause"], "timeout");
        assert_eq!(fields["file_sync_ms"], "1211");
        assert_eq!(fields["parent_sync_ms"], "8");
        assert_eq!(fields["spawn_to_start_ms"], "2");
        assert_eq!(fields["completion_scheduling_ms"], "3");
        assert!(!format!("{events:?}").contains("private"));
    }
}
