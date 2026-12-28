//! Closed diagnostics for the real authority. A state failure takes precedence
//! even if shutdown or a Redis conflict won the supervisor's exit race.
use super::{Duration, GateResult, ManagedProcess, PROCESS_BOUND, require};
use std::{collections::BTreeMap, os::unix::process::ExitStatusExt};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Expected {
    RequestedStop,
    ChangedRun,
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
        exited_before: bool,
        code: Option<i32>,
        forced: bool,
    ) -> GateResult {
        require(
            self.state_failure.is_none(),
            "authority state operation failed",
        )?;
        require(!forced, "authority required a forced kill")?;
        let refusals = self.run_refused + self.conflict;
        match expected {
            Expected::ChangedRun => require(
                code == Some(1) && refusals == 1 && self.other_error == 0,
                "authority did not exit with the expected changed-run refusal",
            ),
            Expected::RequestedStop => {
                require(!exited_before, "authority exited before the stop request")?;
                require(
                    code == Some(0) && refusals == 0 && self.other_error == 0,
                    "authority did not stop cleanly after the request",
                )
            }
        }
    }
}

pub(super) async fn finish(mut child: ManagedProcess, expected: Expected) -> GateResult {
    let before = child
        .try_wait_with_output()
        .await
        .map_err(|_| "read authority status")?;
    let request = expected == Expected::RequestedStop && before.is_none();
    let signal = if request {
        child
            .request_stop()
            .await
            .map_err(|_| "signal authority stop")
    } else {
        Ok(())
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
        "authority_exit expected={expected:?} already_exited={} prior_code={:?} prior_signal={:?} stop_requested={} code={:?} signal={:?} forced={forced} events={events:?}",
        before.is_some(),
        before.and_then(|status| status.code()),
        before.and_then(|status| status.signal()),
        request && signal.is_ok(),
        status.code(),
        status.signal()
    );
    signal.and(events.check(expected, before.is_some(), status.code(), forced))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Expected::{ChangedRun, RequestedStop};

    #[test]
    fn only_a_single_exact_refusal_with_exit_one_is_a_run_fence() {
        for refusal in [RUN_REFUSAL, CONFLICT] {
            let events = Events::read(refusal);
            events.check(ChangedRun, true, Some(1), false).unwrap();
            events.check(ChangedRun, false, Some(1), false).unwrap();
            for code in [Some(0), Some(2), None] {
                assert!(events.check(ChangedRun, true, code, false).is_err());
            }
            assert!(events.check(ChangedRun, true, Some(1), true).is_err());
            for bad in [
                format!("prefix {refusal}"),
                format!("{refusal}\n{refusal}"),
                format!("{refusal}\ntunnel-authority: publisher task failed"),
            ] {
                assert!(
                    Events::read(&bad)
                        .check(ChangedRun, true, Some(1), false)
                        .is_err()
                );
            }
        }
        assert!(
            Events::default()
                .check(ChangedRun, true, Some(1), false)
                .is_err()
        );
    }

    #[test]
    fn only_a_live_child_can_be_stopped_cleanly() {
        let events = Events::read(
            "authority_publication_confirmed\nauthority_publication_unavailable: stage=publish",
        );
        assert_eq!((events.confirmed, events.publish_failed), (1, 1));
        events.check(RequestedStop, false, Some(0), false).unwrap();
        assert!(events.check(RequestedStop, true, Some(0), false).is_err());
        assert!(events.check(RequestedStop, false, Some(1), false).is_err());
        assert!(events.check(RequestedStop, false, None, true).is_err());
    }

    #[test]
    fn a_state_fault_overrides_refusal_and_shutdown_without_leaking_text() {
        let fault = "authority_state_failure operation=checkpoint cause=timeout elapsed_ms=1003 budget_ms=1000 worker=returned file_sync_ms=1211 parent_sync_ms=private path=private";
        let mixed = format!("{fault}\n{RUN_REFUSAL}");
        let events = Events::read(&mixed);
        assert!(events.check(ChangedRun, false, Some(1), false).is_err());
        assert!(
            Events::read(fault)
                .check(RequestedStop, false, Some(0), false)
                .is_err()
        );
        let fields = events.state_failure.as_ref().unwrap();
        assert_eq!(fields["cause"], "timeout");
        assert_eq!(fields["file_sync_ms"], "1211");
        assert!(!format!("{events:?}").contains("private"));
    }
}
