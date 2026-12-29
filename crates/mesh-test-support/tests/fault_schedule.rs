use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use mesh_test_support::fault_schedule::{
    ClockAdvanceError, ControlledClock, FaultSchedule, FaultStep, FaultTrace, ScheduleError,
    ScheduleErrorKind,
};

const PARTICIPANT_BOUND: Duration = Duration::from_secs(5);
const CONTROLLER_BOUND: Duration = Duration::from_secs(1);

fn ordered_trace(reply_first: bool) -> FaultTrace {
    let mut schedule = FaultSchedule::new(0x347_fa17);
    let ordered = if reply_first {
        [
            FaultStep::new("reply", "ready").unwrap(),
            FaultStep::new("reply", "applied").unwrap(),
            FaultStep::new("cancel", "ready").unwrap(),
            FaultStep::new("cancel", "applied").unwrap(),
        ]
    } else {
        [
            FaultStep::new("cancel", "ready").unwrap(),
            FaultStep::new("cancel", "applied").unwrap(),
            FaultStep::new("reply", "ready").unwrap(),
            FaultStep::new("reply", "applied").unwrap(),
        ]
    };
    for step in ordered {
        schedule
            .push_step(step.participant(), step.event())
            .unwrap();
    }
    schedule.trace()
}

fn execute(trace: FaultTrace) -> (usize, FaultTrace) {
    let mut run = FaultSchedule::replay(trace.clone()).start();
    let reply = run
        .participant("reply", PARTICIPANT_BOUND)
        .expect("reply participant is in the trace");
    let cancel = run
        .participant("cancel", PARTICIPANT_BOUND)
        .expect("cancel participant is in the trace");
    let outcome = Arc::new(AtomicUsize::new(0));

    let reply_outcome = outcome.clone();
    let reply_task = thread::spawn(move || -> Result<(), ScheduleError> {
        reply.step("ready")?;
        let _ = reply_outcome.compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst);
        reply.step("applied")
    });
    let cancel_outcome = outcome.clone();
    let cancel_task = thread::spawn(move || -> Result<(), ScheduleError> {
        cancel.step("ready")?;
        let _ = cancel_outcome.compare_exchange(0, 2, Ordering::SeqCst, Ordering::SeqCst);
        cancel.step("applied")
    });

    for _ in trace.steps() {
        run.release_next(CONTROLLER_BOUND)
            .expect("planned barrier arrives and is released");
    }
    let released = run.finish().expect("every planned step was released");
    reply_task
        .join()
        .expect("reply thread did not panic")
        .unwrap();
    cancel_task
        .join()
        .expect("cancel thread did not panic")
        .unwrap();
    (outcome.load(Ordering::SeqCst), released)
}

#[test]
fn saved_trace_replays_the_same_outcome_and_reordering_selects_the_other_branch() {
    let trace = ordered_trace(true);
    let parsed = FaultTrace::parse(&trace.to_text()).expect("trace text round-trips");
    assert_eq!(parsed, trace);

    let first = execute(parsed.clone());
    let replay = execute(FaultTrace::parse(&parsed.to_text()).unwrap());
    assert_eq!(first, replay);
    assert_eq!(first.0, 1, "the reply wins the release order");
    assert_eq!(first.1, parsed);

    let reordered = execute(ordered_trace(false));
    assert_eq!(
        reordered.0, 2,
        "the cancellation wins after its steps move first"
    );
    assert_ne!(first.0, reordered.0);
}

#[test]
fn missing_barrier_reports_context_and_releases_waiting_participants() {
    let mut schedule = FaultSchedule::new(347);
    schedule.push_step("owner", "admission").unwrap();
    schedule.push_step("missing", "dispatch").unwrap();
    schedule.push_step("reply", "ready").unwrap();
    schedule.push_step("expiry", "ready").unwrap();
    let mut run = schedule.start();

    let owner = run
        .participant("owner", PARTICIPANT_BOUND)
        .expect("owner participant exists");
    let owner_task = thread::spawn(move || owner.step("admission"));
    assert_eq!(
        run.release_next(CONTROLLER_BOUND)
            .expect("owner admission arrives"),
        FaultStep::new("owner", "admission").unwrap()
    );
    owner_task
        .join()
        .expect("owner thread did not panic")
        .unwrap();

    let reply = run
        .participant("reply", PARTICIPANT_BOUND)
        .expect("reply participant exists");
    let expiry = run
        .participant("expiry", PARTICIPANT_BOUND)
        .expect("expiry participant exists");
    let reply_task = thread::spawn(move || reply.step("ready"));
    let expiry_task = thread::spawn(move || expiry.step("ready"));

    let error = run
        .release_next(CONTROLLER_BOUND)
        .expect_err("missing dispatch barrier times out");
    assert_eq!(error.kind(), ScheduleErrorKind::TimedOut);
    assert_eq!(error.seed(), 347);
    assert_eq!(
        error.expected(),
        Some(&FaultStep::new("missing", "dispatch").unwrap())
    );
    assert_eq!(
        error.last_observed(),
        Some(&FaultStep::new("owner", "admission").unwrap())
    );
    assert_eq!(error.pending().len(), 2);
    assert!(error.to_string().contains("last observed owner/admission"));

    let reply_error = reply_task
        .join()
        .expect("reply thread did not panic")
        .expect_err("controller timeout releases reply");
    let expiry_error = expiry_task
        .join()
        .expect("expiry thread did not panic")
        .expect_err("controller timeout releases expiry");
    assert_eq!(reply_error.kind(), ScheduleErrorKind::TimedOut);
    assert_eq!(expiry_error.kind(), ScheduleErrorKind::TimedOut);
    assert_eq!(
        run.observed_trace().steps(),
        &[FaultStep::new("owner", "admission").unwrap()]
    );
}

#[test]
fn trace_parser_rejects_unbounded_or_ambiguous_input() {
    assert_eq!(
        FaultTrace::parse("other-format\nseed=1\n"),
        Err(mesh_test_support::fault_schedule::TraceParseError::InvalidHeader)
    );
    assert_eq!(
        FaultStep::new("relay\tadmin", "dispatch"),
        Err(mesh_test_support::fault_schedule::ScheduleConfigError::InvalidLabel)
    );
}

#[test]
fn controlled_time_and_real_time_dependencies_are_recorded_separately() {
    let clock = ControlledClock::new();
    let observer = clock.clone();
    assert_eq!(observer.now(), Duration::ZERO);
    assert_eq!(
        clock.advance_by(Duration::from_millis(40)).unwrap(),
        Duration::from_millis(40)
    );
    assert_eq!(observer.now(), Duration::from_millis(40));

    let bounded = ControlledClock::new();
    bounded
        .advance_by(Duration::from_nanos(u64::MAX))
        .expect("maximum representable time is accepted");
    assert_eq!(
        bounded.advance_by(Duration::from_nanos(1)),
        Err(ClockAdvanceError::Overflow)
    );

    let mut schedule = FaultSchedule::new(347);
    schedule.note_real_time_dependency("redis-ttl").unwrap();
    schedule
        .note_real_time_dependency("socket-deadline")
        .unwrap();
    let trace = FaultTrace::parse(&schedule.trace().to_text()).unwrap();
    assert!(
        trace
            .real_time_dependencies()
            .contains(&"barrier-timeout".to_owned())
    );
    assert!(
        trace
            .real_time_dependencies()
            .contains(&"redis-ttl".to_owned())
    );
    assert!(
        trace
            .real_time_dependencies()
            .contains(&"socket-deadline".to_owned())
    );
}
