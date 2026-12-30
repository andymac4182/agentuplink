mod supervisor_ipc {
    #[derive(Clone, Debug, PartialEq)]
    pub struct SessionStatus(pub u8);

    pub struct SupervisorStatus {
        pub state: String,
        pub attempt: Option<u32>,
        pub retry_delay_ms: Option<u64>,
        pub session: Option<SessionStatus>,
    }
}

#[path = "../../../crates/tunnel-exit-node/src/supervisor/phase.rs"]
mod phase;

use phase::{SupervisorEvent, SupervisorPhase};
use supervisor_ipc::SessionStatus;

#[kani::proof]
fn shutdown_preserves_attempt_and_clears_live_state() {
    let kind: u8 = kani::any();
    kani::assume(kind < 5);
    let attempt: u32 = kani::any();
    let retry = kani::any::<bool>().then_some(attempt);
    let delay_ms: u64 = kani::any();
    let session = kani::any::<bool>().then(|| Box::new(SessionStatus(kani::any())));
    let (before, expected_attempt) = match kind {
        0 => (SupervisorPhase::Starting, None),
        1 => (SupervisorPhase::Connecting { retry }, retry),
        2 => (SupervisorPhase::Ready { retry, session }, retry),
        3 => (SupervisorPhase::SessionStopping { retry, session }, retry),
        _ => (
            SupervisorPhase::Backoff { attempt, delay_ms },
            Some(attempt),
        ),
    };
    let terminal = before.on_event(SupervisorEvent::Shutdown).unwrap();
    assert_eq!(terminal.attempt(), expected_attempt);
    assert_eq!(
        terminal,
        SupervisorPhase::ShuttingDown {
            attempt: expected_attempt
        }
    );
    assert!(terminal.retry_delay_ms().is_none());
    assert!(terminal.session().is_none());
    kani::cover!(kind == 0 && terminal.attempt().is_none());
    kani::cover!(kind == 2 && terminal.attempt().is_some());
    kani::cover!(kind == 4 && delay_ms > 0 && terminal.attempt().is_some());
}

#[kani::proof]
fn terminal_phase_rejects_all_events() {
    let attempt: Option<u32> = kani::any();
    let event_kind: u8 = kani::any();
    kani::assume(event_kind < 6);
    let event = match event_kind {
        0 => SupervisorEvent::ConnectStarted,
        1 => SupervisorEvent::SessionReady,
        2 => SupervisorEvent::SessionSnapshot(Box::new(SessionStatus(kani::any()))),
        3 => SupervisorEvent::SessionEnding,
        4 => SupervisorEvent::BackoffStarted {
            attempt: kani::any(),
            delay_ms: kani::any(),
        },
        _ => SupervisorEvent::Shutdown,
    };

    let rejected = SupervisorPhase::ShuttingDown { attempt }.on_event(event);
    assert!(rejected.is_err());
    kani::cover!(event_kind == 0 && rejected.is_err());
    kani::cover!(event_kind == 2 && rejected.is_err());
    kani::cover!(event_kind == 5 && rejected.is_err());
}

#[path = "../../../crates/tunnel-exit-node/src/cua_export/retention.rs"]
mod retention;

#[kani::proof]
fn session_retention_never_expires_live_or_ambiguous_input() {
    use retention::{Retention, retention};

    let idle: Option<u64> = kani::any();
    let held: bool = kani::any();
    let ambiguous: bool = kani::any();
    let action = retention(idle, held, ambiguous);
    let expired = matches!(action, Retention::ReleaseLease);
    let victim = match action {
        Retention::Evictable { idle_ns } => Some(idle_ns),
        _ => None,
    };
    assert_eq!(victim, if held { None } else { idle });
    assert_eq!(
        expired,
        held && !ambiguous && matches!(idle, Some(t) if t >= 300_000_000_000)
    );
    if idle.is_none() || (held && ambiguous) {
        assert!(matches!(action, Retention::Keep));
    }
    kani::cover!(idle.is_none() && held && !ambiguous);
    kani::cover!(idle.is_none() && !held);
    kani::cover!(victim == Some(u64::MAX));
    kani::cover!(held && !ambiguous && idle == Some(299_999_999_999) && !expired);
    kani::cover!(expired && idle == Some(300_000_000_000));
    kani::cover!(held && ambiguous && idle == Some(u64::MAX) && !expired);
}

#[path = "../../../crates/tunnel-exit-node/src/cua_export/monitor.rs"]
mod monitor;

#[kani::proof]
fn confirmed_retirement_is_irreversible_until_renegotiation() {
    use monitor::{Monitor, Observation, observe};
    let before = match kani::any::<u8>() {
        0 => Monitor::Ready,
        1 => Monitor::Confirming,
        _ => Monitor::Draining,
    };
    let event = match kani::any::<u8>() {
        0 => Observation::Working,
        1 => Observation::ProbeFailed,
        _ => Observation::Exited,
    };
    let next = observe(before, event);
    assert_eq!(
        next == Monitor::Ready,
        before != Monitor::Draining && event == Observation::Working
    );
    assert_eq!(
        next == Monitor::Confirming,
        before == Monitor::Ready && event == Observation::ProbeFailed
    );
    assert_eq!(
        next == Monitor::Draining,
        before == Monitor::Draining
            || event == Observation::Exited
            || (before == Monitor::Confirming && event == Observation::ProbeFailed)
    );
    kani::cover!(next == Monitor::Confirming);
    kani::cover!(before == Monitor::Confirming && next == Monitor::Ready);
    kani::cover!(before == Monitor::Confirming && event == Observation::ProbeFailed);
    kani::cover!(before == Monitor::Ready && event == Observation::Exited);
    kani::cover!(before == Monitor::Draining && event == Observation::Working);
}
