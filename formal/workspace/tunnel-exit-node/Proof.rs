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
