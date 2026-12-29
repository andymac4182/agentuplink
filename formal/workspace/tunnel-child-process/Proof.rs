#[path = "../../../crates/tunnel-child-process/src/phase_state.rs"]
mod phase_state;

use phase_state::{ChildPhase, ChildTransition, IllegalChildTransition};

fn phase(tag: u8) -> ChildPhase {
    match tag % 4 {
        0 => ChildPhase::Running,
        1 => ChildPhase::KillRequested,
        2 => ChildPhase::Exited {
            stop_requested: false,
        },
        _ => ChildPhase::Exited {
            stop_requested: true,
        },
    }
}

fn event(tag: u8) -> ChildTransition {
    if tag % 2 == 0 {
        ChildTransition::KillRequested
    } else {
        ChildTransition::Reaped
    }
}

fn expected(
    phase: ChildPhase,
    event: ChildTransition,
) -> Result<ChildPhase, IllegalChildTransition> {
    match (phase, event) {
        (ChildPhase::Running, ChildTransition::KillRequested) => Ok(ChildPhase::KillRequested),
        (ChildPhase::Running, ChildTransition::Reaped) => Ok(ChildPhase::Exited {
            stop_requested: false,
        }),
        (ChildPhase::KillRequested, ChildTransition::Reaped)
        | (
            ChildPhase::Exited {
                stop_requested: false,
            },
            ChildTransition::KillRequested,
        ) => Ok(ChildPhase::Exited {
            stop_requested: true,
        }),
        (ChildPhase::KillRequested, ChildTransition::KillRequested)
        | (
            ChildPhase::Exited {
                stop_requested: true,
            },
            ChildTransition::KillRequested,
        )
        | (ChildPhase::Exited { .. }, ChildTransition::Reaped) => Err(IllegalChildTransition),
    }
}

#[kani::proof]
fn phase_transition_table_and_flags_are_consistent() {
    let before = phase(kani::any());
    let event = event(kani::any());
    let actual = before.on_event(event);

    assert_eq!(actual, expected(before, event));
    assert_eq!(
        before.stop_requested(),
        matches!(
            before,
            ChildPhase::KillRequested
                | ChildPhase::Exited {
                    stop_requested: true
                }
        )
    );
    assert_eq!(
        before.is_exited(),
        matches!(before, ChildPhase::Exited { .. })
    );

    kani::cover!(before == ChildPhase::Running && event == ChildTransition::Reaped);
    kani::cover!(before == ChildPhase::KillRequested && event == ChildTransition::Reaped);
    kani::cover!(
        before
            == ChildPhase::Exited {
                stop_requested: false
            }
            && event == ChildTransition::KillRequested
    );
    kani::cover!(before == ChildPhase::KillRequested && event == ChildTransition::KillRequested);
    kani::cover!(
        before
            == ChildPhase::Exited {
                stop_requested: true
            }
            && event == ChildTransition::Reaped
    );
}
