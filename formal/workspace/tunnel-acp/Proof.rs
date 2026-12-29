#[path = "../../../crates/tunnel-acp/src/lifecycle/child_lifecycle.rs"]
mod child_lifecycle;
#[path = "../../../crates/tunnel-acp/src/lifecycle/lifecycle_types.rs"]
mod lifecycle_types;

use child_lifecycle::{ChildLifecycle, LifecycleEvent};
use lifecycle_types::LifecycleRule;

fn phase(tag: u8) -> ChildLifecycle {
    match tag % 5 {
        0 => ChildLifecycle::Starting,
        1 => ChildLifecycle::Ready,
        2 => ChildLifecycle::Draining,
        3 => ChildLifecycle::Stopped,
        _ => ChildLifecycle::Failed,
    }
}

fn event(tag: u8) -> LifecycleEvent {
    match tag % 4 {
        0 => LifecycleEvent::Initialized,
        1 => LifecycleEvent::DrainRequested,
        2 => LifecycleEvent::Reaped,
        _ => LifecycleEvent::Failed,
    }
}

fn expected(phase: ChildLifecycle, event: LifecycleEvent) -> Option<ChildLifecycle> {
    match (phase, event) {
        (ChildLifecycle::Starting, LifecycleEvent::Initialized) => Some(ChildLifecycle::Ready),
        (ChildLifecycle::Starting | ChildLifecycle::Ready, LifecycleEvent::DrainRequested) => {
            Some(ChildLifecycle::Draining)
        }
        (ChildLifecycle::Draining, LifecycleEvent::Reaped) => Some(ChildLifecycle::Stopped),
        (
            ChildLifecycle::Starting | ChildLifecycle::Ready | ChildLifecycle::Draining,
            LifecycleEvent::Failed,
        ) => Some(ChildLifecycle::Failed),
        (ChildLifecycle::Starting | ChildLifecycle::Ready, LifecycleEvent::Reaped) => {
            Some(ChildLifecycle::Failed)
        }
        _ => None,
    }
}

#[kani::proof]
fn child_lifecycle_transition_table_is_closed() {
    let before = phase(kani::any());
    let event = event(kani::any());
    let actual = before.advance(event);

    let expected = expected(before, event);
    assert!(actual.is_ok() == expected.is_some());
    if let (Ok(after), Some(expected_after)) = (actual, expected) {
        assert!(after == expected_after);
    }
    if let Err(refusal) = actual {
        assert!(refusal.rule == LifecycleRule::LifecycleTransition);
    }
    if let Ok(after) = actual {
        assert!(after.admits() == (after == ChildLifecycle::Ready));
        assert!(
            after.is_terminal()
                == matches!(after, ChildLifecycle::Stopped | ChildLifecycle::Failed)
        );
    }

    kani::cover!(before == ChildLifecycle::Starting && event == LifecycleEvent::Initialized);
    kani::cover!(before == ChildLifecycle::Ready && event == LifecycleEvent::DrainRequested);
    kani::cover!(before == ChildLifecycle::Draining && event == LifecycleEvent::Reaped);
    kani::cover!(before == ChildLifecycle::Ready && event == LifecycleEvent::Reaped);
    kani::cover!(before == ChildLifecycle::Stopped && event == LifecycleEvent::Failed);
}
