#[path = "../../../crates/tunnel-acp/src/lifecycle/child_lifecycle.rs"]
mod child_lifecycle;
#[path = "../../../crates/tunnel-acp/src/lifecycle/lifecycle_types.rs"]
mod lifecycle_types;
#[path = "../../../crates/tunnel-acp/src/session_options_policy.rs"]
mod session_options_policy;

use child_lifecycle::{ChildLifecycle, LifecycleEvent};
use lifecycle_types::LifecycleRule;
use session_options_policy::{
    SetupOptionsAdmission, select_applied_options, setup_options_admission,
};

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

#[kani::proof]
fn session_setup_option_admission_is_connection_local() {
    let first_advertised: bool = kani::any();
    let second_advertised: bool = kani::any();
    let first_present: bool = kani::any();
    let second_present: bool = kani::any();

    let first = setup_options_admission(first_advertised, first_present.then_some(()));
    let second = setup_options_admission(second_advertised, second_present.then_some(()));

    assert_eq!(
        matches!(first, SetupOptionsAdmission::Omitted),
        !first_present
    );
    assert_eq!(
        matches!(first, SetupOptionsAdmission::Validate(())),
        first_advertised && first_present
    );
    assert_eq!(
        matches!(first, SetupOptionsAdmission::RefuseUnadvertised),
        !first_advertised && first_present
    );
    assert_eq!(
        matches!(second, SetupOptionsAdmission::Omitted),
        !second_present
    );
    assert_eq!(
        matches!(second, SetupOptionsAdmission::Validate(())),
        second_advertised && second_present
    );
    assert_eq!(
        matches!(second, SetupOptionsAdmission::RefuseUnadvertised),
        !second_advertised && second_present
    );
    if first_present && second_present && first_advertised != second_advertised {
        assert_ne!(
            matches!(first, SetupOptionsAdmission::Validate(())),
            matches!(second, SetupOptionsAdmission::Validate(()))
        );
    }

    kani::cover!(
        first_present && first_advertised && matches!(first, SetupOptionsAdmission::Validate(()))
    );
    kani::cover!(
        first_present
            && !first_advertised
            && matches!(first, SetupOptionsAdmission::RefuseUnadvertised)
    );
    kani::cover!(!first_present && matches!(first, SetupOptionsAdmission::Omitted));
    kani::cover!(first_present && second_present && first_advertised && !second_advertised);
}

#[kani::proof]
fn applied_options_are_lazy_and_selected_only_from_each_agent_result() {
    let first_advertised: bool = kani::any();
    let second_advertised: bool = kani::any();
    let first_has_result: bool = kani::any();
    let second_has_result: bool = kani::any();
    let requested_value: u8 = kani::any();
    let first_agent_value: u8 = kani::any();
    let second_agent_value: u8 = kani::any();
    kani::assume(!first_has_result || first_agent_value != requested_value);
    kani::assume(!second_has_result || second_agent_value != requested_value);

    let mut first_parsed = false;
    let first_selected = select_applied_options(first_advertised, || {
        first_parsed = true;
        first_has_result.then_some(first_agent_value)
    });
    let mut second_parsed = false;
    let second_selected = select_applied_options(second_advertised, || {
        second_parsed = true;
        second_has_result.then_some(second_agent_value)
    });

    assert_eq!(first_parsed, first_advertised);
    assert_eq!(second_parsed, second_advertised);
    assert_eq!(
        first_selected,
        if first_advertised && first_has_result {
            Some(first_agent_value)
        } else {
            None
        }
    );
    assert_eq!(
        second_selected,
        if second_advertised && second_has_result {
            Some(second_agent_value)
        } else {
            None
        }
    );
    if first_selected.is_some() {
        assert_ne!(first_selected, Some(requested_value));
    }
    if second_selected.is_some() {
        assert_ne!(second_selected, Some(requested_value));
    }

    kani::cover!(
        first_advertised
            && first_has_result
            && first_agent_value != requested_value
            && first_selected == Some(first_agent_value)
    );
    kani::cover!(
        !first_advertised && first_has_result && !first_parsed && first_selected.is_none()
    );
    kani::cover!(first_advertised && !first_has_result && first_parsed && first_selected.is_none());
    kani::cover!(
        first_advertised
            && !second_advertised
            && first_has_result
            && second_has_result
            && first_selected == Some(first_agent_value)
            && second_selected.is_none()
    );
}
