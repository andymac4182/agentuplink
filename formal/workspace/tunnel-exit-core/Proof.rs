#[path = "../../../crates/tunnel-exit-core/src/m2_runtime/admission.rs"]
mod admission;

use admission::{Admission, AdmissionEvent};

#[kani::proof]
fn admission_transitions_refine_writer_and_open_flags() {
    let initial: u8 = kani::any();
    let event: u8 = kani::any();
    kani::assume(initial < 3 && event < 3);
    let mut state = match initial {
        0 => Admission::Open,
        1 => Admission::Frozen,
        _ => Admission::Closing,
    };

    assert_eq!(
        (state.accepting(), state.writes_frozen()),
        (initial == 0, initial == 1)
    );
    state.apply(match event {
        0 => AdmissionEvent::Freeze,
        1 => AdmissionEvent::Resume,
        _ => AdmissionEvent::GoAway,
    });
    let expected = match event {
        0 => (false, true),
        1 => (true, false),
        _ => (false, initial == 1),
    };
    assert_eq!((state.accepting(), state.writes_frozen()), expected);
    assert!(!(state.accepting() && state.writes_frozen()));
    kani::cover!(initial == 0 && event == 2 && state == Admission::Closing);
    kani::cover!(initial == 1 && event == 2 && state == Admission::Frozen);
    kani::cover!(initial == 2 && event == 1 && state == Admission::Open);
}
