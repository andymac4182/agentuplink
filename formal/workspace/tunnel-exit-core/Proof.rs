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

#[path = "../../../crates/tunnel-exit-core/src/stream_cursors/policy.rs"]
mod cursor_policy;

#[kani::proof]
fn reported_prefix_is_bounded_and_wire_counts_are_exact() {
    let total: usize = kani::any();
    let reported: usize = kani::any();
    let omitted: usize = kani::any();
    let entries: usize = kani::any();
    let counts = cursor_policy::CursorCounts { total };
    let limit = cursor_policy::STREAM_CURSOR_ENTRIES_REPORTED;
    assert_eq!(limit, 8);
    assert!(counts.reported() <= limit);
    assert_eq!(counts.reported() + counts.omitted(), total);
    let valid = counts.matches(reported, omitted, entries);
    assert_eq!(
        valid,
        reported == entries
            && reported <= limit
            && (omitted == 0 || reported == limit)
            && reported.checked_add(omitted) == Some(total)
    );
    kani::cover!(valid && total == 0);
    kani::cover!(valid && total == limit);
    kani::cover!(valid && total == usize::MAX);
    kani::cover!(!valid && reported == limit && omitted == usize::MAX);
}

#[kani::proof]
fn reported_drain_requires_exact_fence_and_accepted_proof() {
    let fence: Option<u64> = kani::any();
    let accepted: bool = kani::any();
    let supplied: Option<u64> = kani::any();
    let ack = cursor_policy::confirmed_cursor(fence, accepted);
    assert_eq!(ack, if accepted { fence } else { None });
    assert!(cursor_policy::valid_drain(fence, ack));
    assert_eq!(
        cursor_policy::valid_drain(fence, supplied),
        match supplied {
            None => true,
            Some(value) => matches!(fence, Some(expected) if value == expected),
        }
    );
    kani::cover!(accepted && ack == Some(0));
    kani::cover!(!accepted && fence == Some(u64::MAX) && ack.is_none());
    kani::cover!(accepted && fence.is_none() && ack.is_none());
    kani::cover!(
        fence == Some(0) && supplied == Some(1) && !cursor_policy::valid_drain(fence, supplied)
    );
}
