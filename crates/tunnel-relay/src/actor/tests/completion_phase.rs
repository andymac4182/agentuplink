use super::{ActorCompletion, CompletionAlreadyRecorded, CompletionEvent, CompletionPhase};

const EVENTS: [CompletionEvent; 4] = [
    CompletionEvent::Finished { failed: false },
    CompletionEvent::Finished { failed: true },
    CompletionEvent::Aborted,
    CompletionEvent::Stopped,
];

#[test]
fn rotation_slots_follow_the_size_of_the_fleet() {
    use super::scheduled_rotations_preparing as slots;
    assert_eq!([0, 1_024, 1_025].map(slots), [8, 8, 9]);
    assert_eq!([20_000, 32_768, 1_000_000].map(slots), [157, 256, 256]);
}

#[test]
fn running_takes_each_outcome_and_every_outcome_is_final() {
    let expected = [
        CompletionPhase::Completed,
        CompletionPhase::Failed,
        CompletionPhase::Aborted,
        CompletionPhase::Stopped,
    ];
    for (event, phase) in EVENTS.into_iter().zip(expected) {
        assert_eq!(CompletionPhase::Running.on_event(event), Ok(phase));
        assert!(phase.is_done());
        for later in EVENTS {
            assert_eq!(
                phase.on_event(later),
                Err(CompletionAlreadyRecorded(phase)),
                "{phase:?} accepted {later:?}"
            );
        }
    }
    assert!(!CompletionPhase::Running.is_done());
    assert!(!CompletionPhase::Running.is_failure());
}

#[test]
fn only_a_panic_or_a_failing_abort_is_a_failure() {
    for phase in CompletionPhase::ALL {
        assert_eq!(
            phase.is_failure(),
            matches!(phase, CompletionPhase::Failed | CompletionPhase::Aborted)
        );
        assert_eq!(CompletionPhase::from_u8(phase as u8), phase);
    }
}

#[test]
fn the_first_recorded_outcome_is_kept() {
    let completion = ActorCompletion::default();
    assert_eq!(completion.phase(), CompletionPhase::Running);
    assert!(!completion.is_done() && !completion.failed());
    assert_eq!(
        completion.transition(CompletionEvent::Finished { failed: true }),
        Ok(CompletionPhase::Failed)
    );
    // A stop after a recorded panic keeps the panic (task row M6-C175).
    completion.mark_stopped();
    completion.mark_done(false);
    assert_eq!(
        completion.transition(CompletionEvent::Aborted),
        Err(CompletionAlreadyRecorded(CompletionPhase::Failed))
    );
    assert!(completion.is_done() && completion.failed());

    let stopped = ActorCompletion::default();
    stopped.mark_stopped();
    stopped.mark_aborted();
    assert_eq!(stopped.phase(), CompletionPhase::Stopped);
    assert!(stopped.is_done() && !stopped.failed());

    let aborted = ActorCompletion::default();
    aborted.mark_aborted();
    assert!(aborted.is_done() && aborted.failed());
}
