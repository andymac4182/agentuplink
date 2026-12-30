#[path = "../../../tests/redis-transport-contract/src/cut_contract.rs"]
mod cut_contract;

use cut_contract::{CutAnswer, write_cut_accepted};

#[kani::proof]
fn write_cut_acceptance_matches_the_ambiguity_contract() {
    let request_bytes: usize = kani::any();
    let expected_written: usize = kani::any();
    let observed_written: usize = kani::any();
    let answer = match kani::any::<u8>() {
        0 => CutAnswer::NotDispatched,
        1 => CutAnswer::OutcomeUnknown,
        _ => CutAnswer::Other,
    };

    let accepted = write_cut_accepted(request_bytes, expected_written, observed_written, answer);
    // The byte observations are independent of the reported outcome.
    if expected_written > request_bytes || observed_written != expected_written {
        assert!(!accepted);
    } else {
        match answer {
            CutAnswer::NotDispatched => assert_eq!(accepted, observed_written == 0),
            CutAnswer::OutcomeUnknown => assert!(accepted),
            CutAnswer::Other => assert!(!accepted),
        }
    }

    kani::cover!(
        answer == CutAnswer::Other && observed_written == 0 && expected_written == 0 && !accepted
    );
    kani::cover!(
        request_bytes > 1
            && expected_written == 0
            && observed_written == 0
            && answer == CutAnswer::NotDispatched
            && accepted
    );
    kani::cover!(
        request_bytes > 1
            && expected_written == 0
            && observed_written == 0
            && answer == CutAnswer::OutcomeUnknown
            && accepted
    );
    kani::cover!(
        request_bytes > 1
            && expected_written > 0
            && expected_written < request_bytes
            && observed_written == expected_written
            && answer == CutAnswer::OutcomeUnknown
            && accepted
    );
    kani::cover!(
        request_bytes > 0
            && expected_written == request_bytes
            && observed_written == expected_written
            && answer == CutAnswer::OutcomeUnknown
            && accepted
    );
    kani::cover!(
        expected_written > 0
            && observed_written == expected_written
            && answer == CutAnswer::NotDispatched
            && !accepted
    );
    kani::cover!(
        expected_written <= request_bytes
            && observed_written != expected_written
            && answer == CutAnswer::OutcomeUnknown
            && !accepted
    );
    kani::cover!(expected_written > request_bytes && !accepted);
}
