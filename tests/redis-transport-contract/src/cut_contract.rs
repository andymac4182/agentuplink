#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CutAnswer {
    NotDispatched,
    OutcomeUnknown,
    Other,
}

// A known non-dispatch is acceptable only when the attempted cut wrote no
// bytes. An unknown outcome is conservative at every valid cut, including a
// complete request whose flush failed.
pub(crate) fn write_cut_accepted(
    request_bytes: usize,
    expected_written: usize,
    observed_written: usize,
    answer: CutAnswer,
) -> bool {
    expected_written <= request_bytes
        && observed_written == expected_written
        && (answer == CutAnswer::OutcomeUnknown
            || (expected_written == 0 && answer == CutAnswer::NotDispatched))
}
