//! Length checks for the backend's HTTP response framing.

pub(super) fn body_length_matches(declared: Option<usize>, chunked: bool, received: usize) -> bool {
    declared.is_none_or(|expected| !chunked && expected == received)
}

/// End of a chunk, including its trailing CRLF, within the received body.
pub(super) fn chunk_end(size: usize, received: usize) -> Option<usize> {
    size.checked_add(2).filter(|&end| end <= received)
}
