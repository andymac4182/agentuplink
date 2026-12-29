/// Bound on one interim or final response head read from a held request.
pub(super) const MAX_HEAD_BYTES: usize = 8 * 1024;

#[derive(Debug, Eq, PartialEq)]
pub(super) enum Progress {
    Complete,
    Limit,
    ReadByte,
}

pub(super) fn progress(bytes: usize, terminated: bool) -> Progress {
    if bytes > MAX_HEAD_BYTES {
        Progress::Limit
    } else if terminated {
        Progress::Complete
    } else if bytes == MAX_HEAD_BYTES {
        Progress::Limit
    } else {
        Progress::ReadByte
    }
}
