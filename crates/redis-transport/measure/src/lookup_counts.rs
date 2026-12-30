#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AnswerCount {
    pub(crate) values: usize,
    pub(crate) bytes: usize,
}

/// Count all MGET slots, including nulls, and bytes in found values.
pub(crate) fn lookup_counts(keys: usize, hits: usize, bytes_per_hit: usize) -> AnswerCount {
    AnswerCount {
        values: keys,
        bytes: hits * bytes_per_hit,
    }
}
