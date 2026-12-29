//! Arithmetic shared by the runtime replication reader and its Kani suite.

/// Hard ceiling for a snapshot, even when a caller raises the default.
pub const HARD_MAX_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024 * 1024;
/// Hard ceiling for one opaque pull returned to the caller.
pub const HARD_MAX_CHUNK_BYTES: usize = 64 * 1024;
/// Hard ceiling for a replication status or snapshot header line.
pub const HARD_MAX_LINE_BYTES: usize = 1024;

/// Bounds for replication status lines, snapshot bytes, and each pull.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplicationLimits {
    /// Maximum RDB bytes accepted in either fixed-length or EOF-delimited form.
    pub max_snapshot_bytes: u64,
    /// Maximum payload bytes returned by one
    /// [`ReplicationSession::pull`](super::ReplicationSession::pull).
    pub chunk_bytes: usize,
    /// Maximum bytes in one status or snapshot preamble line, excluding CRLF.
    pub line_bytes: usize,
}

impl Default for ReplicationLimits {
    fn default() -> Self {
        Self {
            max_snapshot_bytes: 512 * 1024 * 1024,
            chunk_bytes: 64 * 1024,
            line_bytes: 256,
        }
    }
}

impl ReplicationLimits {
    pub(crate) const fn valid(self) -> bool {
        self.max_snapshot_bytes <= HARD_MAX_SNAPSHOT_BYTES
            && self.chunk_bytes > 0
            && self.chunk_bytes <= HARD_MAX_CHUNK_BYTES
            && self.line_bytes > 0
            && self.line_bytes <= HARD_MAX_LINE_BYTES
    }
}

/// Add confirmed snapshot bytes without permitting overflow or exceeding the
/// caller's bound. EOF-delimiter candidates are charged only after they cease
/// to be a possible delimiter prefix.
pub const fn snapshot_progress(seen: u64, additional: u64, maximum: u64) -> Option<u64> {
    let Some(total) = seen.checked_add(additional) else {
        return None;
    };
    if total <= maximum { Some(total) } else { None }
}

/// Number of bytes a fixed-length snapshot pull may request.
pub const fn fixed_chunk_len(remaining: u64, chunk_bytes: usize) -> usize {
    if remaining < chunk_bytes as u64 {
        remaining as usize
    } else {
        chunk_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_rejects_overflow_and_limit_crossing() {
        assert_eq!(snapshot_progress(4, 6, 10), Some(10));
        assert_eq!(snapshot_progress(4, 7, 10), None);
        assert_eq!(snapshot_progress(u64::MAX, 1, u64::MAX), None);
    }

    #[test]
    fn fixed_pull_is_bounded_by_both_remaining_and_chunk() {
        assert_eq!(fixed_chunk_len(2, 8), 2);
        assert_eq!(fixed_chunk_len(8, 8), 8);
        assert_eq!(fixed_chunk_len(9, 8), 8);
        assert_eq!(fixed_chunk_len(0, 8), 0);
    }
}
