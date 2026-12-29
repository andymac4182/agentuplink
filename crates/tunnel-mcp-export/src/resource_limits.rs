//! Numeric resource bounds for a configured MCP export.

/// Default and maximum concurrent child processes of one stdio export.
pub const DEFAULT_MAX_CHILDREN: usize = 8;
pub const MAX_CHILDREN: usize = 64;

/// The default legacy session idle deadline (10 minutes).
pub const DEFAULT_SESSION_IDLE_SECONDS: u64 = 600;
/// The ceiling on the legacy session idle deadline (24 hours).
pub const MAX_SESSION_IDLE_SECONDS: u64 = 86_400;

/// Whether a configured stdio child count is within the inclusive bound.
#[must_use]
pub const fn max_children_ok(max_children: usize) -> bool {
    max_children != 0 && max_children <= MAX_CHILDREN
}

/// Whether a configured session idle timeout is within the inclusive bound.
#[must_use]
pub const fn session_idle_seconds_ok(seconds: u64) -> bool {
    seconds != 0 && seconds <= MAX_SESSION_IDLE_SECONDS
}
