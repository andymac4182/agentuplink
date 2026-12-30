//! Pure lane-cap arithmetic shared by the live atomics and formal checks.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct LaneState {
    pub(super) held: usize,
    pub(super) maximum: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LaneEvent {
    Acquire,
    Release,
}

/// Apply one lane event, rejecting full acquisition and unmatched release.
#[inline]
pub(super) const fn transition(state: LaneState, event: LaneEvent) -> Option<LaneState> {
    match event {
        LaneEvent::Acquire if state.held < state.maximum => match state.held.checked_add(1) {
            Some(held) => Some(LaneState {
                held,
                maximum: state.maximum,
            }),
            None => None,
        },
        LaneEvent::Release if state.held != 0 => Some(LaneState {
            held: state.held - 1,
            maximum: state.maximum,
        }),
        LaneEvent::Acquire | LaneEvent::Release => None,
    }
}

/// Bound concurrent attempts by the semaphore capacity and the u32 count
/// accepted by acquire_many. The configured stream cap stays a usize.
#[inline]
pub(super) fn turn_width(maximum: usize, semaphore_limit: usize) -> u32 {
    u32::try_from(maximum.min(semaphore_limit)).unwrap_or(u32::MAX)
}

/// Check that two non-empty class caps partition a shared stream ceiling.
#[inline]
pub(super) const fn partition_fits(rpc: usize, bulk: usize, shared: usize) -> bool {
    if rpc == 0 || bulk == 0 {
        return false;
    }
    match rpc.checked_add(bulk) {
        Some(total) => total <= shared,
        None => false,
    }
}
