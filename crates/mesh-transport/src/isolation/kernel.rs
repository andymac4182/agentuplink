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

#[cfg(kani)]
mod proofs {
    use super::{LaneEvent, LaneState, partition_fits, transition};

    #[kani::proof]
    fn acquire_never_exceeds_lane_cap() {
        let held: usize = kani::any();
        let maximum: usize = kani::any();
        kani::assume(held <= maximum);
        if let Some(next) = transition(LaneState { held, maximum }, LaneEvent::Acquire) {
            assert!(next.held > held);
            assert!(next.held <= maximum);
        }
    }

    #[kani::proof]
    fn release_only_decreases_a_held_slot() {
        let held: usize = kani::any();
        let maximum: usize = kani::any();
        kani::assume(held <= maximum);
        if let Some(next) = transition(LaneState { held, maximum }, LaneEvent::Release) {
            assert!(held > 0);
            assert!(next.held < held);
            assert!(next.held <= maximum);
        }
    }

    #[kani::proof]
    fn accepted_partitions_fit_without_overflow() {
        let rpc: usize = kani::any();
        let bulk: usize = kani::any();
        let shared: usize = kani::any();
        if partition_fits(rpc, bulk, shared) {
            assert!(rpc > 0);
            assert!(bulk > 0);
            assert!(rpc.checked_add(bulk).is_some_and(|total| total <= shared));
        }
    }
}
