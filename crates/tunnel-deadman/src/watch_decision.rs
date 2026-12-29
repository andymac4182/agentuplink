//! Pure protocol decision used by the sentinel after stdin reaches EOF.

/// The byte string the supervisor writes before closing the pipe when it is
/// ending the child in an orderly way and has already killed the group
/// itself. Any other content, or none at all, is a parent death.
pub const STAND_DOWN: &[u8] = b"stand-down\n";
/// The sentinel's exit status when it signalled the group.
pub const EXIT_FIRED: i32 = 10;
/// The sentinel's exit status when it was stood down.
pub const EXIT_STOOD_DOWN: i32 = 0;
/// The sentinel's exit status on a bare end of file when the group it was
/// given had no member left when it started: that id belongs to nobody it
/// watches, so it is never signalled (M3-18).
pub const EXIT_NOTHING_WATCHED: i32 = 11;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WatchDecision {
    StandDown,
    Fire,
    NothingWatched,
}

/// Resolve the complete pipe payload and pre-read group-presence check.
///
/// Only the exact stand-down record cancels the signal. Any other EOF or
/// read-error payload fires when the group was pinned; when no group existed,
/// it returns the distinct no-target status.
#[must_use]
pub(crate) fn watch_decision(watched: bool, received: &[u8]) -> WatchDecision {
    if received == STAND_DOWN {
        WatchDecision::StandDown
    } else if watched {
        WatchDecision::Fire
    } else {
        WatchDecision::NothingWatched
    }
}

#[must_use]
pub(crate) const fn decision_status(decision: WatchDecision) -> Option<i32> {
    match decision {
        WatchDecision::StandDown => Some(EXIT_STOOD_DOWN),
        WatchDecision::NothingWatched => Some(EXIT_NOTHING_WATCHED),
        WatchDecision::Fire => None,
    }
}
