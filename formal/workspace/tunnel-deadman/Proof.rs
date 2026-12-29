#[path = "../../../crates/tunnel-deadman/src/watch_decision.rs"]
mod watch_decision;

use watch_decision::{
    EXIT_FIRED, EXIT_NOTHING_WATCHED, EXIT_STOOD_DOWN, WatchDecision, decision_status,
    watch_decision as decide,
};

#[kani::proof]
#[kani::unwind(16)]
fn bounded_pipe_payload_selects_fail_closed_watch_decision() {
    let payload: [u8; 12] = kani::any();
    let length: u8 = kani::any();
    let watched: bool = kani::any();
    kani::assume(length <= 12);
    let received = &payload[..usize::from(length)];
    let is_token = received == b"stand-down\n";
    let expected = if is_token {
        WatchDecision::StandDown
    } else if watched {
        WatchDecision::Fire
    } else {
        WatchDecision::NothingWatched
    };
    assert!(decide(watched, received) == expected);

    kani::cover!(is_token && watched);
    kani::cover!(is_token && !watched);
    kani::cover!(length == 0 && watched);
    kani::cover!(length == 0 && !watched);
    kani::cover!(length == 10 && &payload[..10] == b"stand-down" && watched);
    kani::cover!(length == 12 && &payload[..11] == b"stand-down\n" && watched);
    kani::cover!(!is_token && watched);
}

#[kani::proof]
#[kani::unwind(4)]
fn watch_decision_status_mapping_is_distinct() {
    let tag: u8 = kani::any();
    let decision = match tag % 3 {
        0 => WatchDecision::StandDown,
        1 => WatchDecision::Fire,
        _ => WatchDecision::NothingWatched,
    };
    let expected = match decision {
        WatchDecision::StandDown => Some(0),
        WatchDecision::Fire => None,
        WatchDecision::NothingWatched => Some(11),
    };
    assert!(decision_status(decision) == expected);
    assert!(EXIT_FIRED != EXIT_STOOD_DOWN);
    assert!(EXIT_FIRED != EXIT_NOTHING_WATCHED);
    assert!(EXIT_STOOD_DOWN != EXIT_NOTHING_WATCHED);

    kani::cover!(decision == WatchDecision::StandDown);
    kani::cover!(decision == WatchDecision::Fire);
    kani::cover!(decision == WatchDecision::NothingWatched);
}
