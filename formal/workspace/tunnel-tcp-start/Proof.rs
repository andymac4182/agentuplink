// Model only the clock observation used by the state machine. No OS clock.
extern crate self as tokio;

mod time {
    use std::time::Duration;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) struct Instant(pub(crate) u32);

    impl Instant {
        pub(crate) fn saturating_duration_since(self, first: Self) -> Duration {
            Duration::from_millis(u64::from(self.0.saturating_sub(first.0)))
        }
    }
}

#[path = "../../../crates/tunnel-tcp-start/src/state.rs"]
mod state;

use state::{Action, Event, Handover, Refusal, State};
use time::Instant;

#[kani::proof]
fn no_rtt_fallback_uses_either_budget() {
    let written: u64 = kani::any();
    let tries: u8 = kani::any();
    let event = Event::NoRtt { written, tries };
    let (next, action) = State::Waiting.next(event, Instant(0));
    let exhausted = written >= 65_536 || tries >= 16;

    assert_eq!(action, Action::None);
    assert_eq!(
        next,
        if exhausted {
            State::System(Refusal::NoRtt)
        } else {
            State::Waiting
        }
    );
    assert_eq!(next.is_final(), exhausted);
    kani::cover!(written >= 65_536 && tries < 16);
    kani::cover!(written < 65_536 && tries >= 16);
    kani::cover!(!exhausted);
}

#[kani::proof]
fn failed_handover_retries_only_after_delay() {
    let start = Instant(kani::any());
    let now = Instant(kani::any());
    let reason = match kani::any::<u8>() % 4 {
        0 => Handover::Loss,
        1 => Handover::LossSlow,
        2 => Handover::SampleFailed,
        _ => Handover::Stale,
    };
    let switching = State::Switching(reason);
    let failed = State::HandoverFailed(reason, start);
    assert_eq!(
        switching.next(Event::Set(false), start),
        (failed, Action::None)
    );
    assert_eq!(
        switching.next(Event::Set(true), now),
        (State::Cubic(reason), Action::None)
    );
    let due = u64::from(now.0) >= u64::from(start.0) + 1_000;
    assert_eq!(
        failed.next(Event::Write, now),
        if due {
            (switching, Action::SetCubic)
        } else {
            (failed, Action::None)
        }
    );
    kani::cover!(now.0 < start.0);
    kani::cover!(u64::from(now.0) == u64::from(start.0) + 999);
    kani::cover!(u64::from(now.0) == u64::from(start.0) + 1_000);
}
