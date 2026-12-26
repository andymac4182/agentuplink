use super::*;

const MS: Duration = Duration::from_millis(1);

fn sample(ssthresh: Option<u32>, open: bool) -> Sample {
    Sample {
        min_rtt: Some(200 * MS),
        rtt: 200 * MS,
        cwnd: 100,
        ssthresh,
        open,
        packets: Default::default(),
    }
}

fn states(at: Instant) -> [State; 7] {
    [
        State::Waiting,
        State::Reno,
        State::LossSeen(at),
        State::Switching(Handover::Loss),
        State::HandoverFailed(Handover::Loss, at),
        State::Cubic(Handover::Loss),
        State::System(Refusal::ShortRtt),
    ]
}

/// Every state with every event, once below and once at each limit.
#[test]
fn every_state_takes_every_event() {
    use Handover::{Loss, LossSlow, SampleFailed, Stale};
    let start = Instant::now();
    let keep = |state| (state, Action::None);
    let leave = |reason| (State::Switching(reason), Action::SetCubic);
    let [waiting, reno, seen, switching, failed, cubic, system] = states(start);
    let no_rtt = |written, tries| Event::NoRtt { written, tries };
    let no_sample = |written, seconds| Event::NoSample {
        written,
        since: Duration::from_secs(seconds),
    };
    let finite = Event::Sampled(sample(Some(9), true));
    let busy = Event::Sampled(sample(Some(9), false));
    let infinite = Event::Sampled(sample(None, true));
    let gave_up = keep(State::System(Refusal::NoRtt));

    // The event, its time in ms, and the result for each state in order.
    let table = [
        (
            Event::Started,
            0,
            [
                keep(reno),
                keep(reno),
                keep(seen),
                keep(switching),
                keep(failed),
            ],
        ),
        (
            Event::Refused(Refusal::NotCubic),
            0,
            [
                keep(State::System(Refusal::NotCubic)),
                keep(reno),
                keep(seen),
                keep(switching),
                keep(failed),
            ],
        ),
        (
            no_rtt(65_535, 15),
            0,
            [
                keep(waiting),
                keep(reno),
                keep(seen),
                keep(switching),
                keep(failed),
            ],
        ),
        (
            no_rtt(65_536, 1),
            0,
            [
                gave_up,
                keep(reno),
                keep(seen),
                keep(switching),
                keep(failed),
            ],
        ),
        (
            no_rtt(1, 16),
            0,
            [
                gave_up,
                keep(reno),
                keep(seen),
                keep(switching),
                keep(failed),
            ],
        ),
        (
            infinite,
            9_000,
            [
                keep(waiting),
                keep(reno),
                (reno, Action::CountUndo),
                keep(switching),
                keep(failed),
            ],
        ),
        (
            finite,
            999,
            [
                keep(waiting),
                keep(State::LossSeen(start + 999 * MS)),
                keep(seen),
                keep(switching),
                keep(failed),
            ],
        ),
        (
            finite,
            1_000,
            [
                keep(waiting),
                keep(State::LossSeen(start + 1_000 * MS)),
                leave(Loss),
                keep(switching),
                keep(failed),
            ],
        ),
        (
            busy,
            4_999,
            [
                keep(waiting),
                keep(State::LossSeen(start + 4_999 * MS)),
                keep(seen),
                keep(switching),
                keep(failed),
            ],
        ),
        (
            busy,
            5_000,
            [
                keep(waiting),
                keep(State::LossSeen(start + 5_000 * MS)),
                leave(LossSlow),
                keep(switching),
                keep(failed),
            ],
        ),
        (
            Event::SampleFailed(2),
            0,
            [
                keep(waiting),
                keep(reno),
                keep(seen),
                keep(switching),
                keep(failed),
            ],
        ),
        (
            Event::SampleFailed(3),
            0,
            [
                keep(waiting),
                leave(SampleFailed),
                leave(SampleFailed),
                keep(switching),
                keep(failed),
            ],
        ),
        (
            no_sample(SAMPLE_BYTES, 14),
            0,
            [
                keep(waiting),
                keep(reno),
                keep(seen),
                keep(switching),
                keep(failed),
            ],
        ),
        (
            no_sample(SAMPLE_BYTES - 1, 15),
            0,
            [
                keep(waiting),
                keep(reno),
                leave(Stale),
                keep(switching),
                keep(failed),
            ],
        ),
        (
            no_sample(SAMPLE_BYTES, 15),
            0,
            [
                keep(waiting),
                leave(Stale),
                leave(Stale),
                keep(switching),
                keep(failed),
            ],
        ),
        (
            Event::Write,
            999,
            [
                keep(waiting),
                keep(reno),
                keep(seen),
                keep(switching),
                keep(failed),
            ],
        ),
        (
            Event::Write,
            1_000,
            [
                keep(waiting),
                keep(reno),
                keep(seen),
                keep(switching),
                leave(Loss),
            ],
        ),
        (
            Event::Set(true),
            0,
            [
                keep(waiting),
                keep(reno),
                keep(seen),
                keep(cubic),
                keep(failed),
            ],
        ),
        (
            Event::Set(false),
            70,
            [
                keep(waiting),
                keep(reno),
                keep(seen),
                keep(State::HandoverFailed(Loss, start + 70 * MS)),
                keep(failed),
            ],
        ),
    ];
    for (event, at, expected) in table {
        let now = start + at * MS;
        for (state, expected) in states(start).into_iter().zip(expected) {
            assert_eq!(
                state.next(event, now),
                expected,
                "{state:?} {event:?} at {at} ms"
            );
        }
        // Final states stay final.
        for state in [cubic, system] {
            assert!(state.is_final());
            assert_eq!(state.next(event, now), keep(state), "{state:?} {event:?}");
        }
    }
    for state in [waiting, reno, seen, switching, failed] {
        assert!(!state.is_final(), "{state:?}");
    }
}

#[test]
fn a_long_round_trip_makes_the_confirmation_wait_longer() {
    let start = Instant::now();
    let slow = Sample {
        rtt: 400 * MS,
        ..sample(Some(9), true)
    };
    let seen = State::LossSeen(start);
    assert_eq!(
        seen.next(Event::Sampled(slow), start + 1_599 * MS),
        (seen, Action::None)
    );
    assert_eq!(
        seen.next(Event::Sampled(slow), start + 1_600 * MS),
        (State::Switching(Handover::Loss), Action::SetCubic)
    );
}

#[test]
fn a_second_loss_after_an_undo_starts_its_own_wait() {
    let start = Instant::now();
    let (state, action) =
        State::LossSeen(start).next(Event::Sampled(sample(None, true)), start + 900 * MS);
    assert_eq!((state, action), (State::Reno, Action::CountUndo));
    let (state, _) = state.next(Event::Sampled(sample(Some(5), true)), start + 1_400 * MS);
    assert_eq!(state, State::LossSeen(start + 1_400 * MS));
    let (state, action) = state.next(Event::Sampled(sample(Some(5), true)), start + 2_000 * MS);
    assert_eq!(
        (state, action),
        (State::LossSeen(start + 1_400 * MS), Action::None)
    );
}

#[test]
fn only_a_long_link_in_slow_start_may_use_reno() {
    let at = |min_rtt, ssthresh| {
        let sample = Sample {
            min_rtt,
            ..sample(ssthresh, true)
        };
        refusal(&sample, LONG_LINK)
    };
    assert_eq!(at(Some(49 * MS), None), Some(Refusal::ShortRtt));
    assert_eq!(
        at(Some(Duration::from_micros(49_999)), None),
        Some(Refusal::ShortRtt)
    );
    assert_eq!(at(Some(50 * MS), None), None);
    assert_eq!(at(None, None), Some(Refusal::NoRtt));
    assert_eq!(at(Some(200 * MS), Some(162)), Some(Refusal::FiniteSsthresh));
}
