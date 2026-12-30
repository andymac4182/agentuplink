#[path = "../../../crates/tunnel-transport/src/log_limit.rs"]
mod log_limit;

#[kani::proof]
fn refusal_log_window_preserves_time_and_burst() {
    let word: u64 = kani::any();
    let now: u64 = kani::any();
    let window: u64 = kani::any();
    let burst: u32 = kani::any();
    const COUNT_RANGE: u64 = 1 << 24;
    const TIME_RANGE: u64 = 1 << 40;
    kani::assume(now < TIME_RANGE);
    kani::assume(u64::from(burst) < COUNT_RANGE);

    let old_start = word / COUNT_RANGE;
    let old_count = word % COUNT_RANGE;
    let expired = now.saturating_sub(old_start) >= window;
    let (expected_start, used) = if expired {
        (now, 0)
    } else {
        (old_start, old_count)
    };
    let output = log_limit::admit_window(word, now, window, burst);
    let decoded = output.map(|next| (next / COUNT_RANGE, next % COUNT_RANGE));
    let allowed = used < u64::from(burst);
    assert_eq!(decoded, allowed.then_some((expected_start, used + 1)));
    if let Some((_, count)) = decoded {
        assert!(count > 0 && count <= u64::from(burst));
    }

    kani::cover!(expired && allowed && old_count > 0 && now > old_start);
    kani::cover!(!expired && allowed && used > 0 && now < old_start);
    kani::cover!(!expired && !allowed && burst > 0 && used == u64::from(burst));
    kani::cover!(expired && !allowed && burst == 0);
}

// The production transition only copies a deadline. Its value is opaque.
type Instant = u64;
#[path = "../../../crates/tunnel-transport/src/peer/drain_state.rs"]
mod drain_state;
use drain_state::{
    DrainAbort as Abort, DrainEvent as Event, DrainOutcome as Outcome, DrainReport,
    DrainRoute as Route, PeerConnectionDrain as State, PlannedDrainEvent as ListenerEvent,
    PlannedDrainPhase as Phase, PlannedDrainStep as Step,
};

#[kani::proof]
fn listener_closes_admission_before_publishing_one_deadline() {
    let initial: u64 = kani::any();
    let later: u64 = kani::any();
    let begin = ListenerEvent::BeginDrain(initial);
    let close = ListenerEvent::CloseAdmission;
    assert!(Phase::Serving.on_event(begin).is_err());
    let closed = Phase::Serving.on_event(close).unwrap();
    assert_eq!(closed, Phase::AdmissionClosed);
    assert!(closed.on_event(close).is_err());
    let draining = closed.on_event(begin).unwrap();
    assert_eq!(draining, Phase::Draining(initial));
    assert!(draining.on_event(close).is_err());
    assert!(draining.on_event(ListenerEvent::BeginDrain(later)).is_err());
    kani::cover!(initial == 0 && later == u64::MAX);
    kani::cover!(later < initial);
    kani::cover!(later == initial);
}

fn any_outcome() -> Outcome {
    match kani::any::<u8>() {
        0 => Outcome::Joined,
        1 => Outcome::Forced,
        _ => Outcome::Incomplete,
    }
}

fn any_abort() -> Abort {
    match kani::any::<u8>() {
        0 => Abort::GoAwayFailed,
        1 => Abort::GoAwayDeadline,
        2 => Abort::EmergencyAwaitingH3,
        3 => Abort::H3Failed,
        4 => Abort::DeadlineAwaitingH3 {
            streams_outstanding: kani::any(),
        },
        5 => Abort::EmergencyAwaitingStreams,
        _ => Abort::DeadlineAwaitingStreams,
    }
}

fn any_route() -> Route {
    match kani::any::<u8>() {
        0 => Route::Planned,
        1 => Route::Aborted(any_abort()),
        _ => Route::Emergency {
            planned_deadline_published: kani::any(),
        },
    }
}

fn any_state() -> State {
    match kani::any::<u8>() {
        0 => State::Serving,
        1 => State::Planned(Step::Requested),
        2 => State::Planned(Step::GoAwaySent),
        3 => State::Planned(Step::H3Complete),
        4 => State::Planned(Step::StreamsReturned),
        5 => State::Aborted(any_abort()),
        6 => State::Emergency {
            planned_deadline_published: kani::any(),
        },
        _ => State::Finished {
            route: any_route(),
            streams: any_outcome(),
            pin_watcher_joined: kani::any(),
        },
    }
}

fn any_event() -> Event {
    match kani::any::<u8>() {
        0 => Event::PlannedRequested,
        1 => Event::EmergencyRequested {
            planned_deadline_published: kani::any(),
        },
        2 => Event::GoAwaySent,
        3 => Event::GoAwayFailed,
        4 => Event::GoAwayDeadline,
        5 => Event::H3Complete,
        6 => Event::H3Failed,
        7 => Event::Emergency,
        8 => Event::Deadline {
            streams_outstanding: kani::any(),
        },
        9 => Event::StreamsReturned,
        10 => Event::TasksJoined(any_outcome()),
        _ => Event::PinWatcherAbandoned,
    }
}

#[kani::proof]
fn connection_drain_accepts_only_ordered_events() {
    let state = any_state();
    let event = any_event();
    let result = state.on_event(event);
    // The legal alphabet depends only on the current phase.
    let allowed = match state {
        State::Serving => matches!(
            event,
            Event::PlannedRequested | Event::EmergencyRequested { .. }
        ),
        State::Planned(Step::Requested) => matches!(
            event,
            Event::GoAwaySent | Event::GoAwayFailed | Event::GoAwayDeadline
        ),
        State::Planned(Step::GoAwaySent) => matches!(
            event,
            Event::H3Complete | Event::H3Failed | Event::Emergency | Event::Deadline { .. }
        ),
        State::Planned(Step::H3Complete) => matches!(
            event,
            Event::StreamsReturned | Event::Emergency | Event::Deadline { .. }
        ),
        State::Planned(Step::StreamsReturned) | State::Emergency { .. } | State::Aborted(_) => {
            matches!(event, Event::TasksJoined(_))
        }
        State::Finished {
            pin_watcher_joined, ..
        } => pin_watcher_joined && event == Event::PinWatcherAbandoned,
    };
    assert_eq!(result.is_ok(), allowed);
    kani::cover!(!allowed && matches!(event, Event::TasksJoined(_)));
    let Ok(next) = result else { return };
    // A successful transition must supply evidence for its new phase.
    match next {
        State::Serving => panic!("a drain cannot restore admission"),
        State::Planned(step) => assert!(matches!(
            (step, event),
            (Step::Requested, Event::PlannedRequested)
                | (Step::GoAwaySent, Event::GoAwaySent)
                | (Step::H3Complete, Event::H3Complete)
                | (Step::StreamsReturned, Event::StreamsReturned)
        )),
        State::Emergency {
            planned_deadline_published,
        } => assert_eq!(
            event,
            Event::EmergencyRequested {
                planned_deadline_published
            }
        ),
        State::Aborted(cause) => {
            assert!(match (cause, event) {
                (Abort::GoAwayFailed, Event::GoAwayFailed)
                | (Abort::GoAwayDeadline, Event::GoAwayDeadline)
                | (
                    Abort::EmergencyAwaitingH3 | Abort::EmergencyAwaitingStreams,
                    Event::Emergency,
                )
                | (Abort::H3Failed, Event::H3Failed)
                | (Abort::DeadlineAwaitingStreams, Event::Deadline { .. }) => true,
                (
                    Abort::DeadlineAwaitingH3 {
                        streams_outstanding,
                    },
                    Event::Deadline {
                        streams_outstanding: observed,
                    },
                ) => streams_outstanding == observed,
                _ => false,
            });
            assert_eq!(
                matches!(
                    cause,
                    Abort::EmergencyAwaitingStreams | Abort::DeadlineAwaitingStreams
                ),
                state == State::Planned(Step::H3Complete)
            );
        }
        State::Finished {
            route,
            streams,
            pin_watcher_joined: true,
        } => {
            assert_eq!(event, Event::TasksJoined(streams));
            let required = match route {
                Route::Planned => State::Planned(Step::StreamsReturned),
                Route::Aborted(reason) => State::Aborted(reason),
                Route::Emergency {
                    planned_deadline_published,
                } => State::Emergency {
                    planned_deadline_published,
                },
            };
            assert_eq!(state, required);
        }
        State::Finished {
            route,
            streams,
            pin_watcher_joined: false,
        } => {
            assert_eq!(event, Event::PinWatcherAbandoned);
            assert_eq!(
                state,
                State::Finished {
                    route,
                    streams,
                    pin_watcher_joined: true
                }
            );
        }
    }
    kani::cover!(matches!(
        next,
        State::Finished {
            route: Route::Planned,
            ..
        }
    ));
    kani::cover!(matches!(
        next,
        State::Aborted(Abort::DeadlineAwaitingH3 {
            streams_outstanding: true
        })
    ));
    kani::cover!(matches!(
        next,
        State::Aborted(Abort::DeadlineAwaitingStreams)
    ));
    kani::cover!(matches!(
        next,
        State::Finished {
            pin_watcher_joined: false,
            ..
        }
    ));
    kani::cover!(matches!(
        next,
        State::Emergency {
            planned_deadline_published: true
        }
    ));
}

#[kani::proof]
fn planned_drain_reports_only_observed_work_and_join_failures() {
    let state = any_state();
    let report = state.report();
    assert!(!report.forced_stream_cancellation || report.forced_connection_close);
    let State::Finished {
        route,
        streams,
        pin_watcher_joined,
    } = state
    else {
        assert!(!report.drain_join_incomplete && !report.forced_connection_close);
        let sent = matches!(
            state,
            State::Planned(Step::GoAwaySent | Step::H3Complete | Step::StreamsReturned)
                | State::Aborted(
                    Abort::EmergencyAwaitingH3
                        | Abort::H3Failed
                        | Abort::DeadlineAwaitingH3 { .. }
                        | Abort::EmergencyAwaitingStreams
                        | Abort::DeadlineAwaitingStreams
                )
        );
        assert_eq!(report.planned_goaway_sent, sent);
        kani::cover!(sent && matches!(state, State::Aborted(_)));
        return;
    };
    if let Route::Emergency {
        planned_deadline_published: false,
    } = route
    {
        assert_eq!(report, DrainReport::default());
        kani::cover!(streams == Outcome::Incomplete);
        return;
    }
    assert_eq!(
        report.drain_join_incomplete,
        streams == Outcome::Incomplete || !pin_watcher_joined
    );
    assert_eq!(
        report.planned_goaway_sent,
        !matches!(
            route,
            Route::Emergency { .. } | Route::Aborted(Abort::GoAwayDeadline | Abort::GoAwayFailed)
        )
    );
    let awaiting_streams = matches!(
        route,
        Route::Aborted(Abort::DeadlineAwaitingStreams | Abort::EmergencyAwaitingStreams)
    );
    let timed_out = matches!(
        route,
        Route::Aborted(Abort::GoAwayDeadline | Abort::DeadlineAwaitingH3 { .. })
    );
    let outstanding = matches!(
        route,
        Route::Aborted(Abort::DeadlineAwaitingH3 {
            streams_outstanding: true
        })
    );
    assert_eq!(
        report.forced_stream_cancellation,
        streams != Outcome::Joined || awaiting_streams || outstanding
    );
    assert_eq!(
        report.forced_connection_close,
        streams != Outcome::Joined || awaiting_streams || timed_out
    );
    kani::cover!(report.forced_connection_close && !report.forced_stream_cancellation);
    kani::cover!(report.forced_stream_cancellation && report.drain_join_incomplete);
    kani::cover!(streams == Outcome::Joined && !pin_watcher_joined);
    kani::cover!(
        route == Route::Planned && report.planned_goaway_sent && !report.drain_join_incomplete
    );
}

#[path = "../../../crates/tunnel-transport/src/peer/refusal.rs"]
mod refusal;

fn arbitrary_head() -> Option<refusal::Refusal> {
    match kani::any::<u8>() {
        0 => Some(refusal::Refusal::Capacity),
        1 => Some(refusal::Refusal::GoAway),
        _ => None,
    }
}

#[kani::proof]
fn write_failure_uses_only_the_first_head_on_this_stream() {
    use refusal::{Refusal, RefusalEvidence};
    let request = RefusalEvidence::default();
    let sibling = RefusalEvidence::default();
    let first = arbitrary_head();
    let later = arbitrary_head();
    let other = arbitrary_head();
    let cancelled: bool = kani::any();
    sibling.observe(other);
    assert_eq!(request.after_failed_write(false), None);
    request.observe(first);
    assert_eq!(request.after_failed_write(false), first);
    request.observe(later);
    let result = request.after_failed_write(cancelled);
    assert_eq!(result, if cancelled { None } else { first });
    assert_eq!(sibling.after_failed_write(false), other);
    kani::cover!(result == Some(Refusal::Capacity));
    kani::cover!(result == Some(Refusal::GoAway));
    kani::cover!(first.is_none() && later.is_some() && !cancelled && result.is_none());
    kani::cover!(first.is_some() && cancelled && result.is_none());
    kani::cover!(other.is_some() && first.is_none() && result.is_none());
}
