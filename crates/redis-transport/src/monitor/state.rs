//! Pure state transitions for one exclusive RESP2 MONITOR connection.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Fresh,
    Busy,
    Active,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    Start,
    Started,
    Next,
    Record,
    Failed,
}

#[must_use]
pub(crate) fn transition(state: State, event: Event) -> Option<State> {
    match (state, event) {
        (_, Event::Failed) => Some(State::Closed),
        (State::Fresh, Event::Start) => Some(State::Busy),
        (State::Busy, Event::Started | Event::Record) => Some(State::Active),
        (State::Active, Event::Next) => Some(State::Busy),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{Event, State, transition};

    #[test]
    fn start_and_record_transitions_are_serial_and_fail_closed() {
        assert_eq!(transition(State::Fresh, Event::Start), Some(State::Busy));
        assert_eq!(transition(State::Busy, Event::Started), Some(State::Active));
        assert_eq!(transition(State::Active, Event::Next), Some(State::Busy));
        assert_eq!(transition(State::Busy, Event::Record), Some(State::Active));
        assert_eq!(transition(State::Busy, Event::Failed), Some(State::Closed));
        assert_eq!(transition(State::Closed, Event::Start), None);
        assert_eq!(transition(State::Active, Event::Started), None);
        assert_eq!(transition(State::Fresh, Event::Record), None);
    }
}
