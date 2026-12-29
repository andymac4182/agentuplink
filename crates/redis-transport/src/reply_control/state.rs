//! Pure transitions for exclusive `CLIENT REPLY` control.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    On,
    Off,
    BusyOn,
    BusyOff,
    BusyRun,
    BusySkip,
    BusySuppress,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operation {
    SetOn,
    SetOff,
    Run,
    Skip,
    Suppress,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    Begin(Operation),
    Acknowledged,
    ReplyRead,
    NoReplyWritten,
    Failed,
}

#[must_use]
pub(crate) fn transition(state: State, event: Event) -> Option<State> {
    match (state, event) {
        (_, Event::Failed) => Some(State::Closed),
        (State::On, Event::Begin(Operation::SetOn)) => Some(State::BusyOn),
        (State::On, Event::Begin(Operation::SetOff)) => Some(State::BusyOff),
        (State::On, Event::Begin(Operation::Run)) => Some(State::BusyRun),
        (State::On, Event::Begin(Operation::Skip)) => Some(State::BusySkip),
        (State::Off, Event::Begin(Operation::SetOn)) => Some(State::BusyOn),
        (State::Off, Event::Begin(Operation::Suppress)) => Some(State::BusySuppress),
        (State::BusyOn, Event::Acknowledged) => Some(State::On),
        (State::BusyRun, Event::ReplyRead) => Some(State::On),
        (State::BusyOff, Event::NoReplyWritten) => Some(State::Off),
        (State::BusySkip | State::BusySuppress, Event::NoReplyWritten) => Some(State::Closed),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{Event, Operation, State, transition};

    #[test]
    fn only_acknowledged_on_keeps_the_line_and_replyless_commands_close_it() {
        assert_eq!(
            transition(State::On, Event::Begin(Operation::SetOff)),
            Some(State::BusyOff)
        );
        assert_eq!(
            transition(State::BusyOff, Event::NoReplyWritten),
            Some(State::Off)
        );
        assert_eq!(
            transition(State::Off, Event::Begin(Operation::SetOn)),
            Some(State::BusyOn)
        );
        assert_eq!(
            transition(State::BusyOn, Event::Acknowledged),
            Some(State::On)
        );
        assert_eq!(
            transition(State::On, Event::Begin(Operation::Run)),
            Some(State::BusyRun)
        );
        assert_eq!(
            transition(State::BusyRun, Event::ReplyRead),
            Some(State::On)
        );
        assert_eq!(
            transition(State::On, Event::Begin(Operation::Skip)),
            Some(State::BusySkip)
        );
        assert_eq!(
            transition(State::BusySkip, Event::NoReplyWritten),
            Some(State::Closed)
        );
        assert_eq!(
            transition(State::Off, Event::Begin(Operation::Suppress)),
            Some(State::BusySuppress)
        );
        assert_eq!(
            transition(State::BusySuppress, Event::NoReplyWritten),
            Some(State::Closed)
        );
        assert_eq!(transition(State::Off, Event::Begin(Operation::Skip)), None);
        assert_eq!(transition(State::BusyOn, Event::NoReplyWritten), None);
        assert_eq!(
            transition(State::BusySkip, Event::Failed),
            Some(State::Closed)
        );
        assert_eq!(
            transition(State::Closed, Event::Begin(Operation::SetOn)),
            None
        );
    }
}
