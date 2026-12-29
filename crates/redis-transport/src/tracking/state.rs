//! Pure state and admission rules for caller-owned RESP2 tracking sockets.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Ready,
    Busy,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    Begin,
    Complete,
    Failed,
}

#[must_use]
pub(crate) fn transition(state: State, event: Event) -> Option<State> {
    match (state, event) {
        (_, Event::Failed) => Some(State::Closed),
        (State::Ready, Event::Begin) => Some(State::Busy),
        (State::Busy, Event::Complete) => Some(State::Ready),
        _ => None,
    }
}

#[must_use]
pub(crate) const fn client_id_is_valid(client_id: i64) -> bool {
    client_id > 0
}

#[must_use]
pub(crate) const fn cached_request_allowed(command_count: usize, ordinary: bool) -> bool {
    command_count == 1 && ordinary
}

#[must_use]
pub(crate) const fn invalidation_count_allowed(count: usize, maximum: usize) -> bool {
    count > 0 && count <= maximum
}

#[cfg(test)]
mod tests {
    use super::{
        Event, State, cached_request_allowed, client_id_is_valid, invalidation_count_allowed,
        transition,
    };

    #[test]
    fn one_operation_is_owned_at_a_time_and_failure_closes() {
        assert_eq!(transition(State::Ready, Event::Begin), Some(State::Busy));
        assert_eq!(transition(State::Busy, Event::Begin), None);
        assert_eq!(transition(State::Busy, Event::Complete), Some(State::Ready));
        assert_eq!(transition(State::Busy, Event::Failed), Some(State::Closed));
        assert_eq!(transition(State::Closed, Event::Begin), None);
    }

    #[test]
    fn redirect_ids_and_invalidation_batches_are_bounded() {
        assert!(client_id_is_valid(1));
        assert!(!client_id_is_valid(0));
        assert!(!client_id_is_valid(-1));
        assert!(invalidation_count_allowed(2, 2));
        assert!(!invalidation_count_allowed(0, 2));
        assert!(!invalidation_count_allowed(3, 2));
        assert!(cached_request_allowed(1, true));
        assert!(!cached_request_allowed(2, true));
        assert!(!cached_request_allowed(1, false));
    }
}
