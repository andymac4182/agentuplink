//! Pure state, command admission and wire-size rules for RESP2 tracking.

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Default,
    OptIn,
    OptOut,
    Broadcast,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CacheMark {
    Yes,
    No,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Whether the RESP2 invalidation connection still supports cached values.
pub enum Lifecycle {
    /// The redirected invalidation stream is live.
    Active = 0,
    /// CLIENT TRACKING OFF received its exact acknowledgement.
    Disabled = 1,
    /// Either owned socket was lost, cancelled or returned an invalid reply.
    Lost = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LifecycleEvent {
    Disabled,
    Lost,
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
pub(crate) fn lifecycle_transition(lifecycle: Lifecycle, event: LifecycleEvent) -> Lifecycle {
    match (lifecycle, event) {
        (Lifecycle::Active, LifecycleEvent::Disabled) => Lifecycle::Disabled,
        (Lifecycle::Active, LifecycleEvent::Lost) => Lifecycle::Lost,
        (terminal, _) => terminal,
    }
}

#[must_use]
pub(crate) const fn client_id_is_valid(client_id: i64) -> bool {
    client_id > 0
}

#[must_use]
pub(crate) const fn ordinary_request_allowed(command_count: usize, ordinary: bool) -> bool {
    command_count == 1 && ordinary
}

#[must_use]
pub(crate) const fn cache_mark_allowed(mode: Mode, mark: CacheMark) -> bool {
    matches!(
        (mode, mark),
        (Mode::OptIn, CacheMark::Yes) | (Mode::OptOut, CacheMark::No)
    )
}

#[must_use]
pub(crate) const fn invalidation_count_allowed(count: usize, maximum: usize) -> bool {
    count > 0 && count <= maximum
}

const fn decimal_digits(mut value: usize) -> usize {
    let mut digits = 1;
    while value >= 10 {
        value /= 10;
        digits += 1;
    }
    digits
}

fn add_bulk(total: usize, value_len: usize, maximum: usize) -> Option<usize> {
    let Some(framed_len) = value_len.checked_add(decimal_digits(value_len)) else {
        return None;
    };
    let Some(wire_len) = framed_len.checked_add(5) else {
        return None;
    };
    let Some(next) = total.checked_add(wire_len) else {
        return None;
    };
    if next <= maximum { Some(next) } else { None }
}

/// Exact encoded size of `CLIENT TRACKING ON REDIRECT <id> ...` if it fits.
///
/// Prefix lengths are read without retaining them. The fixed minimum for a
/// `PREFIX`/empty-prefix pair rejects impossible large counts before walking
/// the caller's slice. A caller may copy prefix bytes into a Request only
/// after this returns `Some`.
pub(crate) fn tracking_command_bytes(
    maximum: usize,
    client_id_len: usize,
    mode: Mode,
    no_loop: bool,
    prefix_count: usize,
    prefix_lengths: impl IntoIterator<Item = usize>,
) -> Option<usize> {
    if mode != Mode::Broadcast && prefix_count != 0 {
        return None;
    }

    let prefix_arguments = prefix_count.checked_mul(2)?;
    let mode_arguments = match mode {
        Mode::Default => 0,
        Mode::OptIn | Mode::OptOut => 1,
        Mode::Broadcast => 1usize.checked_add(prefix_arguments)?,
    };
    let no_loop_arguments = if no_loop { 1 } else { 0 };
    let argument_count = 5usize
        .checked_add(mode_arguments)?
        .checked_add(no_loop_arguments)?;
    let mut total = decimal_digits(argument_count).checked_add(3)?;
    if total > maximum {
        return None;
    }

    for fixed in [6, 8, 2, 8, client_id_len] {
        total = add_bulk(total, fixed, maximum)?;
    }
    match mode {
        Mode::Default => {}
        Mode::OptIn => total = add_bulk(total, 5, maximum)?,
        Mode::OptOut => total = add_bulk(total, 6, maximum)?,
        Mode::Broadcast => total = add_bulk(total, 5, maximum)?,
    }
    if no_loop {
        total = add_bulk(total, 6, maximum)?;
    }

    let minimum_prefix_bytes = prefix_count.checked_mul(18)?;
    if total.checked_add(minimum_prefix_bytes)? > maximum {
        return None;
    }

    let mut seen = 0usize;
    for prefix_len in prefix_lengths {
        if seen == prefix_count {
            return None;
        }
        total = add_bulk(total, 6, maximum)?; // `PREFIX`
        total = add_bulk(total, prefix_len, maximum)?;
        seen = seen.checked_add(1)?;
    }
    if seen != prefix_count {
        return None;
    }
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::{
        CacheMark, Event, Lifecycle, LifecycleEvent, Mode, State, cache_mark_allowed,
        client_id_is_valid, invalidation_count_allowed, lifecycle_transition,
        ordinary_request_allowed, tracking_command_bytes, transition,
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
        assert!(ordinary_request_allowed(1, true));
        assert!(!ordinary_request_allowed(2, true));
        assert!(!ordinary_request_allowed(1, false));
    }

    #[test]
    fn each_tracking_mode_accepts_only_its_one_shot_cache_mark() {
        assert!(cache_mark_allowed(Mode::OptIn, CacheMark::Yes));
        assert!(!cache_mark_allowed(Mode::OptIn, CacheMark::No));
        assert!(!cache_mark_allowed(Mode::Default, CacheMark::Yes));
        assert!(!cache_mark_allowed(Mode::Default, CacheMark::No));
        assert!(cache_mark_allowed(Mode::OptOut, CacheMark::No));
        assert!(!cache_mark_allowed(Mode::OptOut, CacheMark::Yes));
        assert!(!cache_mark_allowed(Mode::Broadcast, CacheMark::No));
    }

    #[test]
    fn tracking_command_preflight_is_exact_and_rejects_oversized_prefixes() {
        // CLIENT TRACKING ON REDIRECT 41 OPTIN: 71 encoded RESP2 bytes.
        assert_eq!(
            tracking_command_bytes(71, 2, Mode::OptIn, false, 0, []),
            Some(71)
        );
        assert_eq!(
            tracking_command_bytes(70, 2, Mode::OptIn, false, 0, []),
            None
        );

        // Binary prefix bytes add their RESP2 bulk framing before any Request
        // is built.  Empty and NUL-containing prefixes are ordinary values.
        let prefix = [0, 3];
        let exact = tracking_command_bytes(128, 2, Mode::Broadcast, true, 2, prefix).unwrap();
        assert_eq!(
            tracking_command_bytes(exact - 1, 2, Mode::Broadcast, true, 2, prefix),
            None
        );
        assert_eq!(
            tracking_command_bytes(exact, 2, Mode::Broadcast, true, 2, prefix),
            Some(exact)
        );
        assert_eq!(
            tracking_command_bytes(512, 2, Mode::Default, false, 0, [1]),
            None
        );
    }

    #[test]
    fn invalidation_lifecycle_keeps_the_first_terminal_reason() {
        assert_eq!(
            lifecycle_transition(Lifecycle::Active, LifecycleEvent::Disabled),
            Lifecycle::Disabled
        );
        assert_eq!(
            lifecycle_transition(Lifecycle::Active, LifecycleEvent::Lost),
            Lifecycle::Lost
        );
        assert_eq!(
            lifecycle_transition(Lifecycle::Disabled, LifecycleEvent::Lost),
            Lifecycle::Disabled
        );
        assert_eq!(
            lifecycle_transition(Lifecycle::Lost, LifecycleEvent::Disabled),
            Lifecycle::Lost
        );
    }
}
