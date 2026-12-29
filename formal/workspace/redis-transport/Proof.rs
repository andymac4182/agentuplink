#[path = "../../../crates/redis-transport/src/request/arity.rs"]
mod arity;

#[path = "../../../crates/redis-transport/src/reply/allowance.rs"]
mod allowance;

mod error {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Violation {
        Syntax,
        Framing,
        Limit,
        Unasked,
    }

    #[derive(Clone, Copy)]
    pub struct ErrorLine<'a>(&'a [u8]);

    impl<'a> ErrorLine<'a> {
        pub fn new(text: &'a [u8]) -> Self {
            Self(text)
        }
    }

    impl std::fmt::Debug for ErrorLine<'_> {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(formatter, "Error({} bytes)", self.0.len())
        }
    }
}

#[path = "../../../crates/redis-transport/src/reply.rs"]
mod reply;

#[path = "../../../crates/redis-transport/src/pubsub/state.rs"]
mod pubsub_state;

#[path = "../../../crates/redis-transport/src/monitor/state.rs"]
mod monitor_state;

#[path = "../../../crates/redis-transport/src/reply_control/state.rs"]
mod reply_control_state;

#[kani::proof]
fn declared_items_fit_only_with_overhead_and_minimum_wire_bytes() {
    let bytes: usize = kani::any();
    let count: u64 = kani::any();
    let overhead: usize = kani::any();
    let size = if kani::any() { 1 } else { 3 };
    let found = allowance::declared_items(bytes, count, size, overhead);
    let fits = u128::from(count) * size as u128 + overhead as u128 <= bytes as u128;

    assert_eq!(found.is_some(), fits);
    if let Some(found) = found {
        assert_eq!(found as u128, u128::from(count));
    }

    kani::cover!(size == 1 && bytes == 5 && count == 3 && overhead == 2 && fits);
    kani::cover!(size == 3 && bytes == 5 && count == 2 && overhead == 0 && !fits);
    kani::cover!(count == 0 && bytes == 1 && overhead == 2 && !fits);
    kani::cover!(count == u64::MAX && size == 3 && !fits);
}

#[kani::proof]
fn later_pipeline_replies_require_both_budgets() {
    let owed: usize = kani::any();
    let bytes: usize = kani::any();
    let values: usize = kani::any();
    let later = owed.saturating_sub(1);
    let minimum_bytes = 3 * later as u128;
    let fits = allowance::fits_later_replies(owed, bytes, values);

    assert_eq!(fits, minimum_bytes <= bytes as u128 && later <= values);
    kani::cover!(owed == 1 && bytes == 0 && values == 0 && fits);
    kani::cover!(owed == 2 && bytes == 3 && values == 1 && fits);
    kani::cover!(owed == 2 && bytes == 2 && values == 1 && !fits);
    kani::cover!(owed == 2 && bytes == 3 && values == 0 && !fits);
}

fn complete_reply(wire: &[u8]) -> reply::Value<'_> {
    let mut scanner = reply::Scanner::new(reply::ReplyLimits::default());
    assert_eq!(scanner.scan(wire, 1), Ok(reply::Scan::Whole(wire.len())));
    reply::Values::new(wire, 1)
        .next()
        .expect("one complete RESP2 reply")
}

macro_rules! reply_shape {
    ($harness:ident, $wire:literal, $matches:expr) => {
        #[kani::proof]
        #[kani::unwind(16)]
        fn $harness() {
            let value = complete_reply($wire);
            let matched = ($matches)(value);
            assert!(matched);
            kani::cover!(matched);
        }
    };
}

use reply::Value;

// Separate fixture types avoid sending a symbolic, varying-sized buffer
// through every scanner branch in one solver query.
reply_shape!(scanner_accepts_status, b"+OK\r\n", |value| matches!(
    value,
    Value::Status(b"OK")
));
reply_shape!(scanner_accepts_error, b"-ERR bad\r\n", |value| matches!(
    value,
    Value::Error(_)
));
reply_shape!(scanner_accepts_integer, b":2\r\n", |value| matches!(
    value,
    Value::Integer(2)
));
reply_shape!(scanner_accepts_bulk, b"$3\r\nfoo\r\n", |value| matches!(
    value,
    Value::Bulk(b"foo")
));
reply_shape!(scanner_accepts_null_bulk, b"$-1\r\n", |value| matches!(
    value,
    Value::Null
));
reply_shape!(scanner_accepts_null_array, b"*-1\r\n", |value| matches!(
    value,
    Value::NullArray
));
reply_shape!(scanner_accepts_empty_array, b"*0\r\n", |value| matches!(
    value,
    Value::Array(values) if values.is_empty()
));

#[kani::proof]
#[kani::unwind(4)]
fn bounded_scanner_refuses_resp3_top_level_markers() {
    use reply::{ReplyLimits, Scanner};

    let marker: u8 = kani::any();
    kani::assume(matches!(
        marker,
        b'_' | b'#' | b',' | b'(' | b'%' | b'~' | b'!' | b'=' | b'>' | b'|'
    ));
    let mut scanner = Scanner::new(ReplyLimits::default());
    assert_eq!(scanner.scan(&[marker], 1), Err(error::Violation::Syntax));

    kani::cover!(marker == b'_');
    kani::cover!(marker == b'#');
    kani::cover!(marker == b',');
    kani::cover!(marker == b'(');
    kani::cover!(marker == b'%');
    kani::cover!(marker == b'~');
    kani::cover!(marker == b'!');
    kani::cover!(marker == b'=');
    kani::cover!(marker == b'>');
    kani::cover!(marker == b'|');
}

fn arbitrary_pubsub_mode() -> pubsub_state::PubSubMode {
    use pubsub_state::PubSubMode;

    match kani::any::<u8>() % 3 {
        0 => PubSubMode::Channels,
        1 => PubSubMode::Patterns,
        _ => PubSubMode::Shards,
    }
}

fn pubsub_pending_acknowledgements(state: &pubsub_state::State) -> usize {
    use pubsub_state::State;

    match state {
        State::Selected {
            pending: Some(pending),
            ..
        } => pending.expected.acknowledgements(),
        State::Fresh | State::Selected { pending: None, .. } | State::Closed => 0,
    }
}

#[kani::proof]
// The longest name is twelve bytes, including the unsubscribe variants.
#[kani::unwind(16)]
fn pubsub_frame_labels_classify_all_families_independently() {
    use pubsub_state::{FrameKind, PubSubMode, frame_kind};

    let index: u8 = kani::any();
    kani::assume(index < 9);
    let label = match index {
        0 => b"subscribe".as_slice(),
        1 => b"unsubscribe".as_slice(),
        2 => b"message".as_slice(),
        3 => b"psubscribe".as_slice(),
        4 => b"punsubscribe".as_slice(),
        5 => b"pmessage".as_slice(),
        6 => b"ssubscribe".as_slice(),
        7 => b"sunsubscribe".as_slice(),
        _ => b"smessage".as_slice(),
    };
    let family = match index / 3 {
        0 => PubSubMode::Channels,
        1 => PubSubMode::Patterns,
        _ => PubSubMode::Shards,
    };
    let kind = match index % 3 {
        0 => FrameKind::Subscribed,
        1 => FrameKind::Unsubscribed,
        _ => FrameKind::Message,
    };

    assert_eq!(frame_kind(label), Some((family, kind)));
    kani::cover!(family == PubSubMode::Channels);
    kani::cover!(family == PubSubMode::Patterns);
    kani::cover!(family == PubSubMode::Shards);
}

#[kani::proof]
#[kani::unwind(4)]
fn pubsub_ack_counts_keep_global_and_shard_families_separate() {
    use pubsub_state::{PubSubMode, WireCounts};

    let channels: u8 = kani::any();
    let patterns: u8 = kani::any();
    let shards: u8 = kani::any();
    let counts = WireCounts {
        channels: usize::from(channels),
        patterns: usize::from(patterns),
        shards: usize::from(shards),
    };
    assert_eq!(
        counts.for_family(PubSubMode::Channels),
        usize::from(channels) + usize::from(patterns)
    );
    assert_eq!(
        counts.for_family(PubSubMode::Patterns),
        usize::from(channels) + usize::from(patterns)
    );
    assert_eq!(counts.for_family(PubSubMode::Shards), usize::from(shards));
    kani::cover!(channels > 0 && patterns > 0);
    kani::cover!(shards > 0);
    kani::cover!(channels == 0 && patterns == 0 && shards == 0);
}

#[kani::proof]
#[kani::unwind(8)]
fn pubsub_transition_accepts_mixed_families_and_empty_family_unsubscribe() {
    use pubsub_state::{Action, Event, PubSubMode, State, WireCounts, transition};

    let start = transition(
        State::Fresh,
        Event::Begin {
            family: PubSubMode::Channels,
            action: Action::Subscribe,
            targets: vec![b"channel".to_vec()],
        },
        4,
    )
    .unwrap();
    let channel = transition(
        start,
        Event::Acknowledged {
            family: PubSubMode::Channels,
            action: Action::Subscribe,
            target: Some(b"channel".to_vec()),
            count: 1,
        },
        4,
    )
    .unwrap();
    let pattern = transition(
        channel,
        Event::Begin {
            family: PubSubMode::Patterns,
            action: Action::Subscribe,
            targets: vec![b"orders:*".to_vec()],
        },
        4,
    )
    .unwrap();
    let pattern = transition(
        pattern,
        Event::Acknowledged {
            family: PubSubMode::Patterns,
            action: Action::Subscribe,
            target: Some(b"orders:*".to_vec()),
            count: 2,
        },
        4,
    )
    .unwrap();
    let shard = transition(
        pattern,
        Event::Begin {
            family: PubSubMode::Shards,
            action: Action::Subscribe,
            targets: vec![b"shard".to_vec()],
        },
        4,
    )
    .unwrap();
    let mixed = transition(
        shard,
        Event::Acknowledged {
            family: PubSubMode::Shards,
            action: Action::Subscribe,
            target: Some(b"shard".to_vec()),
            count: 1,
        },
        4,
    )
    .unwrap();
    assert!(matches!(
        &mixed,
        State::Selected { active, pending: None }
            if active.counts() == (WireCounts { channels: 1, patterns: 1, shards: 1 })
    ));

    let empty = transition(
        State::Fresh,
        Event::Begin {
            family: PubSubMode::Channels,
            action: Action::Unsubscribe,
            targets: Vec::new(),
        },
        4,
    )
    .unwrap();
    let empty = transition(
        empty,
        Event::Acknowledged {
            family: PubSubMode::Channels,
            action: Action::Unsubscribe,
            target: None,
            count: 0,
        },
        4,
    )
    .unwrap();
    assert!(matches!(&empty, State::Selected { active, pending: None } if active.counts().total() == 0));

    let pattern_start = transition(
        State::Fresh,
        Event::Begin {
            family: PubSubMode::Patterns,
            action: Action::Subscribe,
            targets: vec![b"orders:*".to_vec()],
        },
        4,
    )
    .unwrap();
    let pattern_active = transition(
        pattern_start,
        Event::Acknowledged {
            family: PubSubMode::Patterns,
            action: Action::Subscribe,
            target: Some(b"orders:*".to_vec()),
            count: 1,
        },
        4,
    )
    .unwrap();
    let wrong_family_message = transition(
        pattern_active.clone(),
        Event::Message {
            family: PubSubMode::Channels,
        },
        4,
    );
    let matching_family_message = transition(
        pattern_active,
        Event::Message {
            family: PubSubMode::Patterns,
        },
        4,
    );
    assert!(wrong_family_message.is_none());
    assert!(matching_family_message.is_some());
    kani::cover!(matches!(&mixed, State::Selected { .. }));
    kani::cover!(matches!(&empty, State::Selected { .. }));
    kani::cover!(wrong_family_message.is_none());
    kani::cover!(matching_family_message.is_some());
}

#[kani::proof]
#[kani::unwind(8)]
fn pubsub_transitions_keep_pending_and_active_counts_bounded() {
    use pubsub_state::{Action, Event, State, transition};

    let maximum: u8 = kani::any();
    kani::assume(maximum <= 3);
    let maximum = usize::from(maximum);
    let family = arbitrary_pubsub_mode();
    let other_family = arbitrary_pubsub_mode();

    let started = transition(
        State::Fresh,
        Event::Begin {
            family,
            action: Action::Subscribe,
            targets: vec![b"first".to_vec(), b"second".to_vec()],
        },
        maximum,
    );
    let started_ok = started.is_some();
    assert_eq!(started_ok, maximum >= 2);
    if let Some(started) = started {
        assert!(pubsub_pending_acknowledgements(&started) <= maximum);
        let first = transition(
            started,
            Event::Acknowledged {
                family,
                action: Action::Subscribe,
                target: Some(b"first".to_vec()),
                count: 1,
            },
            maximum,
        )
        .unwrap();
        assert!(pubsub_pending_acknowledgements(&first) <= maximum);
        let State::Selected { active, .. } = &first else {
            panic!("subscription transition must stay selected");
        };
        assert!(active.counts().total() <= maximum);
        assert!(transition(
            first.clone(),
            Event::Begin {
                family: other_family,
                action: Action::Subscribe,
                targets: vec![b"third".to_vec()],
            },
            maximum,
        )
        .is_none());

        let complete = transition(
            first,
            Event::Acknowledged {
                family,
                action: Action::Subscribe,
                target: Some(b"second".to_vec()),
                count: 2,
            },
            maximum,
        )
        .unwrap();
        assert_eq!(pubsub_pending_acknowledgements(&complete), 0);
        let State::Selected { active, .. } = &complete else {
            panic!("completed subscription transition must stay selected");
        };
        assert!(active.counts().total() <= maximum);

        let next = transition(
            complete,
            Event::Begin {
                family: other_family,
                action: Action::Subscribe,
                targets: vec![b"third".to_vec()],
            },
            maximum,
        );
        assert_eq!(next.is_some(), maximum >= 3);
        if let Some(next) = next {
            assert!(pubsub_pending_acknowledgements(&next) <= maximum);
            let State::Selected { active, .. } = &next else {
                panic!("bounded subscription transition must stay selected");
            };
            assert!(active.counts().total() <= maximum);
        }
    }

    let empty_family_unsubscribe = transition(
        State::Fresh,
        Event::Begin {
            family,
            action: Action::Unsubscribe,
            targets: Vec::new(),
        },
        maximum,
    );
    let empty_family_unsubscribe_ok = empty_family_unsubscribe.is_some();
    assert_eq!(empty_family_unsubscribe_ok, maximum >= 1);
    if let Some(state) = empty_family_unsubscribe {
        assert_eq!(pubsub_pending_acknowledgements(&state), 1);
        assert!(pubsub_pending_acknowledgements(&state) <= maximum);
    }

    kani::cover!(maximum == 0 && !started_ok);
    kani::cover!(maximum == 2 && started_ok);
    kani::cover!(maximum == 3 && started_ok);
    kani::cover!(maximum == 0 && !empty_family_unsubscribe_ok);
}

#[kani::proof]
#[kani::unwind(4)]
fn pubsub_transition_serializes_acknowledgements_and_rejects_wrong_order() {
    use pubsub_state::{Action, Event, PubSubMode, State, transition};

    let started = transition(
        State::Fresh,
        Event::Begin {
            family: PubSubMode::Patterns,
            action: Action::Subscribe,
            targets: vec![b"one".to_vec(), b"two".to_vec()],
        },
        4,
    );
    let started = started.unwrap();
    let wrong_order = transition(
        started.clone(),
        Event::Acknowledged {
            family: PubSubMode::Patterns,
            action: Action::Subscribe,
            target: Some(b"two".to_vec()),
            count: 1,
        },
        4,
    );
    assert!(wrong_order.is_none());
    let first = transition(
        started,
        Event::Acknowledged {
            family: PubSubMode::Patterns,
            action: Action::Subscribe,
            target: Some(b"one".to_vec()),
            count: 1,
        },
        4,
    )
    .unwrap();
    assert!(matches!(&first, State::Selected { pending: Some(_), .. }));
    kani::cover!(wrong_order.is_none());
    kani::cover!(matches!(&first, State::Selected { pending: Some(_), .. }));
}

#[kani::proof]
// The longest name is twelve bytes, including the unsubscribe variants.
#[kani::unwind(16)]
fn pubsub_command_names_follow_the_selected_family_and_action() {
    use pubsub_state::{Action, PubSubMode, command_name};

    let mode = arbitrary_pubsub_mode();
    let action = if kani::any() {
        Action::Subscribe
    } else {
        Action::Unsubscribe
    };
    let expected = match (mode, action) {
        (PubSubMode::Channels, Action::Subscribe) => "SUBSCRIBE",
        (PubSubMode::Channels, Action::Unsubscribe) => "UNSUBSCRIBE",
        (PubSubMode::Patterns, Action::Subscribe) => "PSUBSCRIBE",
        (PubSubMode::Patterns, Action::Unsubscribe) => "PUNSUBSCRIBE",
        (PubSubMode::Shards, Action::Subscribe) => "SSUBSCRIBE",
        (PubSubMode::Shards, Action::Unsubscribe) => "SUNSUBSCRIBE",
    };
    assert_eq!(command_name(mode, action), expected);

    kani::cover!(mode == PubSubMode::Channels && action == Action::Subscribe);
    kani::cover!(mode == PubSubMode::Channels && action == Action::Unsubscribe);
    kani::cover!(mode == PubSubMode::Patterns && action == Action::Subscribe);
    kani::cover!(mode == PubSubMode::Patterns && action == Action::Unsubscribe);
    kani::cover!(mode == PubSubMode::Shards && action == Action::Subscribe);
    kani::cover!(mode == PubSubMode::Shards && action == Action::Unsubscribe);
}

#[kani::proof]
fn measuring_again_does_not_add_array_header_bytes() {
    let boundary = kani::any::<u8>() % 4;
    let (previous, arguments, expected_width, expected_growth) = match boundary {
        0 => (9, 10, 2, 1),
        1 => (10, 11, 2, 0),
        2 => (99, 100, 3, 1),
        _ => (100, 100, 3, 0),
    };
    let previous_width = arity::digits(previous);
    let (width, growth) = arity::count_update(previous_width, arguments);
    assert_eq!((width, growth), (expected_width, expected_growth));
    assert_eq!(arity::count_update(width, arguments), (width, 0));

    kani::cover!(boundary == 0);
    kani::cover!(boundary == 1);
    kani::cover!(boundary == 2);
    kani::cover!(boundary == 3);
}

fn arbitrary_monitor_state() -> monitor_state::State {
    use monitor_state::State;

    match kani::any::<u8>() % 4 {
        0 => State::Fresh,
        1 => State::Busy,
        2 => State::Active,
        _ => State::Closed,
    }
}

fn arbitrary_monitor_event() -> monitor_state::Event {
    use monitor_state::Event;

    match kani::any::<u8>() % 5 {
        0 => Event::Start,
        1 => Event::Started,
        2 => Event::Next,
        3 => Event::Record,
        _ => Event::Failed,
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn monitor_state_requires_one_owned_operation_at_a_time() {
    use monitor_state::{Event, State, transition};

    let state = arbitrary_monitor_state();
    let event = arbitrary_monitor_event();
    let expected = match (state, event) {
        (_, Event::Failed) => Some(State::Closed),
        (State::Fresh, Event::Start) => Some(State::Busy),
        (State::Busy, Event::Started | Event::Record) => Some(State::Active),
        (State::Active, Event::Next) => Some(State::Busy),
        _ => None,
    };
    assert_eq!(transition(state, event), expected);

    kani::cover!(state == State::Fresh && event == Event::Start);
    kani::cover!(state == State::Busy && event == Event::Started);
    kani::cover!(state == State::Active && event == Event::Next);
    kani::cover!(state == State::Busy && event == Event::Record);
    kani::cover!(state == State::Closed && event == Event::Failed);
    kani::cover!(state == State::Fresh && event == Event::Record);
}

fn arbitrary_reply_control_state() -> reply_control_state::State {
    use reply_control_state::State;

    match kani::any::<u8>() % 8 {
        0 => State::On,
        1 => State::Off,
        2 => State::BusyOn,
        3 => State::BusyOff,
        4 => State::BusyRun,
        5 => State::BusySkip,
        6 => State::BusySuppress,
        _ => State::Closed,
    }
}

fn arbitrary_reply_control_event() -> reply_control_state::Event {
    use reply_control_state::{Event, Operation};

    match kani::any::<u8>() % 9 {
        0 => Event::Begin(Operation::SetOn),
        1 => Event::Begin(Operation::SetOff),
        2 => Event::Begin(Operation::Run),
        3 => Event::Begin(Operation::Skip),
        4 => Event::Begin(Operation::Suppress),
        5 => Event::Acknowledged,
        6 => Event::ReplyRead,
        7 => Event::NoReplyWritten,
        _ => Event::Failed,
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn reply_mode_transitions_require_ack_or_retire_after_replyless_writes() {
    use reply_control_state::{Event, Operation, State, transition};

    let state = arbitrary_reply_control_state();
    let event = arbitrary_reply_control_event();
    let expected = match (state, event) {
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
    };
    assert_eq!(transition(state, event), expected);

    kani::cover!(state == State::On && event == Event::Begin(Operation::SetOff));
    kani::cover!(state == State::On && event == Event::Begin(Operation::Run));
    kani::cover!(state == State::BusyRun && event == Event::ReplyRead);
    kani::cover!(state == State::BusyOff && event == Event::NoReplyWritten);
    kani::cover!(state == State::Off && event == Event::Begin(Operation::SetOn));
    kani::cover!(state == State::BusyOn && event == Event::Acknowledged);
    kani::cover!(state == State::On && event == Event::Begin(Operation::Skip));
    kani::cover!(state == State::BusySkip && event == Event::NoReplyWritten);
    kani::cover!(state == State::Off && event == Event::Begin(Operation::Suppress));
    kani::cover!(state == State::BusySuppress && event == Event::NoReplyWritten);
    kani::cover!(state == State::BusySkip && event == Event::Failed);
    kani::cover!(state == State::Off && event == Event::Begin(Operation::Skip));
}

#[path = "../../../crates/redis-transport/src/mode_contract.rs"]
mod asking_mode_contract;

use asking_mode_contract::{AskingEvent, AskingPhase, advance_asking, asking_target_is_single};

#[kani::proof]
fn asking_requires_exactly_one_target_command() {
    let commands: usize = kani::any();
    let valid = asking_target_is_single(commands);
    let started = advance_asking(
        AskingPhase::ReadyForTarget,
        AskingEvent::StartTarget { commands },
    );

    assert_eq!(valid, commands == 1);
    assert_eq!(started, valid.then_some(AskingPhase::TargetInFlight));
    kani::cover!(commands == 0);
    kani::cover!(commands == 1);
    kani::cover!(commands > 1);
}

#[kani::proof]
fn asking_target_requires_the_ack_and_cannot_be_started_twice() {
    assert_eq!(
        advance_asking(AskingPhase::Ready, AskingEvent::StartTarget { commands: 1 }),
        None
    );
    assert_eq!(
        advance_asking(
            AskingPhase::WaitingForReply,
            AskingEvent::StartTarget { commands: 1 }
        ),
        None
    );
    assert_eq!(
        advance_asking(
            AskingPhase::TargetInFlight,
            AskingEvent::StartTarget { commands: 1 }
        ),
        None
    );
    assert_eq!(
        advance_asking(
            AskingPhase::Complete,
            AskingEvent::StartTarget { commands: 1 }
        ),
        None
    );
    assert_eq!(
        advance_asking(
            AskingPhase::Retired,
            AskingEvent::StartTarget { commands: 1 }
        ),
        None
    );

    let waiting = advance_asking(AskingPhase::Ready, AskingEvent::SentAsking);
    let following = advance_asking(AskingPhase::WaitingForReply, AskingEvent::AskingAccepted);
    let in_flight = advance_asking(
        AskingPhase::ReadyForTarget,
        AskingEvent::StartTarget { commands: 1 },
    );
    assert_eq!(waiting, Some(AskingPhase::WaitingForReply));
    assert_eq!(following, Some(AskingPhase::ReadyForTarget));
    assert_eq!(in_flight, Some(AskingPhase::TargetInFlight));
    assert_eq!(
        advance_asking(AskingPhase::TargetInFlight, AskingEvent::TargetAnswered),
        Some(AskingPhase::Complete)
    );
    assert_eq!(
        advance_asking(AskingPhase::TargetInFlight, AskingEvent::Abort),
        Some(AskingPhase::Retired)
    );
    kani::cover!(waiting == Some(AskingPhase::WaitingForReply));
    kani::cover!(following == Some(AskingPhase::ReadyForTarget));
    kani::cover!(in_flight == Some(AskingPhase::TargetInFlight));
}

#[path = "../../../crates/redis-transport/src/replication/limits.rs"]
mod replication_limits;

#[kani::proof]
fn snapshot_progress_is_bounded_and_overflow_safe() {
    let seen: u64 = kani::any();
    let additional: u64 = kani::any();
    let maximum: u64 = kani::any();
    let result = replication_limits::snapshot_progress(seen, additional, maximum);

    match result {
        Some(total) => {
            assert!(total <= maximum);
            assert!(total >= seen);
            assert_eq!(total - seen, additional);
            kani::cover!(total == maximum);
            kani::cover!(total < maximum);
        }
        None => {
            match seen.checked_add(additional) {
                Some(total) => assert!(total > maximum),
                None => (),
            }
            kani::cover!(true);
        }
    }
}

#[kani::proof]
fn fixed_snapshot_pull_never_exceeds_either_bound() {
    let remaining: u64 = kani::any();
    let requested: usize = kani::any();
    let amount = replication_limits::fixed_chunk_len(remaining, requested);

    assert!(amount <= requested);
    assert!((amount as u64) <= remaining);
    kani::cover!(amount == 0);
    kani::cover!(amount > 0);
}
