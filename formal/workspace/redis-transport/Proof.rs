#[path = "../../../crates/redis-transport/src/request/arity.rs"]
mod arity;

#[path = "../../../crates/redis-transport/src/request/placement.rs"]
mod placement;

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

#[path = "../../../crates/redis-transport/src/tracking/state.rs"]
mod tracking_state;

#[path = "../../../crates/redis-transport/src/script_debug/state.rs"]
mod script_debug_state;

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
#[kani::unwind(2)]
fn pubsub_empty_family_consumes_exactly_one_null_acknowledgement() {
    use pubsub_state::Expected;

    let waiting: bool = kani::any();
    let null: bool = kani::any();
    let target = (!null).then(|| vec![b'x']);
    let mut expected = Expected::EmptyNull(waiting);
    let accepted = expected.accept(target);
    assert_eq!(accepted.is_some(), waiting && null);
    if accepted.is_some() {
        assert_eq!(accepted, Some((None, true)));
        assert_eq!(expected.acknowledgements(), 0);
        assert_eq!(expected.accept(None), None);
    }
    kani::cover!(waiting && null);
    kani::cover!(waiting && !null);
    kani::cover!(!waiting && null);
}

#[kani::proof]
fn pubsub_subscription_admission_checks_the_sum_across_all_families() {
    use pubsub_state::WireCounts;

    let counts = WireCounts {
        channels: kani::any(),
        patterns: kani::any(),
        shards: kani::any(),
    };
    let additions: usize = kani::any();
    let maximum: usize = kani::any();
    let total = counts.channels as u128
        + counts.patterns as u128
        + counts.shards as u128
        + additions as u128;
    assert_eq!(counts.admits(additions, maximum), total <= maximum as u128);
    kani::cover!(total == maximum as u128);
    kani::cover!(total < maximum as u128);
    kani::cover!(total > maximum as u128 && total <= usize::MAX as u128);
    kani::cover!(total > usize::MAX as u128);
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
    // Check both acknowledgement orders from the same production Begin.
    // A real connection consumes that state once. Branch on the reply bytes
    // instead of deep-cloning its nested vectors for a second transition.
    let out_of_order: bool = kani::any();
    let target = if out_of_order { b"two" } else { b"one" };
    let next = transition(
        started.unwrap(),
        Event::Acknowledged {
            family: PubSubMode::Patterns,
            action: Action::Subscribe,
            target: Some(target.to_vec()),
            count: 1,
        },
        4,
    );
    let pending = matches!(
        &next,
        Some(State::Selected { active, pending: Some(_) }) if active.counts().patterns == 1
    );
    if out_of_order {
        assert!(next.is_none());
    } else {
        assert!(pending);
    }
    kani::cover!(out_of_order && next.is_none());
    kani::cover!(!out_of_order && pending);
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

fn arbitrary_request_place() -> placement::Place {
    use placement::Place;

    match kani::any::<u8>() % 4 {
        0 => Place::Shared,
        1 => Place::Leased,
        2 => Place::Setup,
        _ => Place::Refused,
    }
}

#[kani::proof]
fn request_placement_composition_is_monotone_under_concatenation() {
    use placement::Place;

    let weaker = arbitrary_request_place();
    let stronger = arbitrary_request_place();
    let prefix = arbitrary_request_place();
    let suffix = arbitrary_request_place();
    kani::assume(weaker <= stronger);

    assert!(weaker.combine(suffix) <= stronger.combine(suffix));
    assert!(prefix.combine(weaker) <= prefix.combine(stronger));
    let rank = |place| match place {
        Place::Shared => 0,
        Place::Leased => 1,
        Place::Setup => 2,
        Place::Refused => 3,
    };
    assert_eq!(rank(weaker.combine(suffix)), rank(weaker).max(rank(suffix)));

    kani::cover!(weaker == Place::Shared && stronger == Place::Leased);
    kani::cover!(weaker == Place::Leased && stronger == Place::Setup);
    kani::cover!(stronger == Place::Refused && prefix == Place::Refused);
}

#[kani::proof]
#[kani::unwind(16)]
fn stream_reads_block_only_before_streams() {
    use placement::{Place, place_of};

    let group = kani::any::<bool>();
    let block_before_streams = kani::any::<bool>();
    let group_name = if kani::any::<bool>() {
        b"BLOCK".as_slice()
    } else {
        b"STREAMS".as_slice()
    };
    let consumer_name = if kani::any::<bool>() {
        b"BLOCK".as_slice()
    } else {
        b"STREAMS".as_slice()
    };
    let option = if block_before_streams {
        b"BLOCK".as_slice()
    } else {
        b"COUNT".as_slice()
    };
    let place = if group {
        place_of(
            [
                b"XREADGROUP".as_slice(),
                b"GROUP",
                group_name,
                consumer_name,
                option,
                b"0",
                b"STREAMS",
                b"BLOCK",
                b"0",
            ]
            .iter()
            .copied(),
        )
    } else {
        place_of(
            [
                b"XREAD".as_slice(),
                option,
                b"0",
                b"STREAMS",
                b"BLOCK",
                b"0",
            ]
            .iter()
            .copied(),
        )
    };
    let expected = if block_before_streams {
        Place::Leased
    } else {
        Place::Shared
    };
    assert_eq!(place, expected);

    kani::cover!(group && block_before_streams && place == Place::Leased);
    kani::cover!(group && !block_before_streams && place == Place::Shared);
    kani::cover!(!group && block_before_streams && place == Place::Leased);
    kani::cover!(!group && !block_before_streams && place == Place::Shared);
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
mod mode_contract;

#[kani::proof]
fn hello_accepts_only_current_or_explicit_resp2() {
    let bytes: [u8; 2] = kani::any();
    let length: usize = kani::any();
    kani::assume(length <= 3);
    let protocol = bytes.get(..length);
    let accepted = mode_contract::hello_keeps_resp2(protocol);
    assert_eq!(accepted, length == 3 || (length == 1 && bytes[0] == 50));
    kani::cover!(protocol.is_none() && accepted);
    kani::cover!(length == 1 && accepted);
    kani::cover!(length == 1 && bytes[0] == b'3' && !accepted);
    kani::cover!(length == 0 && !accepted);
    kani::cover!(length == 2 && !accepted);
}

use mode_contract::{
    AskingEvent, AskingPhase, ClientMode, ClientSetting, advance_asking, asking_target_is_single,
    client_command,
};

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

#[kani::proof]
fn client_setting_command_is_exactly_one_typed_pair() {
    use ClientMode::{Off, On};
    use ClientSetting::{CapaRedirect, ImportSource, NoEvict, NoTouch};

    let setting = match kani::any::<u8>() % 7 {
        0 => NoEvict(On),
        1 => NoEvict(Off),
        2 => NoTouch(On),
        3 => NoTouch(Off),
        4 => ImportSource(On),
        5 => ImportSource(Off),
        _ => CapaRedirect,
    };
    let [subcommand, argument] = client_command(setting);
    let pair = (subcommand.as_bytes(), argument.as_bytes());
    assert!(match setting {
        NoEvict(On) => matches!(pair, (b"NO-EVICT", b"ON")),
        NoEvict(Off) => matches!(pair, (b"NO-EVICT", b"OFF")),
        NoTouch(On) => matches!(pair, (b"NO-TOUCH", b"ON")),
        NoTouch(Off) => matches!(pair, (b"NO-TOUCH", b"OFF")),
        ImportSource(On) => matches!(pair, (b"IMPORT-SOURCE", b"ON")),
        ImportSource(Off) => matches!(pair, (b"IMPORT-SOURCE", b"OFF")),
        CapaRedirect => matches!(pair, (b"CAPA", b"redirect")),
    });
    kani::cover!(setting == NoEvict(On));
    kani::cover!(setting == NoEvict(Off));
    kani::cover!(setting == NoTouch(On));
    kani::cover!(setting == NoTouch(Off));
    kani::cover!(setting == ImportSource(On));
    kani::cover!(setting == ImportSource(Off));
    kani::cover!(setting == CapaRedirect);
}

#[path = "../../../crates/redis-transport/src/replication/ack.rs"]
mod ack;
fn arbitrary_tracking_state() -> tracking_state::State {
    use tracking_state::State;

    match kani::any::<u8>() % 3 {
        0 => State::Ready,
        1 => State::Busy,
        _ => State::Closed,
    }
}

fn arbitrary_tracking_event() -> tracking_state::Event {
    use tracking_state::Event;

    match kani::any::<u8>() % 3 {
        0 => Event::Begin,
        1 => Event::Complete,
        _ => Event::Failed,
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn tracking_state_allows_only_one_owned_operation_and_closes_on_failure() {
    use tracking_state::{Event, State, transition};

    let state = arbitrary_tracking_state();
    let event = arbitrary_tracking_event();
    let found = transition(state, event);
    let expected = match (state, event) {
        (_, Event::Failed) => Some(State::Closed),
        (State::Ready, Event::Begin) => Some(State::Busy),
        (State::Busy, Event::Complete) => Some(State::Ready),
        _ => None,
    };
    assert_eq!(found, expected);
    assert_eq!(transition(State::Busy, Event::Begin), None);
    assert_eq!(transition(State::Closed, Event::Begin), None);

    kani::cover!(state == State::Ready && event == Event::Begin);
    kani::cover!(state == State::Busy && event == Event::Complete);
    kani::cover!(event == Event::Failed);
    kani::cover!(state == State::Busy && event == Event::Begin);
    kani::cover!(state == State::Closed && event == Event::Begin);
}

#[kani::proof]
fn tracking_redirect_requires_a_positive_client_id() {
    let client_id: i64 = kani::any();
    assert_eq!(tracking_state::client_id_is_valid(client_id), client_id > 0);
    kani::cover!(client_id == 1 && tracking_state::client_id_is_valid(client_id));
    kani::cover!(client_id == 0 && !tracking_state::client_id_is_valid(client_id));
    kani::cover!(client_id == -1 && !tracking_state::client_id_is_valid(client_id));
}

#[kani::proof]
fn optin_caching_admits_exactly_one_ordinary_command() {
    let commands: usize = kani::any();
    let ordinary: bool = kani::any();
    let admitted = tracking_state::ordinary_request_allowed(commands, ordinary);
    assert_eq!(admitted, commands == 1 && ordinary);
    kani::cover!(commands == 0 && ordinary && !admitted);
    kani::cover!(commands == 1 && ordinary && admitted);
    kani::cover!(commands == 2 && ordinary && !admitted);
    kani::cover!(commands == 1 && !ordinary && !admitted);
}

#[kani::proof]
fn invalidation_key_batches_are_nonempty_and_bounded() {
    let count: usize = kani::any();
    let maximum: usize = kani::any();
    let admitted = tracking_state::invalidation_count_allowed(count, maximum);
    assert_eq!(admitted, count > 0 && count <= maximum);
    kani::cover!(count == 1 && maximum == 1 && admitted);
    kani::cover!(count == 2 && maximum == 1 && !admitted);
    kani::cover!(count == 0 && maximum == 1 && !admitted);
}

fn arbitrary_tracking_mode() -> tracking_state::Mode {
    use tracking_state::Mode;

    match kani::any::<u8>() % 4 {
        0 => Mode::Default,
        1 => Mode::OptIn,
        2 => Mode::OptOut,
        _ => Mode::Broadcast,
    }
}

fn arbitrary_cache_mark() -> tracking_state::CacheMark {
    use tracking_state::CacheMark;

    if kani::any() {
        CacheMark::Yes
    } else {
        CacheMark::No
    }
}

#[kani::proof]
fn tracking_modes_only_admit_their_matching_cache_mark() {
    use tracking_state::{CacheMark, Mode, cache_mark_allowed};

    let mode = arbitrary_tracking_mode();
    let mark = arbitrary_cache_mark();
    let admitted = cache_mark_allowed(mode, mark);
    let expected = matches!(
        (mode, mark),
        (Mode::OptIn, CacheMark::Yes) | (Mode::OptOut, CacheMark::No)
    );
    assert_eq!(admitted, expected);
    kani::cover!(mode == Mode::OptIn && mark == CacheMark::Yes && admitted);
    kani::cover!(mode == Mode::OptIn && mark == CacheMark::No && !admitted);
    kani::cover!(mode == Mode::OptOut && mark == CacheMark::No && admitted);
    kani::cover!(mode == Mode::Default && mark == CacheMark::Yes && !admitted);
    kani::cover!(mode == Mode::Broadcast && mark == CacheMark::No && !admitted);
}

fn tracking_decimal_digits(mut value: u128) -> u128 {
    let mut digits = 1;
    while value >= 10 {
        value /= 10;
        digits += 1;
    }
    digits
}

fn tracking_bulk_bytes(value_len: u128) -> u128 {
    value_len + tracking_decimal_digits(value_len) + 5
}

#[kani::proof]
#[kani::unwind(16)]
fn broadcast_prefix_preflight_is_exact_and_never_exceeds_limit() {
    use tracking_state::{Mode, tracking_command_bytes};

    let maximum = kani::any::<u16>() as usize;
    let client_id_len = kani::any::<u16>() as usize;
    let first_prefix_len = kani::any::<u16>() as usize;
    let second_prefix_len = kani::any::<u16>() as usize;
    let no_loop: bool = kani::any();
    let actual = tracking_command_bytes(
        maximum,
        client_id_len,
        Mode::Broadcast,
        no_loop,
        2,
        [first_prefix_len, second_prefix_len],
    );

    let argument_count = if no_loop { 11u128 } else { 10 };
    let expected = 1
        + tracking_decimal_digits(argument_count)
        + 2
        + tracking_bulk_bytes(6)
        + tracking_bulk_bytes(8)
        + tracking_bulk_bytes(2)
        + tracking_bulk_bytes(8)
        + tracking_bulk_bytes(client_id_len as u128)
        + tracking_bulk_bytes(5)
        + tracking_bulk_bytes(6)
        + tracking_bulk_bytes(first_prefix_len as u128)
        + tracking_bulk_bytes(6)
        + tracking_bulk_bytes(second_prefix_len as u128)
        + if no_loop { tracking_bulk_bytes(6) } else { 0 };
    assert_eq!(
        actual.map(|bytes| bytes as u128),
        (expected <= maximum as u128).then_some(expected)
    );
    if let Some(bytes) = actual {
        assert!(bytes <= maximum);
    }
    kani::cover!(expected == maximum as u128 && actual.is_some());
    kani::cover!(expected > maximum as u128 && actual.is_none());
    kani::cover!(first_prefix_len >= 10 && actual.is_some());
    kani::cover!(second_prefix_len == 0 && actual.is_some());
}

#[kani::proof]
fn broadcast_prefix_preflight_rejects_machine_width_overflow() {
    use tracking_state::{Mode, tracking_command_bytes};

    let actual = tracking_command_bytes(
        usize::MAX,
        usize::MAX,
        Mode::Broadcast,
        true,
        2,
        [usize::MAX, 0],
    );
    assert!(actual.is_none());
    kani::cover!(actual.is_none());
}

fn arbitrary_tracking_lifecycle() -> tracking_state::Lifecycle {
    use tracking_state::Lifecycle;

    match kani::any::<u8>() % 3 {
        0 => Lifecycle::Active,
        1 => Lifecycle::Disabled,
        _ => Lifecycle::Lost,
    }
}

fn arbitrary_tracking_lifecycle_event() -> tracking_state::LifecycleEvent {
    use tracking_state::LifecycleEvent;

    if kani::any() {
        LifecycleEvent::Disabled
    } else {
        LifecycleEvent::Lost
    }
}

#[kani::proof]
fn tracking_lifecycle_preserves_the_first_terminal_reason() {
    use tracking_state::{Lifecycle, LifecycleEvent, lifecycle_transition};

    let lifecycle = arbitrary_tracking_lifecycle();
    let event = arbitrary_tracking_lifecycle_event();
    let next = lifecycle_transition(lifecycle, event);
    let expected = match (lifecycle, event) {
        (Lifecycle::Active, LifecycleEvent::Disabled) => Lifecycle::Disabled,
        (Lifecycle::Active, LifecycleEvent::Lost) => Lifecycle::Lost,
        (terminal, _) => terminal,
    };
    assert_eq!(next, expected);
    kani::cover!(lifecycle == Lifecycle::Active && event == LifecycleEvent::Disabled);
    kani::cover!(lifecycle == Lifecycle::Active && event == LifecycleEvent::Lost);
    kani::cover!(lifecycle == Lifecycle::Disabled && event == LifecycleEvent::Lost);
    kani::cover!(lifecycle == Lifecycle::Lost && event == LifecycleEvent::Disabled);
}

#[kani::proof]
fn script_debug_modes_preserve_their_persistence_semantics() {
    use script_debug_state::{ScriptDebugMode as Mode, ScriptDebugPersistence as Persistence};

    let index: u8 = kani::any();
    kani::assume(index < 3);
    let mode = match index {
        0 => Mode::Yes,
        1 => Mode::Sync,
        _ => Mode::No,
    };
    let expected = match index {
        0 => Some(Persistence::ForkedRollback),
        1 => Some(Persistence::SynchronousRetained),
        _ => None,
    };
    assert_eq!(mode.persistence(), expected);
    kani::cover!(mode == Mode::Yes);
    kani::cover!(mode == Mode::Sync);
    kani::cover!(mode == Mode::No);
}

#[kani::proof]
fn script_debug_end_marker_requires_a_distinct_final_reply() {
    use script_debug_state::{Event, ScriptDebugMode as Mode, State, transition};

    let mode = if kani::any() { Mode::Yes } else { Mode::Sync };
    assert_eq!(transition(State::Disabled, Event::BeginEval), None);
    let enabled = transition(State::Disabled, Event::Set(mode)).unwrap();
    let enabled = transition(enabled, Event::SetAcknowledged).unwrap();
    let writing = transition(enabled, Event::BeginEval).unwrap();
    let output = transition(writing, Event::EvalWritten).unwrap();
    let reading = transition(output, Event::BeginRead).unwrap();
    let final_reply = transition(reading, Event::EndMarkerRead).unwrap();
    assert!(matches!(final_reply, State::AwaitingFinalReply(actual) if actual == mode));
    assert_eq!(transition(final_reply, Event::FinalReplyRead), None);
    let reading_final = transition(final_reply, Event::BeginFinalReply).unwrap();
    assert_eq!(
        transition(reading_final, Event::FinalReplyRead),
        Some(State::Complete(mode))
    );
    assert_eq!(
        transition(State::Complete(mode), Event::Set(Mode::No)),
        None
    );
    let rejected = State::Rejected(mode);
    let rejected_setting = transition(rejected, Event::Set(Mode::No)).unwrap();
    assert_eq!(
        transition(rejected_setting, Event::SetRejected),
        Some(rejected)
    );
    assert_eq!(transition(rejected, Event::BeginEval), None);
    kani::cover!(mode == Mode::Yes);
    kani::cover!(mode == Mode::Sync);
    kani::cover!(transition(State::Disabled, Event::BeginEval).is_none());
    kani::cover!(transition(final_reply, Event::FinalReplyRead).is_none());
}

#[kani::proof]
fn script_debug_command_returns_to_output_only_after_one_write() {
    use script_debug_state::{Event, ScriptDebugMode as Mode, State, transition};

    let mode = if kani::any() { Mode::Yes } else { Mode::Sync };
    let waiting = State::AwaitingCommand(mode);
    let writing = transition(waiting, Event::BeginCommand).unwrap();
    assert_eq!(
        transition(writing, Event::CommandWritten),
        Some(State::AwaitingOutput(mode))
    );
    assert_eq!(transition(writing, Event::CommandUnsent), Some(waiting));
    assert_eq!(transition(waiting, Event::EndMarkerRead), None);
    kani::cover!(mode == Mode::Yes);
    kani::cover!(mode == Mode::Sync);
    kani::cover!(matches!(writing, State::WritingCommand(_)));
}

#[kani::proof]
fn script_debug_uncertainty_keeps_mode_and_exchange_phase() {
    use script_debug_state::{
        Event, ScriptDebugMode as Mode, ScriptDebugPhase as Phase, State, transition,
    };

    let mode = if kani::any() { Mode::Yes } else { Mode::Sync };
    assert_eq!(
        transition(State::ReadingFinalReply(mode), Event::Failed),
        Some(State::Uncertain {
            mode,
            phase: Phase::FinalReply,
        })
    );
    assert_eq!(
        transition(State::AwaitingCommand(mode), Event::Abandoned),
        Some(State::Uncertain {
            mode,
            phase: Phase::Abandoned,
        })
    );
    kani::cover!(mode == Mode::Yes);
    kani::cover!(mode == Mode::Sync);
    kani::cover!(matches!(
        transition(State::AwaitingCommand(mode), Event::Abandoned),
        Some(State::Uncertain {
            phase: Phase::Abandoned,
            ..
        })
    ));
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

#[kani::proof]
fn replication_ack_offset_is_history_bounded_and_monotone() {
    let base: u64 = kani::any();
    let delivered: u64 = kani::any();
    let has_last: bool = kani::any();
    let last_value: u64 = kani::any();
    let last_sent = has_last.then_some(last_value);
    let candidate: u64 = kani::any();
    let allowed = ack::offset_allowed(base, delivered, last_sent, candidate);

    if allowed {
        assert!(candidate >= base);
        assert!(candidate <= ack::MAX_REPLICATION_OFFSET);
        let upper = base.checked_add(delivered).unwrap();
        assert!(upper <= ack::MAX_REPLICATION_OFFSET);
        assert!(candidate <= upper);
        if let Some(previous) = last_sent {
            assert!(candidate >= previous);
        }
    }

    kani::cover!(allowed && candidate == base);
    kani::cover!(allowed && base.checked_add(delivered) == Some(candidate));
    kani::cover!(allowed && candidate == ack::MAX_REPLICATION_OFFSET);
    kani::cover!(!allowed && candidate < base);
    kani::cover!(!allowed && candidate > ack::MAX_REPLICATION_OFFSET);
    kani::cover!(!allowed && last_sent.is_some_and(|previous| candidate < previous));
}

#[kani::proof]
fn replication_ack_delivery_never_crosses_signed_offset_limit() {
    let base: u64 = kani::any();
    let delivered: u64 = kani::any();
    let additional: u64 = kani::any();
    let result = ack::delivered_after(base, delivered, additional);

    match result {
        Some(next) => {
            assert_eq!(next, delivered.checked_add(additional).unwrap());
            let upper = base.checked_add(next).unwrap();
            assert!(upper <= ack::MAX_REPLICATION_OFFSET);
            kani::cover!(additional == 0);
            kani::cover!(additional > 0 && upper < ack::MAX_REPLICATION_OFFSET);
            kani::cover!(upper == ack::MAX_REPLICATION_OFFSET);
        }
        None => {
            kani::cover!(true);
        }
    }
}

#[kani::proof]
fn shutdown_connection_loss_never_confirms_an_abort() {
    use mode_contract::{
        Shutdown, ShutdownOutcome, ShutdownSave, ShutdownSignal, shutdown_outcome,
    };
    let abort: bool = kani::any();
    let command = if abort {
        Shutdown::Abort
    } else {
        let save = match kani::any::<u8>() % 3 {
            0 => ShutdownSave::ServerDefault,
            1 => ShutdownSave::Save,
            _ => ShutdownSave::NoSave,
        };
        Shutdown::Stop {
            save,
            now: kani::any(),
            force: kani::any(),
        }
    };
    let signal = match kani::any::<u8>() % 3 {
        0 => ShutdownSignal::ClosedAfterDispatch,
        1 => ShutdownSignal::Ok,
        _ => ShutdownSignal::Other,
    };
    let outcome = shutdown_outcome(command, signal);
    assert_eq!(
        outcome == Some(ShutdownOutcome::Aborted),
        abort && signal == ShutdownSignal::Ok
    );
    assert_eq!(
        outcome == Some(ShutdownOutcome::Unconfirmed),
        !abort && signal == ShutdownSignal::ClosedAfterDispatch
    );
    kani::cover!(outcome == Some(ShutdownOutcome::Aborted));
    kani::cover!(outcome == Some(ShutdownOutcome::Unconfirmed));
    kani::cover!(abort && signal == ShutdownSignal::ClosedAfterDispatch && outcome.is_none());
    kani::cover!(!abort && signal == ShutdownSignal::Ok && outcome.is_none());
    kani::cover!(signal == ShutdownSignal::Other && outcome.is_none());
}
