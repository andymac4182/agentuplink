use super::*;
use crate::frame::Frame;

const EPOCH: u64 = 0x0102_0304_0506_0708;
const GENERATION: u64 = 0x1112_1314_1516_1718;
const MIB: u64 = 1024 * 1024;
const GOLDEN_BLOCK_START: [u8; 8] = [0x2f, 0xcd, 0xe7, 0x88, 0x6f, 0x5a, 0x10, 0x57];

fn message(kind: WarmKind, total: u64, length: usize) -> Vec<u8> {
    let mut bytes = WarmHeader {
        kind,
        epoch: EPOCH,
        generation: GENERATION,
        total,
    }
    .encode()
    .to_vec();
    bytes.resize(length, 0xa5);
    bytes
}

fn fill(total: u64, length: usize) -> Vec<u8> {
    message(WarmKind::Fill, total, length)
}

fn ack(total: u64) -> Vec<u8> {
    message(WarmKind::Ack, total, WARM_HEADER_LEN)
}

fn done(total: u64) -> Vec<u8> {
    message(WarmKind::Done, total, WARM_HEADER_LEN)
}

fn receiver() -> WarmReceiver {
    WarmReceiver::new(EPOCH, GENERATION)
}

fn sender() -> WarmSender {
    WarmSender::new(EPOCH, GENERATION)
}

fn progress(filling: bool, ack_due: u64, peer_acked: u64, peer_done: bool) -> WarmProgress {
    WarmProgress {
        filling,
        ack_due,
        peer_acked,
        peer_done,
    }
}

// ---- codec ----

#[test]
fn golden_bytes_of_each_kind() {
    let tail = [
        1, 2, 3, 4, 5, 6, 7, 8, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0, 0, 0, 0, 0, 0,
        0x30, 0,
    ];
    for (kind, code) in [(WarmKind::Fill, 1), (WarmKind::Ack, 2), (WarmKind::Done, 3)] {
        let mut expected = vec![b'A', b'T', b'W', b'F', 1, code, 0, 0];
        expected.extend_from_slice(&tail);
        let header = WarmHeader {
            kind,
            epoch: EPOCH,
            generation: GENERATION,
            total: 0x3000,
        };
        assert_eq!(header.encode().as_slice(), expected);
        if kind == WarmKind::Fill {
            expected.push(0);
        }
        assert_eq!(WarmHeader::decode(&expected), Ok(header));
    }
}

#[test]
fn golden_first_messages_of_a_sender() {
    let mut sender = sender();
    sender.start(0);
    let first = sender.next_message(0).expect("the first round");
    assert_eq!(first.len() as u64, WARM_FIRST_ROUND);
    assert_eq!(
        first[..WARM_HEADER_LEN],
        fill(WARM_FIRST_ROUND, WARM_HEADER_LEN)
    );
    // The start of the block is part of no contract, but must not change by
    // accident between builds of one version.
    assert_eq!(first[WARM_HEADER_LEN..40], filler_block()[..8]);
    assert_eq!(filler_block().len(), BLOCK_LEN);
    assert_eq!(filler_block()[..8], GOLDEN_BLOCK_START);

    sender
        .observe(progress(false, 0, WARM_FIRST_ROUND, false), 10)
        .expect("the round's ACK");
    assert_eq!(sender.next_message(10), Some(done(WARM_FIRST_ROUND)));
}

#[test]
fn header_decode_refuses_each_bad_field() {
    let cases: [(&str, Vec<u8>, WarmError); 13] = [
        ("empty", Vec::new(), WarmError::Magic),
        ("short magic", b"ATW".to_vec(), WarmError::Magic),
        ("frame magic", b"ATUN".to_vec(), WarmError::Magic),
        ("magic only", b"ATWF".to_vec(), WarmError::Length(4)),
        ("cut header", ack(1)[..31].to_vec(), WarmError::Length(31)),
        ("version", patched(ack(1), 4, 2), WarmError::Version(2)),
        ("kind 0", patched(ack(1), 5, 0), WarmError::Kind(0)),
        ("kind 4", patched(ack(1), 5, 4), WarmError::Kind(4)),
        ("reserved", patched(ack(1), 7, 1), WarmError::Reserved),
        ("empty fill", fill(1, 32), WarmError::Length(32)),
        (
            "long fill",
            fill(1, MAX_WARM_FILL_LEN + 1),
            WarmError::Length(MAX_WARM_FILL_LEN + 1),
        ),
        (
            "long ack",
            message(WarmKind::Ack, 1, 33),
            WarmError::Length(33),
        ),
        (
            "long done",
            message(WarmKind::Done, 1, 33),
            WarmError::Length(33),
        ),
    ];
    for (name, bytes, error) in cases {
        assert_eq!(WarmHeader::decode(&bytes), Err(error), "{name}");
    }
    for length in [MIN_WARM_FILL_LEN, MAX_WARM_FILL_LEN] {
        assert!(WarmHeader::decode(&fill(1, length)).is_ok(), "{length}");
    }
}

fn patched(mut bytes: Vec<u8>, at: usize, value: u8) -> Vec<u8> {
    bytes[at] = value;
    bytes
}

/// A side that did not negotiate filler, and any violation, must end at the
/// normal decoder's refusal.
#[test]
fn the_frame_decoder_refuses_every_filler_message() {
    for bytes in [fill(4096, 4096), fill(1, 33), ack(1), done(1)] {
        assert!(Frame::decode(&bytes).is_err());
    }
}

#[test]
fn filler_bodies_stay_in_the_block_and_differ() {
    for sent in [0, 1, 12_288, 49_151, 49_152, 49_153, u64::MAX] {
        assert_eq!(fill_body(sent, MAX_WARM_FILL_LEN).len(), MAX_WARM_FILL_LEN);
    }
    assert_ne!(fill_body(0, 64), fill_body(12_288, 64));
    // Every byte value appears about equally often.
    let mut counts = [0_u32; 256];
    for byte in filler_block() {
        counts[usize::from(*byte)] += 1;
    }
    assert!(counts.iter().all(|count| (150..=370).contains(count)));
}

// ---- receiver ----

#[test]
fn receiver_leaves_other_messages_alone() {
    let mut receiver = receiver();
    let frame = Frame::ack(EPOCH, GENERATION, 1, 1).encode().expect("frame");
    for bytes in [frame.as_slice(), b"", b"ATW", b"hello"] {
        assert_eq!(receiver.receive(bytes), Ok(WarmRead::NotWarm));
    }
    assert_eq!(receiver.progress(), WarmProgress::default());
}

#[test]
fn receiver_reports_the_first_fill_each_round_end_acks_and_done() {
    let mut receiver = receiver();
    let steps = [
        (
            fill(12_288, 4_096),
            WarmRead::Progress(progress(true, 0, 0, false)),
        ),
        (fill(12_288, 4_096), WarmRead::Dropped),
        (
            fill(12_288, 4_096),
            WarmRead::Progress(progress(true, 12_288, 0, false)),
        ),
        (fill(28_672, 8_192), WarmRead::Dropped),
        (
            ack(12_288),
            WarmRead::Progress(progress(true, 12_288, 12_288, false)),
        ),
        (
            fill(28_672, 8_192),
            WarmRead::Progress(progress(true, 28_672, 12_288, false)),
        ),
        (
            done(28_672),
            WarmRead::Progress(progress(true, 28_672, 12_288, true)),
        ),
        // Our own ramp may still be running after the peer's DONE.
        (
            ack(36_864),
            WarmRead::Progress(progress(true, 28_672, 36_864, true)),
        ),
    ];
    for (index, (bytes, expected)) in steps.into_iter().enumerate() {
        assert_eq!(receiver.receive(&bytes), Ok(expected), "step {index}");
    }
    assert_eq!(receiver.received_bytes(), 28_672);
}

/// A name, what arrived before, the bad message, and the refusal.
type Violation = (&'static str, Vec<Vec<u8>>, Vec<u8>, WarmError);

#[test]
fn receiver_refuses_every_violation_and_does_not_change() {
    let other_epoch = patched(fill(4096, 4096), 8, 9);
    let other_generation = patched(fill(4096, 4096), 16, 9);
    let cases: Vec<Violation> = vec![
        ("epoch", vec![], other_epoch, WarmError::Carrier),
        ("generation", vec![], other_generation, WarmError::Carrier),
        (
            "ack for another carrier",
            vec![],
            patched(ack(1), 8, 9),
            WarmError::Carrier,
        ),
        (
            "bad header",
            vec![],
            patched(ack(1), 4, 9),
            WarmError::Version(9),
        ),
        ("empty round", vec![], fill(0, 33), WarmError::RoundSize(0)),
        (
            "small round",
            vec![],
            fill(MIN_WARM_ROUND - 1, 33),
            WarmError::RoundSize(MIN_WARM_ROUND - 1),
        ),
        (
            "large round",
            vec![],
            fill(MAX_WARM_ROUND + 1, 33),
            WarmError::RoundSize(MAX_WARM_ROUND + 1),
        ),
        (
            "total goes back",
            vec![fill(8192, 8192)],
            fill(4096, 33),
            WarmError::RoundTotal,
        ),
        (
            "total changes in a round",
            vec![fill(8192, 4096)],
            fill(8193, 33),
            WarmError::RoundTotal,
        ),
        (
            "first message past its round",
            vec![],
            fill(4096, 4097),
            WarmError::RoundOverrun,
        ),
        (
            "later message past its round",
            vec![fill(8192, 8000)],
            fill(8192, 193),
            WarmError::RoundOverrun,
        ),
        (
            "fill after done",
            vec![fill(4096, 4096), done(4096)],
            fill(8192, 4096),
            WarmError::AfterDone,
        ),
        (
            "done twice",
            vec![fill(4096, 4096), done(4096)],
            done(4096),
            WarmError::AfterDone,
        ),
        ("done first", vec![], done(0), WarmError::DoneTotal),
        (
            "done in a round",
            vec![fill(8192, 4096)],
            done(4096),
            WarmError::DoneTotal,
        ),
        (
            "done with another total",
            vec![fill(8192, 8192)],
            done(8191),
            WarmError::DoneTotal,
        ),
        (
            "ack of nothing",
            vec![],
            ack(0),
            WarmError::UnexpectedAck(0),
        ),
        (
            "ack twice",
            vec![ack(12_288)],
            ack(12_288),
            WarmError::UnexpectedAck(12_288),
        ),
        (
            "ack of less than a round",
            vec![ack(12_288)],
            ack(24_575),
            WarmError::UnexpectedAck(24_575),
        ),
        (
            "ack past the attempt limit",
            vec![],
            ack(MAX_WARM_ATTEMPT_BYTES + 1),
            WarmError::UnexpectedAck(MAX_WARM_ATTEMPT_BYTES + 1),
        ),
        (
            "ack goes back",
            vec![ack(12_288)],
            ack(12_287),
            WarmError::UnexpectedAck(12_287),
        ),
    ];
    for (name, before, bad, error) in cases {
        let mut receiver = receiver();
        for bytes in before {
            receiver.receive(&bytes).expect(name);
        }
        let (bytes, progress) = (receiver.received_bytes(), receiver.progress());
        assert_eq!(receiver.receive(&bad), Err(error), "{name}");
        assert_eq!(receiver.received_bytes(), bytes, "{name}");
        assert_eq!(receiver.progress(), progress, "{name}");
        assert!(Frame::decode(&bad).is_err(), "{name}");
    }
}

#[test]
fn receiver_accepts_the_attempt_limit_and_no_more() {
    let mut receiver = receiver();
    for round in 1..=4 {
        let total = round * MAX_WARM_ROUND;
        for _ in 0..MAX_WARM_ROUND / MAX_WARM_FILL_LEN as u64 {
            receiver
                .receive(&fill(total, MAX_WARM_FILL_LEN))
                .expect("within the limit");
        }
    }
    assert_eq!(receiver.received_bytes(), MAX_WARM_ATTEMPT_BYTES);
    let over = MAX_WARM_ATTEMPT_BYTES + MIN_WARM_ROUND;
    assert_eq!(
        receiver.receive(&fill(over, 4096)),
        Err(WarmError::AttemptBytes(over))
    );
}

// ---- sender state machine ----

const RATE: u64 = 67_000_000;

fn tally(sent: u64, rounds: u32, largest_round: u64, rtt_ms: Option<u64>) -> Tally {
    Tally {
        sent,
        rounds,
        largest_round,
        rtt_ms,
    }
}

/// A round of `size` that is all sent, after `before` earlier bytes.
fn waiting(rate: u64, before: u64, size: u64, rounds: u32, rtt_ms: Option<u64>) -> State {
    State::Ramping {
        rate,
        tally: tally(before + size, rounds, size / 2, rtt_ms),
        round: Round {
            size,
            end: before + size,
            left: 0,
            sent_ms: 1_000,
            written: true,
            after_slow: false,
        },
    }
}

fn after_slow(mut state: State) -> State {
    if let State::Ramping { round, .. } = &mut state {
        round.after_slow = true;
    }
    state
}

fn finished(done_sent: bool) -> State {
    State::Finished {
        reason: WarmFinish::Peak,
        tally: tally(12_288, 1, 12_288, Some(5)),
        done_sent,
    }
}

fn stopped(ack_expected: Option<u64>) -> State {
    State::Stopped {
        tally: tally(12_288, 0, 0, None),
        finish: None,
        ack_expected,
    }
}

#[test]
fn transition_table_for_every_state_and_event() {
    let fresh = State::Ramping {
        rate: RATE,
        tally: Tally::default(),
        round: Round::new(0, 12_288),
    };
    let part = State::Ramping {
        rate: RATE,
        tally: tally(288, 0, 0, None),
        round: Round {
            size: 12_288,
            end: 12_288,
            left: 12_000,
            sent_ms: 7,
            written: false,
            after_slow: false,
        },
    };
    let handed_out = |sent_ms, written| State::Ramping {
        rate: RATE,
        tally: tally(12_288, 0, 0, None),
        round: Round {
            size: 12_288,
            end: 12_288,
            left: 0,
            sent_ms,
            written,
            after_slow: false,
        },
    };
    let sent = handed_out(7, true);
    let second = State::Ramping {
        rate: RATE,
        tally: tally(12_288, 1, 12_288, Some(200)),
        round: Round::new(12_288, 24_576),
    };
    let start = Event::Start { rate: RATE };
    let write = |bytes| Event::FillSent { bytes };
    let acked = |total| Event::Acked { total };
    let no_write = Err(WarmError::UnexpectedWrite);
    let no_ack = Err(WarmError::UnexpectedAck(12_288));
    let stopped_finish = State::Stopped {
        tally: tally(12_288, 1, 12_288, Some(5)),
        finish: Some(WarmFinish::Peak),
        ack_expected: None,
    };
    let stopped_part = State::Stopped {
        tally: tally(288, 0, 0, None),
        finish: None,
        ack_expected: None,
    };
    let stopped_idle = State::Stopped {
        tally: Tally::default(),
        finish: None,
        ack_expected: None,
    };
    let cases = [
        (State::Idle, start, 7, Ok(fresh)),
        (State::Idle, write(1), 7, no_write),
        (State::Idle, acked(12_288), 7, no_ack),
        (State::Idle, Event::DoneSent, 7, no_write),
        (State::Idle, Event::Stop, 7, Ok(stopped_idle)),
        (fresh, start, 7, Ok(fresh)),
        (fresh, write(288), 7, Ok(part)),
        (fresh, write(0), 7, no_write),
        (fresh, write(12_289), 7, no_write),
        (fresh, acked(12_288), 7, no_ack),
        (fresh, Event::DoneSent, 7, no_write),
        (fresh, Event::Stop, 7, Ok(stopped_idle)),
        // The round's clock starts when its last message is written, and
        // nothing written later moves it.
        (part, Event::Written, 9, Ok(part)),
        (part, write(12_000), 5, Ok(handed_out(5, false))),
        (handed_out(5, false), Event::Written, 7, Ok(sent)),
        (sent, Event::Written, 99, Ok(sent)),
        (handed_out(7, false), acked(12_288), 207, Ok(second)),
        (State::Idle, Event::Written, 7, Ok(State::Idle)),
        (fresh, Event::Written, 7, Ok(fresh)),
        (finished(false), Event::Written, 7, Ok(finished(false))),
        (stopped(None), Event::Written, 7, Ok(stopped(None))),
        (part, acked(12_288), 50, no_ack),
        (part, Event::Stop, 50, Ok(stopped_part)),
        (sent, start, 207, Ok(sent)),
        (sent, write(1), 207, no_write),
        (sent, acked(12_288), 207, Ok(second)),
        (
            sent,
            acked(12_287),
            207,
            Err(WarmError::UnexpectedAck(12_287)),
        ),
        (sent, Event::DoneSent, 207, no_write),
        (sent, Event::Stop, 207, Ok(stopped(Some(12_288)))),
        (finished(false), start, 9, Ok(finished(false))),
        (finished(false), write(1), 9, no_write),
        (finished(false), acked(12_288), 9, no_ack),
        (finished(false), Event::DoneSent, 9, Ok(finished(true))),
        (finished(false), Event::Stop, 9, Ok(stopped_finish)),
        (finished(true), Event::DoneSent, 9, no_write),
        (finished(true), Event::Stop, 9, Ok(stopped_finish)),
        (stopped(None), start, 9, Ok(stopped(None))),
        (stopped(None), write(1), 9, no_write),
        (stopped(None), acked(12_288), 9, no_ack),
        (stopped(None), Event::DoneSent, 9, no_write),
        (stopped(None), Event::Stop, 9, Ok(stopped(None))),
        (stopped(Some(12_288)), acked(12_288), 9, Ok(stopped(None))),
        (
            stopped(Some(12_288)),
            acked(1),
            9,
            Err(WarmError::UnexpectedAck(1)),
        ),
    ];
    for (index, (state, event, now_ms, expected)) in cases.into_iter().enumerate() {
        assert_eq!(
            state.transition(event, now_ms),
            expected,
            "case {index}: {state:?} {event:?}"
        );
    }
}

/// What an acknowledged round leads to: a next round size, or a reason.
#[test]
fn decision_table_after_an_acknowledged_round() {
    let cases: Vec<(&str, State, u64, Result<u64, WarmFinish>)> = vec![
        // At 200 ms and 67 MB/s the wanted window is 16.75 MB.
        (
            "doubles",
            waiting(RATE, 0, 12_288, 0, None),
            200,
            Ok(24_576),
        ),
        (
            "last round is the peak",
            waiting(RATE, 3_133_440, 3_145_728, 8, Some(200)),
            200,
            Ok(4_187_500),
        ),
        (
            "peak acknowledged",
            waiting(RATE, 6_279_168, 4_187_500, 9, Some(200)),
            200,
            Err(WarmFinish::Peak),
        ),
        (
            "the peak is at most 4 MiB",
            waiting(u64::MAX, 3_133_440, 3_145_728, 8, Some(200)),
            200,
            Ok(MAX_WARM_ROUND),
        ),
        (
            "a quiet direction sends one round",
            waiting(0, 0, 12_288, 0, None),
            200,
            Err(WarmFinish::Peak),
        ),
        (
            "no measurable round trip",
            waiting(u64::MAX, 0, 12_288, 0, None),
            0,
            Err(WarmFinish::Peak),
        ),
        // 1.5 x 200 + 20 = 320.
        (
            "just in time",
            waiting(RATE, 12_288, 24_576, 1, Some(200)),
            320,
            Ok(49_152),
        ),
        (
            "too slow, so the same size again",
            waiting(RATE, 12_288, 24_576, 1, Some(200)),
            321,
            Ok(24_576),
        ),
        (
            "too slow twice",
            after_slow(waiting(RATE, 36_864, 24_576, 2, Some(200))),
            321,
            Err(WarmFinish::SlowRound),
        ),
        (
            "in time the second time",
            after_slow(waiting(RATE, 36_864, 24_576, 2, Some(200))),
            320,
            Ok(49_152),
        ),
        // At 50 ms, 200 ms is four doublings: 224 KiB is the limit.
        (
            "ramp of 200 ms",
            waiting(229_376 * 16, 0, 12_288, 0, None),
            50,
            Ok(24_576),
        ),
        (
            "ramp under 200 ms",
            waiting(229_376 * 16 - 16, 0, 12_288, 0, None),
            50,
            Err(WarmFinish::ShortRamp),
        ),
        (
            "ramp length is checked after the first round only",
            waiting(229_376 * 16 - 16, 12_288, 24_576, 1, Some(50)),
            50,
            Ok(49_152),
        ),
        (
            "attempt limit reached exactly",
            waiting(RATE, 16 * MIB - 3 * MIB, MIB, 9, Some(200)),
            200,
            Ok(2 * MIB),
        ),
        (
            "attempt limit passed",
            waiting(RATE, 16 * MIB - 3 * MIB + 1, MIB, 9, Some(200)),
            200,
            Err(WarmFinish::ByteLimit),
        ),
    ];
    for (name, state, elapsed, expected) in cases {
        let State::Ramping { round, .. } = state else {
            unreachable!("every case is a ramp");
        };
        let after = state
            .transition(Event::Acked { total: round.end }, 1_000 + elapsed)
            .expect(name);
        let actual = match after {
            State::Ramping { round, .. } => {
                assert_eq!(round.after_slow, elapsed > 320, "{name}");
                Ok(round.size)
            }
            State::Finished {
                reason, done_sent, ..
            } => {
                assert!(!done_sent, "{name}");
                Err(reason)
            }
            State::Idle | State::Stopped { .. } => unreachable!("{name}"),
        };
        assert_eq!(actual, expected, "{name}");
    }
}

#[test]
fn a_faster_round_lowers_the_round_trip_and_the_peak() {
    let state = waiting(RATE, 6_135_808, 3 * MIB, 8, Some(200));
    let end = 6_135_808 + 3 * MIB;
    let after = state
        .transition(Event::Acked { total: end }, 1_100)
        .expect("ACK");
    // At 100 ms the peak is 2 MB, which 3 MiB already passed.
    assert!(matches!(
        after,
        State::Finished {
            reason: WarmFinish::Peak,
            tally: Tally {
                rtt_ms: Some(100),
                ..
            },
            ..
        }
    ));
}

#[test]
fn a_round_is_always_cut_into_valid_messages() {
    for size in (12_288..60_000).chain([MAX_WARM_ROUND - 1, MAX_WARM_ROUND]) {
        let mut left = size;
        while left > 0 {
            let length = fill_length(left);
            assert!(
                (MIN_WARM_FILL_LEN as u64..=MAX_WARM_FILL_LEN as u64).contains(&length),
                "{length} of {left} in {size}"
            );
            left -= length;
        }
    }
}

// ---- sender and receiver together ----

/// Write everything one side has into the other side's receiver.
fn pump(from: &mut WarmSender, to: &mut WarmReceiver, now_ms: u64) -> usize {
    let mut count = 0;
    while from.wants_write() {
        let bytes = from.next_message(now_ms).expect("wants_write was true");
        from.written(now_ms);
        assert!(!matches!(
            to.receive(&bytes).expect("a valid message"),
            WarmRead::NotWarm
        ));
        count += 1;
    }
    assert_eq!(from.next_message(now_ms), None);
    count
}

#[test]
fn both_directions_ramp_over_a_200_ms_path_and_both_sides_hear_done() {
    let (mut exit, mut exit_reads) = (sender(), receiver());
    let mut relay = WarmSender::starting_on_peer_fill(EPOCH, GENERATION, RATE);
    let mut relay_reads = receiver();

    assert!(!relay.wants_write(), "the relay waits for the exit");
    exit.start(RATE);
    exit.start(1);
    let mut now = 0;
    let (mut exit_done_at, mut relay_done_at) = (None, None);
    while exit_done_at.is_none() || relay_done_at.is_none() {
        assert!(now < 5_000, "the ramps never finished");
        pump(&mut exit, &mut relay_reads, now);
        pump(&mut relay, &mut exit_reads, now);
        now += 100;
        exit.observe(exit_reads.progress(), now).expect("valid");
        relay.observe(relay_reads.progress(), now).expect("valid");
        if exit.take_both_done() {
            exit_done_at = Some(now);
        }
        if relay.take_both_done() {
            relay_done_at = Some(now);
        }
        assert!(!exit.take_both_done() && !relay.take_both_done());
    }
    for (side, reads) in [(&exit, &relay_reads), (&relay, &exit_reads)] {
        let stats = side.stats();
        assert_eq!(stats.finish, Some(WarmFinish::Peak));
        assert_eq!(stats.rounds, 10);
        assert_eq!(stats.largest_round, 4_187_500);
        assert_eq!(stats.rtt_ms, Some(200));
        assert_eq!(stats.sent_bytes, 6_279_168 + 4_187_500);
        assert_eq!(reads.received_bytes(), stats.sent_bytes);
        assert!(!side.wants_write());
    }
}

#[test]
fn an_ack_goes_out_before_filler_and_only_once() {
    let mut sender = sender();
    sender.start(RATE);
    let due = progress(true, 4_096, 0, false);
    sender.observe(due, 0).expect("valid");
    assert_eq!(sender.next_message(0), Some(ack(4_096)));
    sender.observe(due, 0).expect("a repeat is harmless");
    let next = sender.next_message(0).expect("filler");
    assert_eq!(
        WarmHeader::decode(&next).expect("valid").kind,
        WarmKind::Fill
    );
    assert!(!sender.wants_write(), "the round waits for its ACK");
}

#[test]
fn an_idle_sender_still_acknowledges() {
    let mut sender = sender();
    sender
        .observe(progress(true, 4_096, 0, false), 0)
        .expect("valid");
    assert_eq!(sender.next_message(0), Some(ack(4_096)));
    assert!(!sender.wants_write());
}

#[test]
fn stop_ends_all_messages_and_still_checks_a_late_ack() {
    // In the middle of a round: no ACK can be right.
    let mut middle = WarmSender {
        state: State::Ramping {
            rate: RATE,
            tally: tally(12_288, 1, 12_288, Some(200)),
            round: Round::new(12_288, 24_576),
        },
        ..sender()
    };
    middle.next_message(0).expect("one of two messages");
    middle.stop();
    middle
        .observe(progress(true, 4_096, 0, true), 1)
        .expect("valid");
    assert!(!middle.wants_write());
    assert_eq!(middle.next_message(1), None);
    assert!(!middle.take_both_done());
    assert!(middle.stats().stopped);
    assert_eq!(
        middle.observe(progress(true, 4_096, 36_864, true), 2),
        Err(WarmError::UnexpectedAck(36_864))
    );

    // After a whole round: its ACK is fine, a second one is not.
    let mut whole = sender();
    whole.start(RATE);
    whole.next_message(0).expect("the first round");
    whole.stop();
    whole.stop();
    whole
        .observe(progress(false, 0, 12_288, false), 1)
        .expect("the late ACK");
    assert!(!whole.wants_write());
    assert_eq!(
        whole.observe(progress(false, 0, 36_864, false), 2),
        Err(WarmError::UnexpectedAck(36_864))
    );
}

#[test]
fn a_stopped_sender_does_not_start() {
    let mut exit = sender();
    exit.stop();
    exit.start(RATE);
    assert!(!exit.wants_write());

    let mut relay = WarmSender::starting_on_peer_fill(EPOCH, GENERATION, RATE);
    relay.stop();
    relay
        .observe(progress(true, 4_096, 0, false), 0)
        .expect("valid");
    assert!(!relay.wants_write());
}

#[test]
fn a_finish_reason_survives_the_stop() {
    let mut sender = sender();
    sender.start(0);
    sender.next_message(0).expect("the first round");
    sender
        .observe(progress(false, 0, 12_288, false), 30)
        .expect("ACK");
    assert!(!sender.take_both_done(), "the peer is not done");
    sender.stop();
    assert!(!sender.wants_write(), "DONE is dropped too");
    let stats = sender.stats();
    assert_eq!(stats.finish, Some(WarmFinish::Peak));
    assert!(stats.stopped);
}

#[test]
fn an_ack_before_any_filler_is_refused() {
    assert_eq!(
        sender().observe(progress(false, 0, 1, false), 0),
        Err(WarmError::UnexpectedAck(1))
    );
}

// ---- a send buffer that is smaller than a round ----

const ONE_WAY_US: u64 = 100_000;

/// One direction of a path. The sender's socket holds what the peer has not
/// acknowledged yet, and has room only while that is under `buffer`. Like
/// Linux, the buffer grows to twice the window once it has been full.
struct Path {
    buffer: u64,
    held: std::collections::VecDeque<(u64, u64)>,
    acknowledged: u64,
    was_full: bool,
    line_free_us: u64,
    travelling: std::collections::VecDeque<(u64, Vec<u8>)>,
}

impl Path {
    fn new() -> Self {
        Self {
            buffer: 80 * 1024,
            held: Default::default(),
            acknowledged: 0,
            was_full: false,
            line_free_us: 0,
            travelling: Default::default(),
        }
    }

    fn write(&mut self, message: Vec<u8>, now_us: u64) -> Result<(), Vec<u8>> {
        while let Some((_, bytes)) = self.held.pop_front_if(|(at, _)| *at <= now_us) {
            self.acknowledged += bytes;
            if self.was_full {
                self.buffer = self.buffer.max(2 * (COLD_WINDOW + self.acknowledged));
            }
        }
        let length = message.len() as u64;
        if self.held.iter().map(|(_, bytes)| bytes).sum::<u64>() + length > self.buffer {
            self.was_full = true;
            return Err(message);
        }
        self.was_full = false;
        // About 160 MB/s, so a round takes some time to arrive.
        self.line_free_us = self.line_free_us.max(now_us) + length / 160;
        let arrives = self.line_free_us + ONE_WAY_US;
        self.held.push_back((arrives + ONE_WAY_US, length));
        self.travelling.push_back((arrives, message));
        Ok(())
    }

    fn arrived(&mut self, now_us: u64) -> Option<Vec<u8>> {
        let (_, message) = self.travelling.pop_front_if(|(at, _)| *at <= now_us)?;
        Some(message)
    }
}

/// Run both ramps to their end. Returns each side's counts, and how many
/// writes had to wait on each side.
fn ramp_with_small_buffers(rates: [u64; 2]) -> [(WarmStats, u32); 2] {
    let mut exit = sender();
    exit.start(rates[0]);
    let relay = WarmSender::starting_on_peer_fill(EPOCH, GENERATION, rates[1]);
    let mut sides = [exit, relay];
    let mut reads = [receiver(), receiver()];
    let mut paths = [Path::new(), Path::new()];
    let mut blocked: [Option<Vec<u8>>; 2] = [None, None];
    let mut waits = [0, 0];
    let mut now_us = 0;
    while sides.iter().any(|side| side.stats().finish.is_none()) {
        assert!(
            now_us < 4_000_000,
            "the ramps outlast the warm deadline: {:?}",
            sides.map(|side| side.stats())
        );
        let now_ms = now_us / 1_000;
        for (me, peer) in [(0, 1), (1, 0)] {
            // One message each way in a step, as the socket tasks do. Both
            // ends read while a write is waiting.
            if let Some(message) = paths[peer].arrived(now_us) {
                match reads[me].receive(&message).expect("valid") {
                    WarmRead::Progress(progress) => {
                        sides[me].observe(progress, now_ms).expect("valid");
                    }
                    WarmRead::Dropped => {}
                    WarmRead::NotWarm => panic!("only filler is sent"),
                }
            }
            let retry = blocked[me].take();
            let waited = retry.is_some();
            if let Some(message) = retry.or_else(|| sides[me].next_message(now_ms)) {
                match paths[me].write(message, now_us) {
                    Ok(()) => sides[me].written(now_ms),
                    Err(message) => {
                        waits[me] += u32::from(!waited);
                        blocked[me] = Some(message);
                    }
                }
            }
        }
        now_us += 20;
    }
    [(sides[0].stats(), waits[0]), (sides[1].stats(), waits[1])]
}

/// A round that does not fit in our send buffer is written over about two
/// round trips. That is not a slow path, and does not slow the ramp: it has
/// the ten rounds that it has with an endless buffer.
#[test]
fn waiting_for_our_own_send_buffer_is_not_a_slow_round() {
    let [(stats, waits), _] = ramp_with_small_buffers([RATE, 0]);
    assert!(waits > 0, "no write had to wait, so nothing was tested");
    assert_eq!(stats.finish, Some(WarmFinish::Peak));
    assert_eq!(stats.rounds, 10, "{stats:?}");
}

/// With filler both ways an ACK can wait behind the peer's own filler for
/// about a round trip. Neither ramp ends early for that.
#[test]
fn full_send_buffers_both_ways_do_not_cut_either_ramp_short() {
    let sides = ramp_with_small_buffers([RATE, RATE]);
    for (stats, _) in &sides {
        assert_eq!(stats.finish, Some(WarmFinish::Peak), "{sides:?}");
        assert!(stats.largest_round > 4_000_000, "{sides:?}");
    }
    assert!(
        sides.iter().any(|(stats, _)| stats.rounds > 10),
        "no ACK was late, so nothing was tested: {sides:?}"
    );
}
