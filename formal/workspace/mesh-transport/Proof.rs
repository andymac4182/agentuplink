use std::time::Duration;

#[path = "../../../crates/mesh-transport/src/silence.rs"]
mod silence;

use silence::{Heard, PeerSilence, Unanswered};

#[kani::proof]
#[kani::unwind(8)]
fn initial_suspicion_waits_for_notice_and_round_trips() {
    let received: u64 = kani::any();
    let baseline_question: u64 = kani::any();
    let rtt_ms = u64::from(kani::any::<u16>());
    let rtt = Duration::from_millis(rtt_ms);
    let limits = PeerSilence::default();
    let mut detector = Unanswered::default();
    detector.look(received ^ 1, 0, rtt, &limits);
    assert_eq!(
        detector.look(received, baseline_question, rtt, &limits),
        Heard::Answering
    );
    let new_question = baseline_question ^ 1;
    let mut verdict = Heard::Answering;
    for step in 0..=5 {
        verdict = detector.look(received, new_question, rtt, &limits);
        let expected = if step * 250 >= 1_000.max(4 * rtt_ms) {
            Heard::Silent
        } else {
            Heard::Answering
        };
        assert_eq!(verdict, expected);
    }
    kani::cover!(rtt_ms == 1 && verdict == Heard::Silent);
    kani::cover!(rtt_ms == 1_000 && verdict == Heard::Answering);
}

#[kani::proof]
#[kani::unwind(8)]
fn closure_requires_an_unanswered_followup_and_progress_resets_the_clock() {
    let followup: bool = kani::any();
    let progress: bool = kani::any();
    let original_receive: u64 = kani::any();
    let idle_question: u64 = kani::any();
    let limits = PeerSilence {
        notice: Duration::from_millis(250),
        close: Duration::from_millis(500),
        connect: Duration::from_secs(1),
    };
    let rtt = Duration::from_millis(1);
    let mut detector = Unanswered::default();
    detector.look(original_receive ^ 1, 0, rtt, &limits);
    assert_eq!(
        detector.look(original_receive, idle_question, rtt, &limits),
        Heard::Answering
    );
    let mut verdict = Heard::Answering;
    for step in 0..=5 {
        let packet = if progress && step >= 4 {
            original_receive ^ 1
        } else {
            original_receive
        };
        let question = if followup && step >= 3 {
            idle_question ^ 2
        } else {
            idle_question ^ 1
        };
        verdict = detector.look(packet, question, rtt, &limits);
        let expected = if step == 0 || progress && step >= 4 {
            Heard::Answering
        } else if step == 5 && followup {
            Heard::Gone
        } else {
            Heard::Silent
        };
        assert_eq!(verdict, expected);
    }
    kani::cover!(!followup && !progress && verdict == Heard::Silent);
    kani::cover!(followup && !progress && verdict == Heard::Gone);
    kani::cover!(followup && progress && verdict == Heard::Answering);
}
