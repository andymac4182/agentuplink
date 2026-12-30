use std::time::Duration;

#[path = "../../../crates/mesh-transport/src/carrier.rs"]
mod carrier;
#[path = "../../../crates/mesh-transport/src/silence.rs"]
mod silence;

use carrier::{next_carrier_backoff, recovered_carrier_backoff};
use silence::{Heard, PeerSilence, Unanswered};

#[path = "../../../crates/mesh-transport/src/admission_model.rs"]
mod admission_model;

#[kani::proof]
fn admission_capacity_arithmetic_never_exceeds_the_limit() {
    let used: usize = kani::any();
    let requested: usize = kani::any();
    let maximum: usize = kani::any();

    match admission_model::next_used(used, requested, maximum) {
        Some(next) => {
            assert!(requested > 0);
            assert!(next >= used);
            assert_eq!(next - used, requested);
            assert!(next <= maximum);
            kani::cover!(next == maximum);
        }
        None => {
            let fits = requested != 0
                && used
                    .checked_add(requested)
                    .is_some_and(|next| next <= maximum);
            assert!(!fits);
            kani::cover!(requested == 0);
            kani::cover!(requested != 0 && used.checked_add(requested).is_none());
            kani::cover!(
                requested != 0
                    && used
                        .checked_add(requested)
                        .is_some_and(|next| next > maximum)
            );
        }
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn carrier_retry_backoff_is_capped_and_does_not_shrink() {
    let current_secs: u64 = kani::any();
    let initial_secs: u64 = kani::any();
    let current = Duration::from_secs(current_secs);
    let initial = Duration::from_secs(initial_secs);
    let next = next_carrier_backoff(current, initial);
    let cap = initial.saturating_mul(20);

    assert!(next <= cap);
    if current >= initial {
        assert!(next >= initial);
    }
    kani::cover!(initial_secs > 0 && next == cap);
    kani::cover!(initial_secs == 0 && next == Duration::ZERO);
}

#[kani::proof]
#[kani::unwind(4)]
fn recovered_carrier_failure_resets_only_after_the_cap() {
    let current_secs: u64 = kani::any();
    let initial_secs: u64 = kani::any();
    let active_secs: u64 = kani::any();
    let current = Duration::from_secs(current_secs);
    let initial = Duration::from_secs(initial_secs);
    let active_for = Duration::from_secs(active_secs);
    let cap = initial.saturating_mul(20);
    let next = recovered_carrier_backoff(current, initial, active_for);

    if active_for > cap {
        assert_eq!(next, initial);
    } else {
        assert!(next <= cap);
        if current >= initial {
            assert!(next >= initial);
        }
    }
    kani::cover!(initial_secs > 0 && active_for > cap && next == initial);
    kani::cover!(initial_secs > 0 && active_for <= cap && current >= initial && next >= initial);
}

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

#[path = "../../../crates/mesh-transport/src/isolation/kernel.rs"]
mod isolation_kernel;

#[kani::proof]
fn lane_acquisition_and_release_are_bounded_inverses() {
    use isolation_kernel::{LaneEvent, LaneState, transition};
    let held: usize = kani::any();
    let maximum: usize = kani::any();
    kani::assume(held <= maximum);
    let state = LaneState { held, maximum };
    let acquire = transition(state, LaneEvent::Acquire);
    let release = transition(state, LaneEvent::Release);
    assert_eq!(acquire.is_some(), held < maximum);
    if let Some(next) = acquire {
        assert_eq!(next.maximum, maximum);
        assert_eq!(next.held, held + 1);
        assert!(next.held <= maximum);
        assert_eq!(transition(next, LaneEvent::Release), Some(state));
    }
    assert_eq!(release.is_some(), held != 0);
    if let Some(next) = release {
        assert_eq!(next.maximum, maximum);
        assert_eq!(next.held, held - 1);
        assert_eq!(transition(next, LaneEvent::Acquire), Some(state));
    }
    kani::cover!(acquire.is_none() && release.is_none());
    kani::cover!(acquire.is_some() && release.is_some());
    kani::cover!(held == usize::MAX && release.is_some());
}

#[kani::proof]
fn valid_lane_partitions_are_nonzero_and_fit_shared_streams() {
    let rpc: usize = kani::any();
    let bulk: usize = kani::any();
    let shared: usize = kani::any();
    let accepted = isolation_kernel::partition_fits(rpc, bulk, shared);
    assert_eq!(
        accepted,
        rpc > 0 && bulk > 0 && rpc <= shared && bulk <= shared - rpc
    );
    kani::cover!(accepted && rpc + bulk == shared);
    kani::cover!(accepted && rpc + bulk < shared);
    kani::cover!(!accepted && rpc.checked_add(bulk).is_none());
    kani::cover!(!accepted && rpc == 0 && bulk == shared);
}
