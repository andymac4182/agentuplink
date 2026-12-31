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
fn peer_then_global_rolls_back_only_its_own_charge() {
    use admission_model::{next_used, try_reserve_pair};
    use std::cell::Cell;

    #[derive(Debug, PartialEq, Eq)]
    enum Refusal {
        Peer,
        Global,
    }

    let peer_start: usize = kani::any();
    let global_start: usize = kani::any();
    let peer_limit: usize = kani::any();
    let global_limit: usize = kani::any();
    let amount: usize = kani::any();
    let other: usize = kani::any();
    let peer = Cell::new(peer_start);
    let mut global = global_start;
    let mut global_attempted = false;
    let mut rolled_back = false;
    let mut intervening = 0;

    // Each counter update stands for a successful compare-exchange or a
    // refused request. Allow a competing charge between the two scopes.
    let result = try_reserve_pair(
        amount,
        |n| {
            assert_eq!(n, amount);
            let next = next_used(peer.get(), n, peer_limit).ok_or(Refusal::Peer)?;
            peer.set(next);
            Ok(())
        },
        |n| {
            global_attempted = true;
            assert_eq!(n, amount);
            assert_eq!(peer.get(), peer_start + amount);
            if let Some(next) = next_used(peer.get(), other, peer_limit) {
                peer.set(next);
                intervening = other;
            }
            global = next_used(global, n, global_limit).ok_or(Refusal::Global)?;
            Ok(())
        },
        |n| {
            rolled_back = true;
            assert_eq!(n, amount);
            assert!(n <= peer.get());
            peer.set(peer.get() - n);
        },
    );

    if next_used(peer_start, amount, peer_limit).is_none() {
        assert_eq!(result, Err(Refusal::Peer));
        assert!(!global_attempted && !rolled_back);
        assert_eq!(peer.get(), peer_start);
        assert_eq!(global, global_start);
        kani::cover!(amount > 0 && peer_start.checked_add(amount).is_some());
    } else if next_used(global_start, amount, global_limit).is_none() {
        assert_eq!(result, Err(Refusal::Global));
        assert!(global_attempted && rolled_back);
        assert_eq!(peer.get(), peer_start + intervening);
        assert_eq!(global, global_start);
        kani::cover!(intervening != 0);
        kani::cover!(global_start.checked_add(amount).is_none());
    } else {
        assert_eq!(result, Ok(()));
        assert!(global_attempted && !rolled_back);
        assert_eq!(peer.get(), peer_start + amount + intervening);
        assert_eq!(global, global_start + amount);
        assert!(peer.get() <= peer_limit && global <= global_limit);
        kani::cover!(peer.get() == peer_limit && global == global_limit);
        kani::cover!(amount == usize::MAX);
    }
}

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
fn staggered_carrier_setup_respects_the_remaining_budget() {
    let nanos: u32 = kani::any();
    let remaining = Duration::from_nanos(u64::from(nanos));
    let waiting = if kani::any::<bool>() { 1 } else { 2 };
    let cap = Duration::from_secs(1);
    let delay = carrier::carrier_head_start(remaining, waiting, cap);
    let share = if waiting == 1 { nanos / 2 } else { nanos / 3 };
    assert_eq!(delay, Duration::from_nanos(u64::from(share)).min(cap));
    assert!(delay <= cap);
    assert!(nanos == 0 || delay < remaining);
    kani::cover!(delay == cap);
    kani::cover!(waiting == 1 && nanos == 250_000_000 && delay == Duration::from_millis(125));
    kani::cover!(waiting == 2 && delay > Duration::ZERO && delay < cap);
    kani::cover!(nanos > 0 && delay == Duration::ZERO);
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
fn lane_turns_allow_parallel_probes_within_semaphore_limits() {
    let maximum: usize = kani::any();
    let semaphore_limit: usize = kani::any();
    kani::assume(maximum > 0 && semaphore_limit > 0);
    let width = isolation_kernel::turn_width(maximum, semaphore_limit) as usize;
    assert!(width > 0 && width <= maximum && width <= semaphore_limit);
    assert_eq!(width, maximum.min(semaphore_limit).min(u32::MAX as usize));
    if maximum > 1 && semaphore_limit > 1 {
        assert!(width > 1);
    }
    kani::cover!(width == 1 && maximum == 1);
    kani::cover!(width == maximum && maximum > 1);
    kani::cover!(width == semaphore_limit && maximum > semaphore_limit);
    kani::cover!(width == u32::MAX as usize && maximum == usize::MAX);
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

#[path = "../../../crates/mesh-transport/src/http2/sender_window.rs"]
mod sender_window;

#[kani::proof]
fn sender_plan_is_positive_bounded_and_exact_when_unpressured() {
    let data_bytes: usize = kani::any();
    let capacity: usize = kani::any();
    let low_credit: bool = kani::any();
    kani::assume(data_bytes > 0);
    kani::assume(capacity > 0);
    kani::assume(u32::try_from(capacity).is_ok());

    let weight = sender_window::weight(data_bytes, low_credit);
    let plan = sender_window::plan(data_bytes, capacity, low_credit);
    assert_eq!(plan.data_bytes, data_bytes);
    assert!(weight >= data_bytes);
    assert!(u32::try_from(weight.min(capacity)).is_ok());
    let permits = plan.permits.expect("validated capacity fits u32");
    assert_eq!(plan.permits, u32::try_from(weight.min(capacity)).ok());
    let permits_usize = usize::try_from(permits).unwrap();
    assert!(permits_usize > 0);
    assert!(permits_usize <= capacity);

    if !low_credit && data_bytes <= capacity {
        assert_eq!(permits_usize, data_bytes);
    }

    kani::cover!(!low_credit && data_bytes == 1 && capacity == 1 && permits == 1);
    kani::cover!(low_credit && data_bytes == 1 && capacity == 2 && permits == 2);
    kani::cover!(low_credit && data_bytes == 3 && capacity == 1 && permits == 1);
}

#[kani::proof]
fn sender_double_saturates_without_wrapping() {
    let data_bytes: usize = kani::any();
    let capacity: usize = kani::any();
    let weight = sender_window::weight(data_bytes, true);
    let plan = sender_window::plan(data_bytes, capacity, true);

    assert_eq!(weight, data_bytes.saturating_mul(2));
    assert!(weight >= data_bytes);
    if data_bytes <= usize::MAX / 2 {
        assert_eq!(weight, data_bytes * 2);
    } else {
        assert_eq!(weight, usize::MAX);
    }
    if let Some(permits) = plan.permits {
        assert!(usize::try_from(permits).unwrap() <= capacity);
    }

    kani::cover!(data_bytes == usize::MAX / 2 && capacity == 1 && weight == data_bytes * 2);
    kani::cover!(data_bytes == usize::MAX && capacity == 1 && weight == usize::MAX);
}

#[kani::proof]
fn low_credit_three_writes_leave_reply_headroom() {
    let capacity: usize = kani::any();
    let first: usize = kani::any();
    let second: usize = kani::any();
    let third: usize = kani::any();
    kani::assume(capacity > 0);
    kani::assume(u32::try_from(capacity).is_ok());
    kani::assume(first > 0 && first <= capacity / 2);
    kani::assume(second > 0 && second <= capacity / 2);
    kani::assume(third > 0 && third <= capacity / 2);

    let first_plan = sender_window::plan(first, capacity, true);
    let second_plan = sender_window::plan(second, capacity, true);
    let third_plan = sender_window::plan(third, capacity, true);
    let first_permits = first_plan.permits.expect("validated capacity fits u32");
    let second_permits = second_plan.permits.expect("validated capacity fits u32");
    let third_permits = third_plan.permits.expect("validated capacity fits u32");
    let held_permits =
        u128::from(first_permits) + u128::from(second_permits) + u128::from(third_permits);
    let total_bytes = (first) as u128 + (second) as u128 + (third) as u128;

    if held_permits <= (capacity) as u128 {
        assert!(total_bytes <= (capacity / 2) as u128);
    }

    kani::cover!(
        capacity == 12
            && first == 2
            && second == 2
            && third == 2
            && held_permits == 12
            && total_bytes == 6
    );
    kani::cover!(capacity == 8 && first == 4 && second == 4 && third == 1 && held_permits == 18);
}
