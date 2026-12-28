//! Standalone synthetic cases. No runtime, wall clock, network or fixtures
//! from the environment.

use super::{
    accounting::{Answer, Ledger, RELAYS, TOTAL, Window, fixed_ports},
    observations::{OFFSETS_MS, Progress, Reading, SessionChanges, TIMEOUT_MS, meets_targets},
};
use std::sync::{Arc, Barrier, atomic::Ordering::Relaxed};

const WINDOW: Window = Window {
    start_ms: 4_500,
    seconds: 3,
};

fn hosts() -> Vec<String> {
    (0..8)
        .map(|i| format!("00000000-0000-4000-8000-{i:012}.invalid"))
        .collect()
}

fn ledger(capacity: usize) -> Ledger {
    Ledger::new(capacity, hosts(), 15_000_000)
}

const DEVICE: &str = "hOsT: 00000000-0000-4000-8000-000000000007.invalid";

fn echo(calls: &Ledger, relay: usize, at: u64, end: u64) -> u64 {
    let id = calls.offer(relay, 0xab, at, true).unwrap();
    assert!(calls.submit(id, at, 7));
    calls.receipt(&format!("/ab/{id}/{relay}/7"), DEVICE);
    calls.finish(id, end, Answer::Echo(7));
    id
}

#[test]
fn half_open_odd_window_keeps_warmup_pending_and_all_drain_outcomes() {
    let mut calls = ledger(8);
    echo(&calls, 0, 4_000_000, 4_499_999);
    echo(&calls, 0, 4_499_999, 4_500_000);
    echo(&calls, 0, 4_500_000, 5_499_999);
    echo(&calls, 0, 5_499_999, 5_500_000);
    echo(&calls, 0, 5_500_000, 7_499_999);
    echo(&calls, 0, 7_499_999, WINDOW.end_ms() * 1_000);
    let timeout = calls.offer(0, 0, 4_200_000, true).unwrap();
    calls.finish(timeout, 7_600_000, Answer::Expired);
    calls.offer(0, 0, 4_400_000, true).unwrap(); // never resolved
    let rows = calls.rows(WINDOW);
    let actual: Vec<_> = rows
        .iter()
        .map(|r| {
            let t = &r[0];
            (
                t.pending_start,
                t.offered,
                t.micros.len(),
                t.failed(),
                t.late,
                t.pending_end,
            )
        })
        .collect();
    assert_eq!(
        actual,
        [
            (0, 4, 1, 0, 0, 3),
            (3, 2, 2, 0, 1, 3),
            (3, 1, 1, 0, 1, 3),
            (3, 1, 1, 0, 1, 3),
            (3, 0, 1, 1, 2, 1),
        ]
    );
    assert_eq!(rows[1][0].micros, [1, 999_999]);
    assert_eq!(rows[4][TOTAL].pending_end, 1);
    assert_eq!(calls.errors.load(Relaxed), 0);
}

#[test]
fn completion_requires_one_matching_receipt_and_cannot_be_reused() {
    let mut calls = ledger(4);
    let duplicate = echo(&calls, 2, 4_510_000, 4_510_010);
    calls.receipt(&format!("/ab/{duplicate}/2/7"), DEVICE);
    let missing = calls.offer(2, 0xab, 4_520_000, true).unwrap();
    assert!(calls.submit(missing, 4_520_000, 7));
    calls.finish(missing, 4_520_010, Answer::Echo(7));
    let wrong = calls.offer(2, 0xab, 4_530_000, true).unwrap();
    assert!(calls.submit(wrong, 4_530_000, 7));
    calls.receipt(&format!("/ab/{wrong}/2/5"), DEVICE);
    calls.finish(wrong, 4_530_010, Answer::Echo(7));
    let ok = echo(&calls, 2, 4_540_000, 4_540_020);
    calls.finish(ok, 4_540_030, Answer::Echo(7));
    calls.receipt("/ab/999/1/7", DEVICE); // unknown offer
    assert!(calls.offer(0, 0, 4_550_000, true).is_none());
    let rows = calls.rows(WINDOW);
    let t = &rows[1][2];
    assert_eq!(
        (t.offered, t.invalid, t.duplicates, t.receipts),
        (4, 3, 1, 4)
    );
    assert_eq!(t.unverified_receipts, 3);
    assert_eq!(t.micros, [20]);
    assert_eq!(calls.errors.load(Relaxed), 5);
}

#[test]
fn failed_outcomes_partition_completions_and_empty_latency_is_unknown() {
    let mut calls = ledger(6);
    for answer in [
        Answer::Refused,
        Answer::Full,
        Answer::NotConnected,
        Answer::Expired,
        Answer::Lost,
        Answer::Wrong,
    ] {
        let admitted = !matches!(answer, Answer::Full);
        let id = calls.offer(1, 0, 4_500_000, admitted).unwrap();
        if !admitted {
            continue;
        }
        if !matches!(answer, Answer::NotConnected) {
            assert!(calls.submit(id, 4_500_000, 7));
        }
        calls.finish(id, 4_500_000, answer);
    }
    let rows = calls.rows(WINDOW);
    let t = &rows[1][1];
    assert_eq!((t.failed(), t.rejected, t.lost, t.invalid), (6, 2, 3, 1));
    assert_eq!((t.not_sent, t.expired, t.pending_end), (2, 1, 0));
    assert_eq!(
        (
            t.admitted,
            t.submitted,
            t.failed_after_submit(),
            t.uncertain
        ),
        (5, 4, 4, 2)
    );
    assert_eq!(t.percentile(50), None);
    assert_eq!(rows[1][0].offered, 0);
    assert_eq!(rows[1][TOTAL].failed(), 6);
}

#[test]
fn pooled_nearest_rank_is_over_calls_not_relay_percentiles() {
    let mut calls = ledger(100);
    for latency in (1..=100).rev() {
        let relay = if latency < 99 {
            0
        } else {
            latency as usize - 98
        };
        echo(&calls, relay, 4_500_000, 4_500_000 + latency);
    }
    let rows = calls.rows(WINDOW);
    let pooled = &rows[1][TOTAL];
    assert_eq!(pooled.offered, 100);
    assert_eq!(
        [50, 95, 99].map(|n| pooled.percentile(n)),
        [Some(50), Some(95), Some(99)]
    );
    assert_eq!(rows[1][2].percentile(50), Some(100));
}

fn body(count: u64, tick: u64) -> String {
    format!(
        "tunnel_relay_device_sessions {count}\n\
        tunnel_relay_device_sockets {}\n\
        tunnel_relay_shard_admission_ready_sessions {count}\n\
        tunnel_relay_sessions_rotating 0\n\
        tunnel_relay_sessions_owner_write_unknown 0\n\
        tunnel_relay_ready 1\n\
        tunnel_relay_peer_routes_required 2\n\
        tunnel_relay_peer_routes_reachable 2\n\
        tunnel_relay_actor_policy_ticks_total {tick}\n\
        tunnel_relay_actor_maintenance_oldest_confirmed_lease_age_milliseconds 19999\n",
        count * 2
    )
}

fn response(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn reading(count: u64, slot: usize, ticks: u64) -> Option<Reading> {
    let due = WINDOW.start_ms + OFFSETS_MS[slot];
    Reading::parse(&response(&body(count, ticks)), due, due + 1)
}

#[test]
fn missing_middle_relay_and_stale_tick_do_not_shift_or_carry() {
    let a = [reading(4, 0, 7), None, reading(6, 0, 9)];
    let b = [reading(4, 1, 7), reading(5, 1, 9), reading(5, 1, 10)];
    let summary = Progress::default().summarize([a, b], [15, 15]);
    assert_eq!(summary.map(|s| s.samples), [1, 1, 2, 0]);
    assert_eq!(summary.map(|s| s.sessions_min), [None, None, Some(5), None]);
    assert_eq!(summary.map(|s| s.ready), [false, false, true, false]);
    assert_eq!(summary[1].observed_ms, [None, Some(5_101)]);
}

#[test]
fn minima_use_both_slots_and_aggregate_only_simultaneous_sums() {
    let a = [reading(3, 0, 2), reading(4, 0, 2), reading(5, 0, 2)];
    let b = [reading(4, 1, 3), reading(3, 1, 3), reading(5, 1, 3)];
    let summary = Progress::default().summarize([a, b], [12; 2]);
    assert_eq!(
        summary.map(|s| s.sessions_min),
        [Some(3), Some(3), Some(5), Some(12)]
    );
    assert!(summary.iter().all(|s| s.ready && s.samples == 2));
    let overcount = Progress::default().summarize([a, b], [12, 11]);
    assert!(
        overcount
            .iter()
            .all(|s| !s.ready && s.sessions_min.is_none())
    );
}

#[test]
fn absent_unready_and_zero_have_different_evidence() {
    let a = [reading(0, 0, 3); RELAYS];
    let mut b = [reading(0, 1, 4); RELAYS];
    for (n, series) in ["ready 1", "peer_routes_reachable 2"].iter().enumerate() {
        let changed = body(0, 4).replace(series, &series.replace(['1', '2'], "0"));
        b[n] = Reading::parse(&response(&changed), 5_100, 5_125);
    }
    let summary = Progress::default().summarize([a, b], [0; 2]);
    assert_eq!(summary.map(|s| s.ready), [false, false, true, false]);
    assert_eq!(summary.map(|s| s.sessions_min), [Some(0); 4]);
}

#[test]
fn expiration_truncation_malformed_and_late_scrapes_are_never_evidence() {
    let raw = body(2, 10);
    let good = response(&raw);
    assert!(Reading::parse(&good, 100, 99).is_none());
    assert!(Reading::parse(&good, 100, 100 + TIMEOUT_MS).is_none());
    assert!(Reading::parse(&good, 100, 99 + TIMEOUT_MS).is_some());
    assert!(Reading::parse(&good.replace("200 OK", "503 Unavailable"), 100, 101).is_none());
    assert!(Reading::parse(good.trim_end(), 100, 101).is_none());
    for invalid in [
        raw.replace("19999", "20000"),
        raw.replace("write_unknown 0", "write_unknown 1"),
        raw.replace("sockets 4", "sockets 1"),
        raw.replace("sockets 4", "sockets 5"),
        raw.replace("sockets 4", "sockets 3"),
        raw.replace("shard_admission_ready_sessions", "shard_missing"),
        raw.replace(
            "shard_admission_ready_sessions 2",
            "shard_admission_ready_sessions 3",
        ),
        format!("{raw}tunnel_relay_shard_admission_ready_sessions 2\n"),
        raw.replace("sessions_rotating", "sessions_missing"),
        raw.replace("sessions 2", "sessions NaN"),
        raw.replace("sessions 2", "sessions 2.5"),
        raw.replace("sessions 2", "sessions_extra 2"),
        format!("{raw}tunnel_relay_device_sessions 2\n"),
        format!("{raw}tunnel_relay_device_sessions{{type=\"duplicate\"}} 2\n"),
    ] {
        assert!(Reading::parse(&response(&invalid), 100, 101).is_none());
    }
}

#[test]
fn an_old_pair_cannot_be_replayed_through_the_next_full_second() {
    let mut progress = Progress::default();
    let first = [reading(3, 0, 7); RELAYS];
    let second = [reading(3, 1, 8); RELAYS];
    let ok = progress.summarize([first, second], [9; 2]);
    assert!(ok[TOTAL].ready);
    let repeated = progress.summarize([first, second], [9; 2]);
    assert_eq!(repeated[TOTAL].samples, 0);
    let next = progress.summarize(
        [[reading(3, 0, 8); RELAYS], [reading(3, 1, 9); RELAYS]],
        [9; 2],
    );
    assert_eq!(next[TOTAL].sessions_min, Some(9));
}

#[test]
fn served_request_that_expires_counts_once_as_lost_even_if_it_crosses_two_boundaries() {
    let mut calls = ledger(1);
    let id = calls.offer(1, 0x21, 4_500_001, true).unwrap();
    assert!(calls.submit(id, 4_500_001, 7));
    calls.receipt(&format!("/21/{id}/1/7"), DEVICE);
    calls.finish(id, 6_500_001, Answer::Expired);
    let rows = calls.rows(WINDOW);
    assert_eq!(rows[1][1].unverified_receipts, 1);
    assert_eq!(rows[2][1].pending_start, 1);
    assert_eq!(rows[2][1].pending_end, 1);
    assert_eq!(rows[3][1].expired, 1);
    assert_eq!(rows[3][1].late, 1);
    assert_eq!(rows[3][1].pending_end, 0);
    assert!(rows.iter().all(|r| r[TOTAL].micros.is_empty()));
}

#[test]
fn correct_echo_through_the_wrong_device_or_ambiguous_host_never_verifies() {
    let mut calls = ledger(4);
    let wrong = format!("Host: {}", hosts()[5]);
    let duplicate_host = format!("{DEVICE}\r\n{DEVICE}");
    for headers in [wrong.as_str(), "", &duplicate_host, DEVICE] {
        let id = calls.offer(0, 0xab, 4_600_000, true).unwrap();
        assert!(calls.submit(id, 4_600_010, 7));
        calls.receipt(&format!("/ab/{id}/0/7"), headers);
        calls.finish(id, 4_600_020, Answer::Echo(7));
    }
    let rows = calls.rows(WINDOW);
    for relay in [0, TOTAL] {
        let row = &rows[1][relay];
        assert_eq!(
            (
                row.identity_mismatches,
                row.invalid,
                row.unverified_receipts
            ),
            (3, 3, 3)
        );
        assert_eq!(row.micros, [20]);
    }
}

#[test]
fn finalization_waits_for_delayed_first_and_duplicate_receipts_after_caller_completion() {
    let mut calls = Arc::new(ledger(2));
    let first = calls.offer(0, 0xab, 4_500_000, true).unwrap();
    assert!(calls.submit(first, 4_500_050, 7));
    let done = Barrier::new(2);
    std::thread::scope(|scope| {
        let writer = Arc::clone(&calls);
        let gate = &done;
        let task = scope.spawn(move || {
            gate.wait();
            writer.receipt("/ab/0/0/7", DEVICE);
            writer.receipt("/ab/1/0/7", DEVICE);
        });
        calls.finish(first, 4_600_000, Answer::Expired);
        assert_eq!(echo(&calls, 0, 4_700_000, 4_700_010), 1);
        assert!(Arc::get_mut(&mut calls).is_none());
        done.wait();
        task.join().unwrap();
    });
    let rows = Arc::get_mut(&mut calls).unwrap().rows(WINDOW);
    let row = &rows[1][TOTAL];
    assert_eq!(
        (row.receipts, row.duplicates, row.unverified_receipts),
        (3, 1, 3)
    );
    assert_eq!((row.expired, row.uncertain, row.invalid), (1, 1, 1));
    assert!(row.micros.is_empty());
}

#[test]
fn dial_and_readiness_failures_are_separate_from_submitted_uncertain_outcomes() {
    let mut calls = ledger(5);
    assert_eq!(calls.capacity(), 5);
    // Admission full, a failed dial and sender.ready() failure, then a
    // submitted loss and an outstanding handoff. All offers are in warmup.
    calls.offer(1, 0, 4_499_995, false).unwrap();
    let dial = calls.offer(1, 0, 4_499_996, true).unwrap();
    calls.finish(dial, 4_500_000, Answer::NotConnected);
    let ready = calls.offer(1, 0, 4_499_997, true).unwrap();
    calls.finish(ready, 4_500_001, Answer::Lost);
    let lost = calls.offer(1, 0, 4_499_998, true).unwrap();
    assert!(calls.submit(lost, 4_500_002, 7));
    calls.finish(lost, 5_500_000, Answer::Lost);
    let pending = calls.offer(1, 0, 4_499_999, true).unwrap();
    assert!(calls.submit(pending, 5_500_000, 7));
    let rows = calls.rows(WINDOW);
    let warm = &rows[0][1];
    assert_eq!(
        (warm.offered, warm.admitted, warm.submitted, warm.not_sent),
        (5, 4, 0, 1)
    );
    let one = &rows[1][1];
    assert_eq!(
        (
            one.pending_start,
            one.submitted,
            one.not_sent,
            one.uncertain
        ),
        (4, 1, 2, 0)
    );
    let two = &rows[2][1];
    assert_eq!(
        (
            two.in_flight_start,
            two.submitted,
            two.uncertain,
            two.in_flight_end
        ),
        (1, 1, 1, 1)
    );
    assert_eq!(rows.last().unwrap()[TOTAL].pending_end, 1);
    for row in rows.iter().flatten() {
        assert_eq!(
            row.pending_start + row.offered,
            row.pending_end + row.micros.len() + row.failed()
        );
        assert_eq!(
            row.in_flight_start + row.submitted,
            row.in_flight_end + row.micros.len() + row.failed_after_submit()
        );
        assert_eq!(
            row.pending_start - row.in_flight_start + row.offered,
            row.pending_end - row.in_flight_end + row.submitted + row.not_sent
        );
    }
}

#[test]
fn one_patience_budget_includes_dial_and_rejects_even_a_ready_echo_at_expiry() {
    let mut calls = Ledger::new(3, hosts(), 1_000);
    let at = 4_500_000;
    let dial = calls.offer(0, 0xab, at, true).unwrap();
    assert!(!calls.submit(dial, at + 1_000, 7));
    calls.finish(dial, at + 1_000, Answer::NotConnected);
    echo(&calls, 0, at, at + 999);
    echo(&calls, 0, at, at + 1_000);
    let rows = calls.rows(WINDOW);
    let row = &rows[1][TOTAL];
    assert_eq!(row.micros, [999]);
    assert_eq!(
        (row.submitted, row.not_sent, row.expired, row.uncertain),
        (2, 1, 2, 1)
    );
    assert_eq!(row.unverified_receipts, 1);
}

#[test]
fn one_control_only_and_one_rotating_cannot_imitate_two_healthy_sessions() {
    let mixed = body(2, 3).replace("rotating 0", "rotating 1");
    let missing = body(2, 3).replace("sockets 4", "sockets 3").replace(
        "shard_admission_ready_sessions 2",
        "shard_admission_ready_sessions 1",
    );
    let read = |body: &str| Reading::parse(&response(body), 4_500, 4_510);
    let first = [read(&mixed), read(&missing), reading(2, 0, 3)];
    let second = [reading(2, 1, 4); RELAYS];
    let summary = Progress::default().summarize([first, second], [6; 2]);
    assert_eq!(
        summary.map(|h| h.sessions_min),
        [None, Some(1), Some(2), None]
    );
    assert_eq!(summary.map(|h| h.ready), [false, false, true, false]);
}

#[test]
fn two_connected_pairs_do_not_imply_two_usable_sessions() {
    // A session under identity recheck or a closing writer still has two
    // attached sockets and the unknown-owner-write count is still zero.
    let blocked = body(2, 3).replace(
        "shard_admission_ready_sessions 2",
        "shard_admission_ready_sessions 1",
    );
    let mut first = [reading(2, 0, 3); RELAYS];
    first[1] = Reading::parse(&response(&blocked), 4_500, 4_510);
    let second = [reading(2, 1, 4); RELAYS];
    let summary = Progress::default().summarize([first, second], [6; 2]);
    assert_eq!(
        summary.map(|h| h.sessions_min),
        [Some(2), Some(1), Some(2), Some(5)]
    );
    assert_eq!(summary.map(|h| h.ready), [true, false, true, false]);
    assert_eq!(summary.map(|h| h.samples), [2; 4]);
}

#[test]
fn fixed_holders_continue_round_robin_at_each_chunk_boundary() {
    for (total, offsets) in [(9_usize, [0, 0, 0]), (15, [0, 2, 1]), (60_000, [0, 2, 1])] {
        let size = total.div_ceil(3);
        let mut counts = [0; RELAYS];
        // Arithmetic only, including the remainder of each holder.
        for (holder, first) in (0..total).step_by(size).enumerate() {
            let mut ports = [0, 1, 2];
            fixed_ports(&mut ports, first);
            assert_eq!(ports[0], offsets[holder]);
            let n = size.min(total - first);
            for (slot, relay) in ports.into_iter().enumerate() {
                counts[relay] += n / RELAYS + usize::from(slot < n % RELAYS);
            }
        }
        assert_eq!(counts, [total / RELAYS; RELAYS]);
    }
}

#[test]
fn pooled_success_does_not_mask_a_short_host_or_a_missing_sample() {
    let mut calls = ledger(6);
    for relay in [0, 0, 0, 1, 1, 2] {
        echo(&calls, relay, 4_500_000, 4_500_100);
    }
    let rows = calls.rows(WINDOW);
    let first = [reading(3, 0, 3); RELAYS];
    let second = [reading(3, 1, 4); RELAYS];
    let mut health = Progress::default().summarize([first, second], [9; 2]);
    assert!(meets_targets(&health, &rows[1], 3, 1));
    assert!(!meets_targets(&health, &rows[1], 3, 2));
    assert!(!meets_targets(&health, &rows[2], 3, 1));
    health[1].sessions_min = Some(2);
    assert!(!meets_targets(&health, &rows[1], 3, 1));
    health[1].sessions_min = None;
    assert!(!meets_targets(&health, &rows[1], 3, 1));
}

#[test]
fn a_first_receipt_after_an_echo_cannot_retroactively_verify_it() {
    let mut calls = ledger(1);
    let id = calls.offer(0, 0xab, 4_600_000, true).unwrap();
    assert!(calls.submit(id, 4_600_001, 7));
    calls.finish(id, 4_600_002, Answer::Echo(7));
    calls.receipt("/ab/0/0/7", DEVICE);
    let rows = calls.rows(WINDOW);
    let t = &rows[1][0];
    assert_eq!(
        (t.invalid, t.unverified_receipts, t.micros.len()),
        (1, 1, 0)
    );
}

#[test]
fn session_changes_are_latched_once_per_exit_only_inside_the_half_open_window() {
    let local = SessionChanges::default();
    local.observe(WINDOW.start_ms); // no observer in ordinary runs
    assert!(!local.seen());
    assert!(local.arm(WINDOW));
    local.observe(WINDOW.start_ms - 1);
    local.observe(WINDOW.end_ms());
    assert!(!local.seen());
    local.observe(WINDOW.start_ms);
    local.observe(WINDOW.end_ms() + 1);
    assert!(!local.arm(WINDOW));
    assert!(local.seen());

    let mirror = SessionChanges::default();
    assert!(mirror.arm(WINDOW));
    mirror.observe_report(WINDOW.start_ms, (true, 1), (true, 1));
    assert!(!mirror.seen());
    mirror.observe_report(WINDOW.end_ms() - 1, (true, 1), (true, 2));
    assert!(mirror.seen());
}

#[test]
fn later_loss_during_drain_cannot_erase_the_observed_loss_at_4700_ms() {
    let window = Window {
        start_ms: 3_000,
        seconds: 5,
    };
    let exits = [SessionChanges::default(), SessionChanges::default()];
    for exit in &exits {
        assert!(exit.arm(window));
    }
    let mut calls = ledger(1);
    let at = |ms: u64| window.start_ms + ms;
    let id = calls.offer(1, 0xab, at(4_600) * 1_000, true).unwrap();
    assert!(calls.submit(id, at(4_601) * 1_000, 7));
    exits[0].observe_report(at(4_700), (true, 1), (false, 1));
    // These later timestamps replace both fields used by the old check.
    exits[0].observe_report(at(5_500), (false, 1), (true, 2));
    exits[0].observe_report(at(5_800), (true, 2), (false, 2));
    exits[1].observe_report(at(5_800), (true, 1), (false, 1));
    calls.receipt("/ab/0/1/7", DEVICE);
    calls.finish(id, at(6_000) * 1_000, Answer::Echo(7));
    let rows = calls.rows(window);
    assert_eq!(rows[5][TOTAL].pending_end, 1);
    assert_eq!(rows[6][TOTAL].micros, [1_400_000]);
    assert!(super::observations::clean_drain(&rows, true, 0));
    assert!(exits[0].seen());
    assert_eq!(exits.iter().filter(|exit| exit.seen()).count(), 1);
}

#[test]
fn joins_errors_and_failures_outside_the_measured_buckets_gate_the_drain() {
    use super::observations::clean_drain;
    let mut calls = ledger(3);
    echo(&calls, 0, 4_600_000, 4_600_050);
    let rows = calls.rows(WINDOW);
    assert!(clean_drain(&rows, true, 0));
    assert!(!clean_drain(&rows, false, 0));
    assert!(!clean_drain(&rows, true, 1));
    let id = calls.offer(0, 0xab, 7_499_999, true).unwrap();
    assert!(calls.submit(id, 7_500_000, 7));
    assert!(!clean_drain(&calls.rows(WINDOW), true, 0));
    calls.finish(id, 7_500_001, Answer::Expired);
    assert!(!clean_drain(&calls.rows(WINDOW), true, 0));
    let mut warm = ledger(1);
    warm.offer(1, 0xab, 4_499_999, false).unwrap();
    assert!(!clean_drain(&warm.rows(WINDOW), true, 0));
}
