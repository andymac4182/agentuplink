//! Standalone synthetic cases. No runtime, wall clock, network or fixtures
//! from the environment.

use super::{
    accounting::{Answer, Ledger, RELAYS, TOTAL, Window},
    observations::{OFFSETS_MS, Progress, Reading, TIMEOUT_MS},
};
use std::sync::atomic::Ordering::Relaxed;

const WINDOW: Window = Window {
    start_ms: 4_500,
    seconds: 3,
};

fn echo(calls: &Ledger, relay: usize, at: u64, end: u64) -> u64 {
    let id = calls.offer(relay, 0xab, at).unwrap();
    calls.receipt(&format!("/ab/{id}/{relay}/7"));
    calls.finish(id, end, Answer::Echo(7));
    id
}

#[test]
fn half_open_odd_window_keeps_warmup_pending_and_all_drain_outcomes() {
    let calls = Ledger::new(8);
    echo(&calls, 0, 4_000_000, 4_499_999);
    echo(&calls, 0, 4_499_999, 4_500_000);
    echo(&calls, 0, 4_500_000, 5_499_999);
    echo(&calls, 0, 5_499_999, 5_500_000);
    echo(&calls, 0, 5_500_000, 7_499_999);
    echo(&calls, 0, 7_499_999, WINDOW.end_ms() * 1_000);
    let timeout = calls.offer(0, 0, 4_200_000).unwrap();
    calls.finish(timeout, 7_600_000, Answer::Expired);
    calls.offer(0, 0, 4_400_000).unwrap(); // never resolved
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
    let calls = Ledger::new(4);
    let duplicate = echo(&calls, 2, 4_510_000, 4_510_010);
    calls.receipt(&format!("/ab/{duplicate}/2/7"));
    let missing = calls.offer(2, 0xab, 4_520_000).unwrap();
    calls.finish(missing, 4_520_010, Answer::Echo(7));
    let wrong = calls.offer(2, 0xab, 4_530_000).unwrap();
    calls.receipt(&format!("/ab/{wrong}/2/5"));
    calls.finish(wrong, 4_530_010, Answer::Echo(7));
    let ok = echo(&calls, 2, 4_540_000, 4_540_020);
    calls.finish(ok, 4_540_030, Answer::Echo(7));
    calls.receipt("/ab/3/1/7"); // unrelated relay
    assert!(calls.offer(0, 0, 4_550_000).is_none());
    let rows = calls.rows(WINDOW);
    let t = &rows[1][2];
    assert_eq!(
        (t.offered, t.invalid, t.duplicates, t.receipts),
        (4, 3, 1, 4)
    );
    assert_eq!(t.unverified_receipts, 3);
    assert_eq!(t.micros, [20]);
    assert_eq!(calls.errors.load(Relaxed), 3);
}

#[test]
fn failed_outcomes_partition_completions_and_empty_latency_is_unknown() {
    let calls = Ledger::new(6);
    for answer in [
        Answer::Refused,
        Answer::Full,
        Answer::NotConnected,
        Answer::Expired,
        Answer::Lost,
        Answer::Wrong,
    ] {
        let id = calls.offer(1, 0, 4_500_000).unwrap();
        calls.finish(id, 4_500_000, answer);
    }
    let rows = calls.rows(WINDOW);
    let t = &rows[1][1];
    assert_eq!((t.failed(), t.rejected, t.lost, t.invalid), (6, 2, 3, 1));
    assert_eq!((t.not_sent, t.expired, t.pending_end), (2, 1, 0));
    assert_eq!(t.percentile(50), None);
    assert_eq!(rows[1][0].offered, 0);
    assert_eq!(rows[1][TOTAL].failed(), 6);
}

#[test]
fn pooled_nearest_rank_is_over_calls_not_relay_percentiles() {
    let calls = Ledger::new(100);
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
        raw.replace("sockets 4", "sockets 3"),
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
    let calls = Ledger::new(1);
    let id = calls.offer(1, 0x21, 4_500_001).unwrap();
    calls.receipt(&format!("/21/{id}/1/4"));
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
