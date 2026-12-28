//! Exercise the real example's argument parser, sample adapter and JSON
//! builders. These tests need the example dependencies but no live process.

use super::*;

fn parse(args: &str) -> Outcome<Options> {
    Options::parse(args.split_whitespace().map(str::to_owned))
}

const SCALED: &str = "--shard-samples true --seconds 5 --processes 3 --placement fixed \
    --exits 9 --rps 60 --target-exits-per-host 3 --target-rps-per-host 10";
const SCALED_OFFSETS: &str = "--shard-samples true --seconds 5 --processes 3 --placement fixed \
    --exits 15 --rps 60 --target-exits-per-host 5 --target-rps-per-host 10";

#[test]
fn opt_in_leaves_legacy_and_script_defaults_alone() {
    let defaults = parse("").unwrap();
    assert!(!defaults.shard_samples());
    assert!(!parse("--shard-samples false").unwrap().shard_samples());
    assert_eq!(
        (defaults.seconds, defaults.rps, defaults.exits),
        (60, 0, 100)
    );
    assert!(
        parse("--stop script --relays 2 --held 1 --samples example")
            .unwrap()
            .shard
            .is_none()
    );
    for flag in [
        "--stop script",
        "--stop kill",
        "--held 1",
        "--groups 2",
        "--relays 4",
        "--peer-network linked",
        "--redis-ports 0,0,9000",
        "--witness raw",
        "--target-rps-per-host 0",
        "--target-exits-per-host 0",
        "--rps 0",
        "--seconds 61",
    ] {
        assert!(parse(&format!("{SCALED} {flag}")).is_err(), "{flag}");
    }
    assert!(parse("--shard-samples true --rps 60").is_err());
    assert!(parse("--target-rps-per-host 10").is_err());
}

#[test]
fn declared_targets_are_separate_from_the_offered_rate_and_always_loopback() {
    for (schedule, exits, per_host) in [(SCALED, 9, 3), (SCALED_OFFSETS, 15, 5)] {
        let options = parse(schedule).unwrap();
        assert!(options.shard_samples());
        let window = Window {
            start_ms: 4_500,
            seconds: options.seconds as usize,
        };
        let facts = options.shard.unwrap().facts(window, &options, 6);
        assert_eq!(facts["schema"], 1);
        assert_eq!(facts["scope"], "loopback");
        assert_eq!(facts["profile"], "echo");
        assert_eq!(facts["relays"], 3);
        assert_eq!(facts["seconds"], 5);
        assert_eq!(facts["end_ms"], 9_500);
        assert_eq!(facts["requested_rps"], 60);
        assert_eq!(facts["callers_per_relay"], json!([2, 2, 2]));
        assert_eq!(facts["exits"], exits);
        assert_eq!(facts["target_exits_per_host"], per_host);
        assert_eq!(facts["requested_exit_processes"], 3);
        assert_eq!(facts["placement"], "fixed");
        assert_eq!(facts["transport"], "websocket");
        assert_eq!(facts["warmup_seconds"], 3);
        assert_eq!(
            facts["sessions"],
            "sampled active data carriers without rotation"
        );
        assert_eq!(facts["target_rps_per_host"], 10);
    }
    let target = parse("--shard-samples true --seconds 20 --rps 60")
        .unwrap()
        .shard
        .unwrap();
    assert_eq!((target.exits, target.rps), (20_000, 1_000));
}

#[test]
fn missing_observation_keeps_the_integer_traffic_and_discloses_no_payload() {
    let mut calls = Ledger::new(1, vec!["synthetic.invalid".into(); 8], SECOND_US);
    let sample = Sample {
        group: 0,
        relay: 1,
        exit: 7,
        offered_at: 1,
        at: 2,
        micros: 3,
        status: 503,
        refusal: "PRIVATE_SYNTHETIC_MARKER".into(),
        path: "PRIVATE_SYNTHETIC_MARKER".into(),
    };
    let id = calls.offer(1, 0, 1_000, true).unwrap();
    assert!(calls.submit(id, 1_500, 7));
    calls.finish(id, 2_000, Trial::answer(&sample));
    let window = Window {
        start_ms: 0,
        seconds: 5,
    };
    let rows = calls.rows(window);
    let facts = second(window, 0, 1, Health::default(), &rows[1][1]);
    for (key, value) in [
        ("schema", 1),
        ("group", 0),
        ("relay", 1),
        ("second", 0),
        ("start_ms", 0),
        ("end_ms", 1_000),
        ("samples", 0),
        ("offered", 1),
        ("admitted", 1),
        ("submitted", 1),
        ("admission_rejected", 0),
        ("not_sent", 0),
        ("failed_after_submit", 1),
        ("uncertain", 0),
        ("identity_mismatches", 0),
        ("in_flight_start", 0),
        ("in_flight_end", 0),
        ("pre_submit_pending_start", 0),
        ("pre_submit_pending_end", 0),
        ("verified", 0),
        ("failed", 1),
        ("rejected", 1),
        ("pending_start", 0),
        ("pending_end", 0),
    ] {
        assert_eq!(facts[key].as_u64(), Some(value), "{key}");
    }
    assert_eq!(facts["ready"], false);
    for key in ["sessions_min", "p50_us", "p95_us", "p99_us"] {
        assert_eq!(facts.get(key), Some(&Value::Null), "{key}");
    }
    assert!(!facts.to_string().contains("PRIVATE_SYNTHETIC_MARKER"));
    let total = second(window, 0, TOTAL, Health::default(), &rows[1][TOTAL]);
    assert!(total.get("relay").is_none());
    assert_eq!(total["rejected"], 1);
}
