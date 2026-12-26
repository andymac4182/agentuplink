use std::{
    collections::BTreeSet,
    process::{Command, Output},
};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mesh-cache-budgets"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn real_operations_and_required_rows_are_present() {
    let result = run(&[]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let csv = std::str::from_utf8(&result.stdout).unwrap();
    let mut cases = BTreeSet::new();
    for row in csv.lines().skip(1) {
        let fields: Vec<_> = row.split(',').collect();
        assert_eq!(fields.len(), 14, "{row}");
        assert_eq!(fields[0], "mesh-cache");
        assert!(cases.insert((fields[2], fields[3])), "duplicate {row}");
        if cfg!(feature = "cpu") {
            assert_eq!(fields[1], "cpu");
            assert!(fields[11].parse::<f64>().unwrap() > 0.0);
            assert_eq!(fields[13], "reference");
        } else {
            assert_eq!(fields[1], "alloc");
            assert_eq!(fields[13], "pass");
            assert_eq!(fields[8], "0.000000");
            assert_eq!(fields[10], "0.000000");
            if !matches!(
                fields[2],
                "layered_miss" | "invalidated_fill" | "evict_refill"
            ) {
                assert_eq!(fields[7], "0.000000", "{row}");
                assert_eq!(fields[9], "0.000000", "{row}");
            }
        }
    }
    assert_eq!(
        cases,
        BTreeSet::from([
            ("memory_hit", "64"),
            ("memory_hit", "16384"),
            ("layered_hit", "64"),
            ("layered_hit", "16384"),
            ("memory_miss", "12"),
            ("layered_miss", "12"),
            ("invalidated_fill", "64"),
            ("evict_refill", "64"),
            ("per_key_busy", "1"),
            ("global_busy", "1"),
            ("flight_join_last", "8"),
            ("flight_full", "8"),
            ("budget_reserve_release", "4096"),
            ("budget_full", "4096"),
            ("capacity_charge_drop", "4096"),
            ("capacity_full", "4096"),
            ("preferred_pair", "8"),
            ("preferred_pair", "64"),
            ("peer_candidates", "8"),
        ])
    );
}

#[test]
fn one_real_overrun_fails_even_if_the_heap_median_stays_zero() {
    let result = run(&["--negative-control"]);
    assert_eq!(result.status.code(), Some(2));
    let error = std::str::from_utf8(&result.stderr).unwrap();
    assert!(error.contains("OVER BUDGET mesh-cache/memory_hit/64"));
    let csv = std::str::from_utf8(&result.stdout).unwrap();
    let row = csv.lines().find(|s| s.contains(",memory_hit,64,")).unwrap();
    assert!(row.ends_with(",fail"));
    if !cfg!(feature = "cpu") {
        assert!(error.contains("repeat 1/3"));
        assert_eq!(row.split(',').nth(7), Some("0.000000"));
    }
}

#[test]
fn invalid_limits_never_silently_enable_reference_mode() {
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    assert_eq!(run(&["--limits", manifest]).status.code(), Some(1));
    assert_eq!(run(&["--limits"]).status.code(), Some(1));
    assert_eq!(run(&["--unknown"]).status.code(), Some(1));
}

#[cfg(all(target_os = "macos", target_arch = "aarch64", not(debug_assertions)))]
#[test]
fn calibrated_costs_stay_within_the_reviewed_limits() {
    let limits = if cfg!(feature = "cpu") {
        "limits/instructions-apple-arm64.csv"
    } else {
        "limits/bytes-apple-arm64.csv"
    };
    let result = run(&["--limits", limits]);
    assert!(
        result.status.success(),
        "{}{}",
        String::from_utf8_lossy(&result.stderr),
        String::from_utf8_lossy(&result.stdout)
    );
}
