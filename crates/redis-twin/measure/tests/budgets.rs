use std::process::Command;

fn ensure_budget(csv: &str, mode: &str, case: &str, size: usize) {
    let case_id = format!("twin,{mode},{case},{size},");
    assert!(
        csv.lines()
            .any(|row| row.starts_with(&case_id) && row.ends_with(",pass")),
        "missing budget {case_id}"
    );
}

// A fresh process for each test excludes the parent test runner's allocator,
// other tests, and stdout capture from the sample.
#[test]
fn regression_limits() {
    let result = Command::new(env!("CARGO_BIN_EXE_redis-budgets"))
        .output()
        .unwrap();
    let csv = String::from_utf8(result.stdout).unwrap();
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(result.status.success(), "{stderr}\n{csv}");
    let mode = if cfg!(feature = "cpu") {
        "cpu"
    } else {
        "alloc"
    };
    for size in [1, 8, 64] {
        for case in [
            "lane_get",
            "pipeline_get",
            "idle_warm",
            "pack_reuse",
            "owned_mget",
            "borrow_mget",
            "pool_lease",
        ] {
            ensure_budget(&csv, mode, case, size);
        }
        if cfg!(feature = "views") {
            ensure_budget(&csv, mode, "lane_projected", size);
            ensure_budget(&csv, mode, "pipeline_projected", size);
        }
    }
    for (label, size) in [
        ("borrow_deep", 24),
        ("owned_deep", 24),
        ("pool_borrow", 1),
        ("pool_owned", 1),
        ("borrow_renew", 32),
        ("split17_directory", 514),
    ] {
        ensure_budget(&csv, mode, label, size);
    }
    assert!(!csv.contains(",fail"));
}

#[test]
fn saturated_admission_limits() {
    let result = Command::new(env!("CARGO_BIN_EXE_redis-budgets"))
        .arg("--contention")
        .output()
        .unwrap();
    let csv = String::from_utf8(result.stdout).unwrap();
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(result.status.success(), "{stderr}\n{csv}");
    let mode = if cfg!(feature = "cpu") {
        "cpu"
    } else {
        "alloc"
    };
    for width in [256, 512] {
        ensure_budget(&csv, mode, "saturated_get", width);
        if cfg!(feature = "views") {
            ensure_budget(&csv, mode, "saturated_projected", width);
        }
    }
}

#[test]
fn over_budget_exits_with_a_measured_failure() {
    let result = Command::new(env!("CARGO_BIN_EXE_redis-budgets"))
        .arg("--negative-control")
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(2));
    let err = String::from_utf8(result.stderr).unwrap();
    let metrics: &[&str] = if cfg!(feature = "cpu") {
        &["instructions_op"]
    } else {
        &["alloc_op", "realloc_op", "bytes_op", "live_bytes_op"]
    };
    for metric in metrics {
        assert!(
            err.contains(&format!("OVER BUDGET twin/negative/1 {metric}=")),
            "{err}"
        );
    }
    assert!(String::from_utf8(result.stdout).unwrap().contains(",fail"));
}

#[test]
fn saturation_control_has_no_steady_harness_allocations() {
    let result = Command::new(env!("CARGO_BIN_EXE_redis-budgets"))
        .arg("--contention-controls")
        .output()
        .unwrap();
    let csv = String::from_utf8(result.stdout).unwrap();
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(result.status.success(), "{stderr}\n{csv}");
    for width in [256, 512] {
        assert!(csv.lines().any(
            |row| row.contains(&format!(",duplex_control,{width},")) && row.ends_with(",pass")
        ));
        assert!(csv.contains(&format!(",mpsc_80,{width},")));
    }
}

#[test]
fn saturation_control_rejects_added_work_at_both_widths() {
    let result = Command::new(env!("CARGO_BIN_EXE_redis-budgets"))
        .arg("--negative-contention")
        .output()
        .unwrap();
    let csv = String::from_utf8(result.stdout).unwrap();
    let err = String::from_utf8(result.stderr).unwrap();
    assert_eq!(result.status.code(), Some(2), "{err}\n{csv}");
    let metrics: &[&str] = if cfg!(feature = "cpu") {
        &["instructions_op"]
    } else if cfg!(feature = "views") {
        &["alloc_op", "bytes_op"]
    } else {
        &["bytes_op"]
    };
    for width in [256, 512] {
        assert!(
            csv.lines()
                .any(|row| row.contains(&format!(",saturated_negative,{width},"))
                    && row.ends_with(",fail"))
        );
        for metric in metrics {
            let key = format!("OVER BUDGET twin/saturated_negative/{width} {metric}=");
            assert!(err.contains(&key), "{err}\n{csv}");
        }
    }
}
