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
    #[cfg(feature = "views")]
    for width in [9, 10, 128, 129, 4096] {
        for case in [
            "flat_wait_credit",
            "prefix_wait_credit",
            "prefix_over_credit",
        ] {
            ensure_budget(&csv, mode, case, width);
        }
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

#[cfg(feature = "views")]
#[test]
fn constrained_admission_requires_complete_waves_and_rejects_added_work() {
    let mode = if cfg!(feature = "cpu") {
        "cpu"
    } else {
        "alloc"
    };
    let run = |flag: &str| {
        Command::new(env!("CARGO_BIN_EXE_redis-budgets"))
            .arg(flag)
            .output()
            .unwrap()
    };
    let result = run("--admission");
    let csv = String::from_utf8(result.stdout).unwrap();
    let err = String::from_utf8(result.stderr).unwrap();
    assert!(result.status.success(), "{err}\n{csv}");
    for case in ["admission_get", "admission_projected"] {
        for (driver, enabled, verdict) in [
            ("twin", true, ",pass"),
            ("uplink", cfg!(feature = "uplink"), ",reference"),
            ("transport", cfg!(feature = "competitor"), ",reference"),
        ] {
            let prefix = format!("{driver},{mode},{case},512,request,8192,");
            let mut rows = csv.lines().filter(|row| row.starts_with(&prefix));
            let row = rows.next();
            assert_eq!(row.is_some(), enabled, "{prefix}\n{csv}");
            if let Some(value) = row {
                assert!(value.ends_with(verdict), "{value}");
            }
            assert!(rows.next().is_none(), "duplicate {prefix}");
        }
    }

    let failure = run("--negative-admission");
    let csv = String::from_utf8(failure.stdout).unwrap();
    let err = String::from_utf8(failure.stderr).unwrap();
    assert_eq!(failure.status.code(), Some(2), "{err}\n{csv}");
    let prefix = format!("twin,{mode},admission_negative,512,request,8192,");
    assert!(
        csv.lines()
            .any(|row| row.starts_with(&prefix) && row.ends_with(",fail")),
        "{csv}"
    );
    let metrics: &[&str] = if cfg!(feature = "cpu") {
        &["instructions_op"]
    } else {
        &["alloc_op", "bytes_op"]
    };
    for metric in metrics {
        assert!(
            err.contains(&format!(
                "OVER BUDGET twin/admission_negative/512 {metric}="
            )),
            "{err}"
        );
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

#[cfg(not(feature = "cpu"))]
#[test]
fn zero_budgets_catch_one_bad_repeat_even_when_the_median_is_zero() {
    let result = Command::new(env!("CARGO_BIN_EXE_redis-budgets"))
        .arg("--negative-once")
        .output()
        .unwrap();
    let csv = String::from_utf8(result.stdout).unwrap();
    let err = String::from_utf8(result.stderr).unwrap();
    assert_eq!(result.status.code(), Some(2), "{err}\n{csv}");
    assert_eq!(csv.lines().count(), 7, "{csv}");
    for case in ["negative_once", "negative_mixed"] {
        for repeat in 1..=3 {
            let prefix = format!("twin,alloc,{case},{repeat},window,1,3,");
            let row = csv.lines().find(|row| row.starts_with(&prefix)).unwrap();
            assert!(
                row.starts_with(&format!("{prefix}0.000000,0.000000,0.000000,0.000000,,")),
                "{row}"
            );
            assert!(row.ends_with(",fail"), "{row}");
            for metric in ["alloc_op", "realloc_op", "bytes_op", "live_bytes_op"] {
                let key = format!("OVER BUDGET twin/{case}/{repeat} {metric}=");
                let failure = err.lines().find(|line| line.starts_with(&key));
                let strict =
                    case == "negative_once" || matches!(metric, "realloc_op" | "live_bytes_op");
                assert_eq!(failure.is_some(), strict, "{key}\n{err}");
                if let Some(line) = failure {
                    assert!(
                        line.contains(&format!("repeat {repeat}/3, total=")),
                        "{line}"
                    );
                    assert!(line.ends_with("median=0.000000)"), "{line}");
                }
            }
        }
    }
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

#[test]
fn realistic_workloads_respect_limits() {
    let result = Command::new(env!("CARGO_BIN_EXE_redis-budgets"))
        .arg("--workloads")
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
    #[cfg(all(feature = "views", not(feature = "competitor")))]
    for label in ["lease_renew_hit_wait", "lease_renew_miss_wait"] {
        ensure_budget(&csv, mode, label, 32);
    }
    for (label, widths) in [
        ("evalsha_3x256", &[1, 8, 64][..]),
        ("mget_128x256", &[1, 8][..]),
        ("lease_set_get_wait", &[1][..]),
    ] {
        let sequence = label.starts_with("lease");
        for &width in widths {
            for path in ["owned", "projected"] {
                if !sequence && path == "projected" && !cfg!(feature = "views") {
                    continue;
                }
                let case = format!("{label}_{path}");
                ensure_budget(&csv, mode, &case, width);
                for (name, enabled) in [
                    ("uplink", cfg!(feature = "uplink") && !sequence),
                    (
                        "transport",
                        cfg!(feature = "competitor")
                            && (!sequence || cfg!(feature = "transport-leases")),
                    ),
                ] {
                    let start = format!("{name},{mode},{case},{width},");
                    assert_eq!(
                        csv.lines()
                            .any(|row| row.starts_with(&start) && row.ends_with(",reference")),
                        enabled,
                        "{start}"
                    );
                }
            }
        }
    }
}

#[test]
fn realistic_workloads_detect_added_costs() {
    let result = Command::new(env!("CARGO_BIN_EXE_redis-budgets"))
        .arg("--negative-workloads")
        .output()
        .unwrap();
    let err = String::from_utf8(result.stderr).unwrap();
    assert_eq!(result.status.code(), Some(2), "{err}");
    let metric = if cfg!(feature = "cpu") {
        "instructions_op"
    } else {
        "bytes_op"
    };
    #[cfg(all(feature = "views", not(feature = "competitor")))]
    for label in ["lease_renew_hit_wait", "lease_renew_miss_wait"] {
        assert!(
            err.contains(&format!("OVER BUDGET twin/{label}/32 {metric}=")),
            "{err}"
        );
        if !cfg!(feature = "cpu") {
            assert!(
                err.contains(&format!("OVER BUDGET twin/{label}/32 alloc_op=")),
                "{err}"
            );
        }
    }
    for label in ["evalsha_3x256", "mget_128x256", "lease_set_get_wait"] {
        assert!(
            err.contains(&format!("OVER BUDGET twin/{label}_owned/1 {metric}=")),
            "{err}"
        );
        if !cfg!(feature = "cpu") && cfg!(feature = "views") {
            assert!(
                err.contains(&format!("OVER BUDGET twin/{label}_owned/1 alloc_op=")),
                "{err}"
            );
        }
    }
}

#[cfg(all(feature = "views", not(feature = "cpu")))]
#[test]
fn cold_trace_counts_open_and_every_window_before_steady_state() {
    let result = Command::new(env!("CARGO_BIN_EXE_redis-budgets"))
        .arg("--cold")
        .output()
        .unwrap();
    let csv = String::from_utf8(result.stdout).unwrap();
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(result.status.success(), "{stderr}\n{csv}");
    let row = |driver, case, width, stage| {
        let key = format!("{driver},alloc,cold_{case}_{stage},{width},window,1,1,");
        let mut rows = csv.lines().filter(|row| row.starts_with(&key));
        let record = rows.next().unwrap_or_else(|| panic!("missing {key}"));
        assert!(rows.next().is_none(), "duplicate {key}");
        record
    };
    for (driver, case, width) in [
        ("control", "mpsc_80", 1),
        ("control", "mpsc_word", 1),
        ("twin", "lane_get", 1),
        ("twin", "lane_projected", 1),
        ("twin", "lane_get", 64),
        ("twin", "lane_projected", 64),
        ("twin", "pipeline_get", 64),
        ("twin", "pipeline_projected", 64),
        ("twin", "evalsha_3x256_owned", 1),
        ("twin", "evalsha_3x256_projected", 1),
        ("twin", "mget_128x256_owned", 1),
        ("twin", "mget_128x256_projected", 1),
    ] {
        if !case.starts_with("pipeline") {
            let open = row(driver, case, width, "open");
            for i in [7, 9, 10] {
                let n: f64 = open.split(',').nth(i).unwrap().parse().unwrap();
                assert!(n > 0.0, "empty setup {open}");
            }
        }
        for stage in ["first", "2_8", "9_32", "33", "34_64", "held_64", "after_8"] {
            assert!(row(driver, case, width, stage).ends_with(",reference"));
        }
        let verdict = if driver == "control" {
            ",reference"
        } else {
            ",pass"
        };
        assert!(row(driver, case, width, "after_64").ends_with(verdict));
    }
    row("twin", "lane_get", 1, "held_after_watchdog");
    row("twin", "lane_get", 1, "resume");
}
