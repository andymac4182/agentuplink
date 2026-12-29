#![cfg(feature = "cpu")]

use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mesh-shared-budgets"))
        .env("AGENT_UPLINK_REVISION", "test-revision")
        .env("AGENT_UPLINK_TOOLCHAIN", "rustc test")
        .env("AGENT_UPLINK_HOST", "cpu-test-host")
        .env("AGENT_UPLINK_VARIANT", "candidate")
        .env("AGENT_UPLINK_MATCH_ID", "mesh-cpu-test")
        .args(args)
        .output()
        .unwrap()
}

#[cfg(target_os = "macos")]
#[test]
fn shared_cpu_records_bind_instruction_cost_to_verified_operations() {
    let result = run(&[]);
    assert!(
        result.status.success(),
        "status {}\n{}\n{}",
        result.status,
        String::from_utf8_lossy(&result.stderr),
        String::from_utf8_lossy(&result.stdout)
    );
    let rows = String::from_utf8(result.stdout).unwrap();
    assert_eq!(rows.lines().count(), 5);
    let expected_profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    for row in rows.lines() {
        assert!(row.contains("\"features\":[\"cpu\"]"), "{row}");
        assert!(
            row.contains(&format!("\"build_profile\":\"{expected_profile}\"")),
            "{row}"
        );
        assert!(row.contains("\"cpu_status\":\"measured\""), "{row}");
        assert!(
            row.contains("\"cpu_unit\":\"retired_instructions\""),
            "{row}"
        );
        assert!(row.contains("\"cpu_sample_count\":\"5\""), "{row}");
        assert!(
            row.contains("\"cpu_operations_per_repeat\":\"16384\""),
            "{row}"
        );
        assert!(
            row.contains("\"cpu_verified_operations\":\"81920\""),
            "{row}"
        );
        assert!(row.contains("\"cpu_client_included\":\"yes;"), "{row}");
        assert!(row.contains("\"cpu_fixture_included\":\"yes;"), "{row}");
        assert!(row.contains("\"cpu_server_included\":\"no;"), "{row}");
        assert!(
            row.contains("\"cpu_cost_median_per_verified_operation\":\""),
            "{row}"
        );
        assert!(!row.contains("\"allocations_per_operation\":"), "{row}");
    }
}

#[cfg(not(target_os = "macos"))]
#[test]
fn unsupported_cpu_counter_is_reported_without_fake_samples() {
    let result = run(&[]);
    assert!(
        result.status.success(),
        "status {}\n{}\n{}",
        result.status,
        String::from_utf8_lossy(&result.stderr),
        String::from_utf8_lossy(&result.stdout)
    );
    let rows = String::from_utf8(result.stdout).unwrap();
    assert_eq!(rows.lines().count(), 5);
    for row in rows.lines() {
        assert!(row.contains("\"cpu_status\":\"unsupported\""), "{row}");
        assert!(row.contains("\"cpu_sample_count\":\"0\""), "{row}");
        assert!(
            row.contains("\"cpu_operations_per_repeat\":\"16384\""),
            "{row}"
        );
        assert!(
            row.contains("\"cpu_verified_operations\":\"81920\""),
            "{row}"
        );
        assert!(
            row.contains("\"cpu_cost_median_per_verified_operation\":\"none\""),
            "{row}"
        );
        assert!(row.contains("\"cpu_reason\":"), "{row}");
        assert!(!row.contains("\"cpu_total_by_repeat\":\"0"), "{row}");
        assert!(!row.contains("\"allocations_per_operation\":"), "{row}");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn added_cpu_work_control_is_detected_without_allocation_instrumentation() {
    let result = run(&["--negative-control"]);
    assert!(
        result.status.success(),
        "status {}\n{}\n{}",
        result.status,
        String::from_utf8_lossy(&result.stderr),
        String::from_utf8_lossy(&result.stdout)
    );
    let rows = String::from_utf8(result.stdout).unwrap();
    let control = rows
        .lines()
        .find(|row| row.contains("\"scenario\":\"warm_cache_hit_64\""))
        .unwrap();
    assert!(control.contains("\"verdict\":\"failed\""), "{control}");
    assert!(control.contains("CPU work control detected"), "{control}");
    assert!(control.contains("\"cpu_status\":\"measured\""), "{control}");
    assert!(control.contains("\"cpu_sample_count\":\"5\""), "{control}");
    assert!(
        !control.contains("\"allocations_per_operation\":"),
        "{control}"
    );
    assert!(
        rows.lines()
            .filter(|row| !row.contains("\"scenario\":\"warm_cache_hit_64\""))
            .all(|row| row.contains("\"verdict\":\"passed\""))
    );
}
