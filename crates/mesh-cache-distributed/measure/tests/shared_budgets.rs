#![cfg(feature = "peak-allocation")]

use std::{
    collections::BTreeSet,
    process::{Command, Output},
};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mesh-shared-budgets"))
        .env("AGENT_UPLINK_REVISION", "test-revision")
        .env("AGENT_UPLINK_TOOLCHAIN", "rustc test")
        .env("AGENT_UPLINK_VARIANT", "test")
        .env("AGENT_UPLINK_MATCH_ID", "mesh-allocation-test")
        .args(args)
        .output()
        .unwrap()
}

fn scenario(line: &str) -> &str {
    let value = line
        .split_once("\"scenario\":\"")
        .expect("scenario field")
        .1;
    value.split_once('"').expect("closed scenario field").0
}

#[test]
fn shared_mesh_operations_emit_complete_qualification_rows() {
    let result = run(&[]);
    assert!(
        result.status.success(),
        "status {}\n{}\n{}",
        result.status,
        String::from_utf8_lossy(&result.stderr),
        String::from_utf8_lossy(&result.stdout)
    );
    let output = std::str::from_utf8(&result.stdout).unwrap();
    let lines = output.lines().collect::<Vec<_>>();
    let cases = lines
        .iter()
        .map(|line| scenario(line))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        cases,
        BTreeSet::from([
            "warm_cache_hit_64",
            "warm_cache_hit_16384",
            "peer_body_handoff_64",
            "peer_body_handoff_16384",
            "coordination_read_published_64",
        ])
    );
    assert_eq!(lines.len(), 5);
    for line in lines {
        assert!(line.contains("\"schema_version\":1"), "{line}");
        assert!(line.contains("\"revision\":\"test-revision\""), "{line}");
        assert!(line.contains("\"toolchain\":\"rustc test\""), "{line}");
        assert!(line.contains("\"seed\":741"), "{line}");
        assert!(line.contains("\"units\":\"operation\""), "{line}");
        assert!(
            line.contains("\"load\":{\"offered\":49152,\"completed\":49152,\"concurrency\":1,"),
            "{line}"
        );
        assert!(
            line.contains("\"success_count\":49152,\"failure_count\":0"),
            "{line}"
        );
        for metric in [
            "allocations_per_operation",
            "reallocations_per_operation",
            "requested_bytes_per_operation",
            "net_live_delta_bytes_per_operation",
            "peak_extra_live_bytes",
            "retained_buffer_bytes",
            "allocations_by_repeat",
            "peak_extra_live_bytes_by_repeat",
        ] {
            assert!(line.contains(&format!("\"{metric}\":")), "{line}");
        }
        assert!(line.contains("\"verdict\":\"passed\""), "{line}");
    }
}

#[test]
fn one_allocation_control_fails_the_zero_allocation_cache_limit() {
    let result = run(&["--negative-control"]);
    assert!(
        result.status.success(),
        "status {}\n{}\n{}",
        result.status,
        String::from_utf8_lossy(&result.stderr),
        String::from_utf8_lossy(&result.stdout)
    );
    let output = std::str::from_utf8(&result.stdout).unwrap();
    let rows = output.lines().collect::<Vec<_>>();
    let control = rows
        .iter()
        .find(|line| scenario(line) == "warm_cache_hit_64")
        .unwrap();
    assert!(control.contains("\"verdict\":\"failed\""), "{control}");
    assert!(control.contains("allocation limit 0"), "{control}");
    assert!(
        control.contains("\"allocations_by_repeat\":\"1,0,0\""),
        "{control}"
    );
    assert!(
        control.contains("\"net_live_delta_bytes_per_operation\":\"0.000000\""),
        "{control}"
    );
    assert!(
        control.contains("\"peak_extra_live_bytes_by_repeat\":\"64,0,0\""),
        "{control}"
    );
    assert!(
        rows.iter()
            .filter(|line| scenario(line) != "warm_cache_hit_64")
            .all(|line| line.contains("\"verdict\":\"passed\""))
    );
}

#[test]
fn invalid_arguments_do_not_emit_a_passing_report() {
    let result = run(&["--unknown"]);
    assert_eq!(result.status.code(), Some(1));
    assert!(std::str::from_utf8(&result.stdout).unwrap().is_empty());
    assert!(
        std::str::from_utf8(&result.stderr)
            .unwrap()
            .contains("usage: mesh-shared-budgets")
    );
}
