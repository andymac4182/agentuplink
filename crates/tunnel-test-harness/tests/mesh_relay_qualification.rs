//! Bind the integration plan's exact selectors to M7's production commands.
//!
//! Run the actual binary so the gate keeps each command's evidence validator,
//! failure status, deadlines and shutdown path. The gate captures the test
//! result, never the child process's output. Use a disposable loopback Redis
//! and build the matching workspace binaries before running these tests.

#![cfg(unix)]

use std::{net::SocketAddr, process::Command};

fn run_gate(command: &str, marker: &str) {
    let url = std::env::var("TEST_REDIS_URL").expect("disposable TEST_REDIS_URL required");
    let address = url
        .strip_prefix("redis://")
        .and_then(|value| {
            value
                .strip_suffix('/')
                .unwrap_or(value)
                .parse::<SocketAddr>()
                .ok()
        })
        .expect("expected a disposable redis://<loopback-ip>:<port>/ service");
    assert!(address.ip().is_loopback(), "refusing non-loopback Redis");

    let output = Command::new(env!("CARGO_BIN_EXE_tunnel-test-harness"))
        .arg(command)
        .output()
        .expect("start the production acceptance command");
    assert!(
        output.status.success(),
        "{command} failed: {}",
        output.status
    );
    // In particular, a successful usage message must not count as evidence.
    assert!(
        output
            .stdout
            .split(|byte| *byte == b'\n')
            .any(|line| line.starts_with(marker.as_bytes())),
        "{command} did not report its validated result"
    );
}

#[test]
#[ignore = "requires disposable TEST_REDIS_URL and matching workspace binaries"]
fn production_forwarding() {
    run_gate("verify-m7-production", "M7 production passed:");
}

#[test]
#[ignore = "requires disposable TEST_REDIS_URL and matching workspace binaries"]
fn cancellation_under_pressure() {
    run_gate("verify-m7-pressure", "M7 pressure passed:");
}

#[test]
#[ignore = "requires disposable TEST_REDIS_URL and matching workspace binaries"]
fn pin_withdrawal_during_rotation() {
    run_gate("verify-m7-key-rotation", "M7 key rotation passed:");
}

#[test]
#[ignore = "requires disposable TEST_REDIS_URL and matching workspace binaries"]
fn one_way_recovery_and_owner_fencing() {
    run_gate(
        "verify-m7-owner-lease-expiry",
        "M7 owner lease expiry passed:",
    );
}

#[test]
#[ignore = "requires disposable TEST_REDIS_URL and matching workspace binaries"]
fn owner_loss_after_effect() {
    run_gate(
        "verify-m7-owner-loss-effect",
        "M7 owner-loss effect passed:",
    );
}

#[test]
#[ignore = "requires disposable TEST_REDIS_URL and matching workspace binaries"]
fn admission_before_dispatch() {
    run_gate(
        "verify-m7-admission-framing",
        "M7 admission framing passed:",
    );
}
