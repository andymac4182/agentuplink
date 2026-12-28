//! `tunnel-exit-node connector` as a program that starts it sees it.

use std::{
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use serde_json::{Value, json};

fn connector() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tunnel-exit-node"));
    command.arg("connector");
    for name in [
        "RELAY_CONNECTOR_TOKEN",
        "RELAY_CONNECTOR_STATE_DIR",
        "RELAY_CONNECTOR_PROXY",
        "RELAY_CONNECTOR_SEALED",
        "RELAY_CONNECTOR_SEALED_ORIGIN",
        "RELAY_CONNECTOR_DIRECT",
        "RELAY_CONNECTOR_DIRECT_FROM",
        "RELAY_CONNECTOR_DIRECT_AT",
        "NODE_EXTRA_CA_CERTS",
    ] {
        command.env_remove(name);
    }
    command
}

#[test]
fn a_new_join_rejects_direct_without_sealing_before_enrolling() {
    let home = tempfile::tempdir().unwrap();
    for sealed in [&[][..], &["--sealed", "off"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_tunnel-exit-node"))
            .env("AGENT_UPLINK_HOME", home.path())
            .env_remove("RELAY_CONNECTOR_PROXY")
            .env_remove("NODE_EXTRA_CA_CERTS")
            .args([
                "join",
                "https://127.0.0.1:0",
                "--name",
                "app",
                "--to",
                "3000",
            ])
            .args(sealed)
            .args(["--direct", "ask"])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("--direct needs --sealed"));
        assert!(!home.path().join("addresses/127.0.0.1_0/app").exists());
    }
}

#[test]
fn asking_by_environment_also_requires_sealing() {
    let home = tempfile::tempdir().unwrap();
    for mode in [None, Some("off")] {
        let mut command = connector();
        if let Some(mode) = mode {
            command.env("RELAY_CONNECTOR_SEALED", mode);
        }
        let output = command
            .arg("--stop-on-stdin-close")
            .env("AGENT_UPLINK_HOME", home.path())
            .env("RELAY_CONNECTOR_STATE_DIR", home.path())
            .env("RELAY_CONNECTOR_TOKEN", "synthetic")
            .env("RELAY_CONNECTOR_DIRECT", "ask")
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("RELAY_CONNECTOR_DIRECT needs RELAY_CONNECTOR_SEALED")
        );
    }
}

#[test]
fn it_says_which_protocol_it_speaks() {
    let output = connector().arg("--version").output().expect("run");
    assert!(output.status.success());
    let answer: Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert_eq!(answer["protocol"], 1);
    assert_eq!(answer["version"], env!("CARGO_PKG_VERSION"));
}

#[test]
fn it_needs_a_token_and_a_place_for_its_key() {
    let output = connector().output().expect("run");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty(), "standard output has only events");
    let error = String::from_utf8(output.stderr).expect("text");
    assert!(error.contains("RELAY_CONNECTOR_TOKEN"), "{error}");
}

/// A token of something else is refused once, without a restart loop, and
/// closing standard input ends the program.
#[test]
fn a_foreign_token_is_rejected_and_the_program_waits_to_be_stopped() {
    let home = tempfile::tempdir().expect("directory");
    let mut child = connector()
        .arg("--stop-on-stdin-close")
        .env("RELAY_CONNECTOR_TOKEN", "eyJhIjoiYiJ9")
        .env("RELAY_CONNECTOR_STATE_DIR", home.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let mut next = || -> Value {
        let line = lines.next().expect("a line").expect("text");
        serde_json::from_str(&line).expect("JSON")
    };
    assert_eq!(next()["event"], "started");
    assert_eq!(
        next(),
        json!({ "event": "rejected", "code": "token_unknown" })
    );
    assert!(child.try_wait().expect("status").is_none());

    drop(child.stdin.take());
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().expect("status") {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("the connector outlived its standard input");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success(), "{status}");
}
