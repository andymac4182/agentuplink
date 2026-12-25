//! `tunnel-exit-node` in `cloudflared`'s place, as T3 Code runs it.

#![cfg(feature = "t3-connect")]

use std::process::{Command, Output, Stdio};

fn run(args: &[&str], token: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tunnel-exit-node"))
        .args(args)
        .env("TUNNEL_TOKEN", token)
        .stdin(Stdio::null())
        .output()
        .expect("run tunnel-exit-node")
}

#[test]
fn version_names_a_cloudflared_release_and_the_flag_does_not() {
    let version = run(&["version"], "");
    assert!(version.status.success());
    let version = String::from_utf8(version.stdout).expect("version");
    assert!(
        version.contains(tunnel_exit_node::t3_connect::CLOUDFLARED_COMPAT_VERSION),
        "{version}"
    );
    let own = run(&["--version"], "");
    assert_eq!(
        own.stdout,
        concat!("tunnel-exit-node ", env!("CARGO_PKG_VERSION"), "\n").as_bytes()
    );
}

#[test]
fn a_command_line_t3_code_does_not_use_is_a_usage_error() {
    for args in [
        &["tunnel", "login"][..],
        &["tunnel", "--token", "abc", "run"],
        &["version", "--short"],
    ] {
        let output = run(args, "");
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(!String::from_utf8_lossy(&output.stderr).contains("abc"));
    }
}

/// A token of another server cannot be repaired here.  T3 Code asks for a new
/// one once it has read the line four times from one process.
#[test]
fn another_servers_token_is_reported_as_t3_code_counts_it() {
    let token = "not-a-token-of-this-server";
    let output = run(
        &[
            "tunnel",
            "--no-autoupdate",
            "--metrics",
            "127.0.0.1:0",
            "run",
        ],
        token,
    );
    assert_eq!(output.status.code(), Some(1));
    let log = String::from_utf8(output.stderr).expect("log");
    assert!(log.matches("Unauthorized: Invalid tunnel secret").count() >= 4);
    assert!(!log.contains(token), "{log}");
}
