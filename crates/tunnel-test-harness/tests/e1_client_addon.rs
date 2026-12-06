//! Task row E1-09: the contract `@agentuplink/client-napi` gives a host
//! application, checked from plain Node with no relay at all.
//!
//! Run it (an explicit gate: it needs `node` and a built addon):
//!
//! ```sh
//! CARGO_PROFILE_DEV_STRIP=none cargo build --locked -p client-napi
//! CARGO_PROFILE_DEV_STRIP=none cargo test --locked -p tunnel-test-harness \
//!     --test e1_client_addon -- --ignored --nocapture
//! ```
//!
//! Each case assembles the package as an application installs it
//! (`node_modules/@agentuplink/client-napi`, the native library beside its
//! `index.js`), copies the scenario scripts of `tests/e1_client_addon` next
//! to it, and runs one with `node`.  The scenario asserts; exit status 0 and
//! its last line `ok` are the verdict.  The "relay" is a loopback port that
//! either refuses connections (every attempt fails at once, so the
//! supervisor backs off) or accepts them and never answers (the attempt
//! hangs in the TLS handshake).
//!
//! Every certificate and key is generated at test time.
#![cfg(unix)]

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use tokio::{net::TcpListener, process::Command, time::timeout};
use tunnel_test_harness::{FixturePki, FixtureTopology, node_addon::install_client_addon_package};

/// The bound on one scenario; `kill_on_drop` ends a node that outlives it.
const SCENARIO_BOUND: Duration = Duration::from_secs(90);

/// The client addon `cargo build -p client-napi` left beside this test's
/// `deps` directory.
fn client_addon() -> PathBuf {
    let executable = env::current_exe().expect("test executable");
    let profile = executable
        .parent()
        .and_then(Path::parent)
        .expect("test target directory");
    let path = profile.join(format!(
        "{}client_napi{}",
        env::consts::DLL_PREFIX,
        env::consts::DLL_SUFFIX
    ));
    assert!(
        path.is_file(),
        "{} is not built: run `CARGO_PROFILE_DEV_STRIP=none cargo build --locked -p client-napi` first",
        path.display()
    );
    path
}

/// What stands where the relay would.
enum Relay {
    /// A port nothing listens on: every connect attempt is refused at once.
    Refusing,
    /// A listener that accepts and never answers: the attempt hangs.
    Silent,
}

/// Run `tests/e1_client_addon/<scenario>.js` under plain Node and return
/// what it printed, once it exited 0 with `ok` as its last line.
///
/// `reconnect_ms` is the profile's `initial_delay_ms` and `max_delay_ms`.
async fn run_scenario(
    scenario: &str,
    relay: Relay,
    reconnect_ms: u64,
    node_arguments: &[&str],
    environment: &[(&str, &str)],
) -> String {
    let pki = FixturePki::new().expect("PKI");
    let topology = FixtureTopology::new(&pki).expect("topology");
    let device = &topology.devices_a[0];
    let service = topology.service_ids[&device.id];

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let _held = match relay {
        Relay::Refusing => {
            drop(listener);
            None
        }
        Relay::Silent => Some(tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        })),
    };

    let work = tempfile::tempdir().expect("work directory");
    let root = work.path();
    install_client_addon_package(root, &client_addon()).expect("assemble the package");
    let scripts = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/e1_client_addon");
    for entry in fs::read_dir(&scripts).expect("scenario scripts") {
        let entry = entry.expect("scenario script");
        fs::copy(entry.path(), root.join(entry.file_name())).expect("copy a scenario script");
    }
    let write = |name: &str, contents: &str| {
        let path = root.join(name);
        fs::write(&path, contents).expect("fixture file");
        path
    };
    let profile = write(
        "profile.toml",
        &format!(
            "device_id = \"{id}\"\nrelay_url = \"wss://localhost:{port}/tunnel/v1/tunnel/control\"\n\
             client_cert = \"unused-device-cert.pem\"\nprivate_key = \"unused-device-key.pem\"\nserver_ca = \"unused-server-ca.pem\"\n\n\
             [connection]\ndevice_auth = \"key-proof\"\n\n\
             [reconnect]\ninitial_delay_ms = {reconnect_ms}\nmax_delay_ms = {reconnect_ms}\n\n\
             [exports.{service}]\ntype = \"echo\"\n",
            id = device.id,
        ),
    );
    let certificate = write("device-cert.pem", &device.certificate.certificate_pem);
    let key = write("device-key.pem", &device.certificate.private_key_pem);
    let server_ca = write("server-ca.pem", &pki.server_ca.certificate_pem);

    let mut command = Command::new(env::var("NODE_BIN").unwrap_or_else(|_| "node".to_owned()));
    command
        .args(node_arguments)
        .arg(root.join(format!("{scenario}.js")))
        .current_dir(root)
        .env("PROFILE_PATH", profile)
        .env("DEVICE_CERT_PATH", certificate)
        .env("DEVICE_KEY_PATH", key)
        .env("SERVER_CA_PATH", server_ca)
        .envs(environment.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let output = timeout(SCENARIO_BOUND, command.output())
        .await
        .unwrap_or_else(|_| panic!("{scenario}: node did not exit within {SCENARIO_BOUND:?}"))
        .expect("run node");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr);
    eprintln!(
        "[{scenario}] status {:?}\n[{scenario}] stdout:\n{stdout}[{scenario}] stderr:\n{stderr}",
        output.status
    );
    assert!(
        output.status.success(),
        "{scenario}: node exited {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    assert_eq!(
        stdout.lines().last(),
        Some("ok"),
        "{scenario}: the scenario did not reach its end\nstdout:\n{stdout}"
    );
    stdout
}

/// The shipped entry point loads the library beside it and nothing else: a
/// variable in the application's environment cannot name another one.
#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn the_package_loads_only_the_library_beside_it() {
    run_scenario(
        "loads_own_binary",
        Relay::Refusing,
        100,
        &[],
        &[
            ("CLIENT_NAPI_BINARY", "/nonexistent/e1-09/planted.node"),
            ("CLIENT_NAPI_DIR", "/nonexistent/e1-09/planted"),
        ],
    )
    .await;
}

/// A host callback that throws, or rejects, does not end the process or the
/// client; each error is reported as a process warning.
#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn a_throwing_event_callback_does_not_take_the_client_down() {
    run_scenario("throwing_callback", Relay::Refusing, 100, &[], &[]).await;
}

/// `stop()` during the first connect attempt: `wait()` resolves, after a
/// final `stopped` event.
#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn stop_during_a_connect_attempt_resolves_wait_after_a_stopped_event() {
    run_scenario(
        "stop_offline",
        Relay::Silent,
        100,
        &[],
        &[("STOP_DURING", "connect")],
    )
    .await;
}

/// `stop()` during the wait to reconnect: the same.
#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn stop_during_backoff_resolves_wait_after_a_stopped_event() {
    run_scenario(
        "stop_offline",
        Relay::Refusing,
        60_000,
        &[],
        &[("STOP_DURING", "backoff")],
    )
    .await;
}

/// A terminal cause rejects `wait()` with the cause code as `error.code`,
/// and `startClient` throws with one.
#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn a_terminal_cause_rejects_wait_with_its_cause_code() {
    run_scenario("terminal_code", Relay::Refusing, 100, &[], &[]).await;
}

/// Collecting the JavaScript `Client` nobody kept does not stop the device.
#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn collecting_an_unreferenced_client_does_not_stop_it() {
    run_scenario(
        "dropped_reference",
        Relay::Refusing,
        100,
        &["--expose-gc"],
        &[],
    )
    .await;
}

/// A blocked JavaScript thread holds a bounded number of events in native
/// memory; drops are counted and the newest events survive.
#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn a_blocked_javascript_thread_holds_a_bounded_number_of_events() {
    let passed = run_scenario(
        "blocked_thread",
        Relay::Refusing,
        100,
        &[],
        &[("BLOCK_MS", "10000")],
    )
    .await;
    assert!(passed.contains("\"capacity\":"), "{passed}");
}

/// Once the client has ended the addon holds nothing: plain Node exits by
/// itself, with no `process.exit()`.
#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn node_exits_by_itself_once_the_client_has_ended() {
    let printed = run_scenario("exits_by_itself", Relay::Refusing, 60_000, &[], &[]).await;
    assert!(printed.contains("\"exitedAt\":"), "{printed}");
}
