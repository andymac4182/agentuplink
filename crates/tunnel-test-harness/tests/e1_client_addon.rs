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
//! hangs in the TLS handshake), or one of the small TLS stand-ins of
//! [`Relay`]: none of them is a relay, and none admits a device.
//!
//! Every certificate and key is generated at test time.
#![cfg(unix)]

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use futures_util::SinkExt;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::Command,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::{
    Message,
    handshake::server::{Request, Response},
};
use tunnel_test_harness::{
    CertificateProfile, FixturePki, FixtureTopology, node_addon::install_client_addon_package,
};

/// The bound on one scenario; `kill_on_drop` ends a node that outlives it.
const SCENARIO_BOUND: Duration = Duration::from_secs(90);

/// The client addon `cargo build -p client-napi` left in Cargo's active
/// profile directory.  The compile-time Cargo path remains stable when the
/// test executable itself lives under `target/<profile>/build/.../out`.
fn client_addon() -> PathBuf {
    let profile = Path::new(env!("CARGO_BIN_EXE_tunnel-test-harness"))
        .parent()
        .expect("Cargo harness profile directory");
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
    /// A TLS endpoint whose certificate chains to an authority the device
    /// does not trust: what a captive portal, a TLS-inspecting network or a
    /// load balancer's default certificate presents.
    Untrusted,
    /// An endpoint that answers every ClientHello with a fatal
    /// `protocol_version` alert: a terminator without TLS 1.3.
    Tls12Only,
    /// A trusted TLS endpoint that upgrades the device socket and then
    /// sends a binary frame where the key-proof challenge belongs: a
    /// connection routed to something that is not this relay.
    Misrouted,
    /// A trusted TLS endpoint that answers the upgrade with this status and
    /// `Retry-After` value, and no relay error body.
    Busy(u16, &'static str),
}

/// Serve `relay` on `listener` until the test ends.
fn stand_in(relay: &Relay, listener: TcpListener, pki: &FixturePki) {
    let acceptor = |pki: &FixturePki| {
        let server = pki.issue_server("localhost").expect("server certificate");
        TlsAcceptor::from(
            tunnel_transport::load_server_config_from_pem(
                server.certificate_pem.as_bytes(),
                server.private_key_pem.as_bytes(),
                None,
            )
            .expect("stand-in TLS"),
        )
    };
    match *relay {
        Relay::Refusing => drop(listener),
        Relay::Silent => {
            tokio::spawn(async move {
                let mut held = Vec::new();
                while let Ok((stream, _)) = listener.accept().await {
                    held.push(stream);
                }
            });
        }
        Relay::Untrusted => {
            // Another authority entirely: the device's `serverCaPem` is not it.
            let acceptor = acceptor(&FixturePki::new().expect("another PKI"));
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let _ = acceptor.accept(stream).await;
                    });
                }
            });
        }
        Relay::Tls12Only => {
            tokio::spawn(async move {
                while let Ok((mut client, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        let mut hello = [0u8; 4096];
                        if client.read(&mut hello).await.is_err() {
                            return;
                        }
                        // Alert record, TLS 1.2 record version, fatal(2),
                        // protocol_version(70).
                        let _ = client
                            .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46])
                            .await;
                        let _ = client.shutdown().await;
                    });
                }
            });
        }
        Relay::Misrouted => {
            let acceptor = acceptor(pki);
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    tokio::spawn(misrouted(acceptor, stream));
                }
            });
        }
        Relay::Busy(status, retry_after) => {
            let acceptor = acceptor(pki);
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(mut stream) = acceptor.accept(stream).await else {
                            return;
                        };
                        let mut head = Vec::new();
                        let mut byte = [0u8; 1];
                        while !head.ends_with(b"\r\n\r\n") && head.len() < 16 * 1024 {
                            if stream.read_exact(&mut byte).await.is_err() {
                                return;
                            }
                            head.push(byte[0]);
                        }
                        let answer = format!(
                            "HTTP/1.1 {status} Busy\r\nRetry-After: {retry_after}\r\n\
                             Content-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(answer.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    });
                }
            });
        }
    }
}

/// Upgrade the device socket with whatever subprotocol it offered, then
/// send a binary frame where the key-proof challenge belongs.
// The handshake callback's error type is tungstenite's, not ours.
#[allow(clippy::result_large_err)]
async fn misrouted(acceptor: TlsAcceptor, stream: TcpStream) {
    let Ok(stream) = acceptor.accept(stream).await else {
        return;
    };
    let select = |request: &Request, mut response: Response| {
        if let Some(offered) = request.headers().get("sec-websocket-protocol") {
            response
                .headers_mut()
                .insert("sec-websocket-protocol", offered.clone());
        }
        Ok(response)
    };
    let Ok(mut socket) = tokio_tungstenite::accept_hdr_async(stream, select).await else {
        return;
    };
    let _ = socket
        .send(Message::Binary(b"not this relay".to_vec().into()))
        .await;
    // Leave the socket open: the client must not wait for a close.
    tokio::time::sleep(Duration::from_secs(30)).await;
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
    stand_in(&relay, listener, &pki);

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
    if scenario == "preflight" {
        let edge = FixturePki::new_classical().expect("CloudFront compatibility PKI");
        write("edge-ca.pem", &edge.server_ca.certificate_pem);
        let mut future = CertificateProfile::device(device.tenant_id, device.id);
        future.validity.not_before += time::Duration::minutes(10);
        for (name, material) in [
            ("edge", edge.issue_device(device.tenant_id, device.id)),
            ("next", pki.issue_device(device.tenant_id, device.id)),
            (
                "expired",
                pki.issue_expired_device(device.tenant_id, device.id),
            ),
            ("future", pki.issue(future)),
            (
                "wrong-role",
                pki.issue_wrong_role_device(device.tenant_id, device.id),
            ),
        ] {
            let material = material.expect("replacement fixture");
            write(&format!("{name}-cert.pem"), &material.certificate_pem);
            write(&format!("{name}-key.pem"), &material.private_key_pem);
        }
    }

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
    // A panic in one of the addon's tasks is caught by its runtime: the
    // scenario can still exit 0 and print `ok` (task row E1-64).  No
    // scenario here expects one, so a panic message on stderr fails it.
    assert!(
        !stderr.contains("panicked at"),
        "{scenario}: a native task panicked\nstderr:\n{stderr}"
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

/// The relay's certificate does not validate -- a captive portal, a
/// TLS-inspecting network, a load balancer's default certificate: retried
/// at the policy's maximum with its own code, never terminal.
#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn an_untrusted_relay_certificate_is_retried_at_the_maximum_backoff() {
    run_scenario(
        "retried_with_code",
        Relay::Untrusted,
        100,
        &[],
        &[("EXPECT_CODE", "RELAY_UNTRUSTED"), ("EXPECT_DELAY", "max")],
    )
    .await;
}

/// A terminator without TLS 1.3 under the key-proof profile: the same.
#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn a_terminator_without_tls_1_3_is_retried_at_the_maximum_backoff() {
    run_scenario(
        "retried_with_code",
        Relay::Tls12Only,
        100,
        &[],
        &[
            ("EXPECT_CODE", "TLS_VERSION_UNSUPPORTED"),
            ("EXPECT_DELAY", "max"),
        ],
    )
    .await;
}

/// A connection that reached something other than this relay -- a frame
/// that is not the key-proof challenge -- is retried, not terminal.
#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn an_unexpected_key_proof_frame_is_retried() {
    run_scenario(
        "retried_with_code",
        Relay::Misrouted,
        100,
        &[],
        &[("EXPECT_CODE", "TRANSPORT_ERROR")],
    )
    .await;
}

/// `Retry-After` on a `429` or a `503` upgrade answer, with no relay error
/// body, is a floor on the wait before the next attempt.
#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn retry_after_on_a_429_or_503_upgrade_answer_is_honoured() {
    for status in [429, 503] {
        run_scenario(
            "retried_with_code",
            Relay::Busy(status, "2"),
            100,
            &[],
            &[
                ("EXPECT_CODE", "TRANSPORT_ERROR"),
                ("EXPECT_DELAY", "hint:2000"),
            ],
        )
        .await;
    }
}

/// `stop()` twice is one ordered stop; `abort()` is the explicit abandon.
#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn stop_is_idempotent_and_abort_abandons() {
    run_scenario("stop_twice", Relay::Silent, 100, &[], &[]).await;
}

/// A `Client` is single-use; a second one starts cleanly in the same process.
#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn a_second_client_starts_after_the_first_has_ended() {
    run_scenario("start_again", Relay::Refusing, 60_000, &[], &[]).await;
}

/// `reconnectNow()` cuts the wait to reconnect short, once per call.
#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn reconnect_now_cuts_the_wait_to_reconnect_short() {
    // Keep the port bound and force a long wait even on the first failure.
    // Refusing TCP gets full first-retry jitter, which can be zero.
    run_scenario("reconnect_now", Relay::Untrusted, 60_000, &[], &[]).await;
}

/// `reconnectNow()` during a connect attempt does nothing and is not kept.
#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn reconnect_now_during_a_connect_attempt_does_nothing() {
    run_scenario("reconnect_now_connecting", Relay::Silent, 60_000, &[], &[]).await;
}

/// Invalid options are `INVALID_CONFIG`, naming the key and never a
/// credential's value; an unknown key is refused.
#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn invalid_options_are_refused_as_invalid_config_naming_the_key() {
    run_scenario("validation", Relay::Refusing, 60_000, &[], &[]).await;
}

#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn native_preflight_checks_replacement_credentials_before_shutdown() {
    run_scenario("preflight", Relay::Refusing, 60_000, &[], &[]).await;
}

/// Malformed and semantically invalid profile TOML crosses the native addon
/// boundary as `INVALID_CONFIG` without a source value, key, or source-line
/// rendering.  The safe line/column is useful to a host without exposing
/// profile-controlled text.
#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn profile_errors_are_redacted_with_stable_locations_and_codes() {
    run_scenario("profile_errors", Relay::Refusing, 60_000, &[], &[]).await;
}

/// The final `stopped` event is delivered, before `wait()` settles, while a
/// slow callback has the native queues full.
#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn the_final_event_is_delivered_under_a_slow_callback() {
    let printed = run_scenario("final_event", Relay::Refusing, 100, &[], &[]).await;
    assert!(printed.contains("\"dropped\":"), "{printed}");
}

/// `process.exit()` during a connect attempt -- a hung TLS handshake, a
/// blackholed address, an unresolvable name -- ends the process promptly.
#[tokio::test]
#[ignore = "needs node and a built client-napi; see the top of this file"]
async fn process_exit_during_a_connect_attempt_is_prompt() {
    let printed = run_scenario("exit_during_connect", Relay::Silent, 100, &[], &[]).await;
    assert_eq!(printed.matches("\"afterExit\":").count(), 3, "{printed}");
}
