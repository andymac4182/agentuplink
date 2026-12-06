//! Task row E1-15: `client-napi` inside a real Electron `utilityProcess`.
//!
//! Run it (macOS or Linux with a display; nothing is skipped silently):
//!
//! ```sh
//! (cd tests/electron-host && npm ci && node node_modules/electron/install.js)
//! CARGO_PROFILE_DEV_STRIP=none cargo build --locked -p client-napi
//! CARGO_PROFILE_DEV_STRIP=none cargo test --locked -p tunnel-test-harness \
//!     --test e1_electron_utility -- --ignored --nocapture
//! ```
//!
//! `npm ci` installs the pinned `electron` package; its `install.js` then
//! downloads the Electron binary (about 130 MB, checked against the
//! checksums in the package; about 260 MB unpacked).  The addon is the
//! ordinary `cargo build` output: it is **not** rebuilt for Electron.
//!
//! What runs:
//!
//! * the deployment of `e1_key_proof_client.rs`, in this process: one
//!   embedded relay with the memory catalog behind a TLS terminator with no
//!   client authentication, so the device proves its key in the protocol;
//! * a real **Electron** main process (`tests/electron-host/main.js`), which
//!   creates no window, forks one `utilityProcess`
//!   (`tests/electron-host/utility.js`) and hands it the device credentials
//!   over the message port;
//! * in that utility process, the client addon, which dials the relay.
//!
//! What must hold: the addon loads in the utility process of the pinned
//! Electron; the supervisor reaches `ready` and the status snapshot says so;
//! events and status cross the message port to the main process; a consumer
//! echo through the relay is answered by the device in the utility process;
//! `stop()` ends the supervisor in order and the utility process exits 0;
//! Electron then exits 0 by itself, and no process of the run is left.
//!
//! Every certificate and key is generated at test time.  A hard timeout in
//! `main.js` and a process-group kill here bound the run.
//!
//! Verified on macOS only, where Electron needs a login session but no
//! window.  A Linux host without a display would need `xvfb-run -a` in front
//! of the command, or `E1_ELECTRON_ARGS="--ozone-platform=headless"` (this
//! variable's words are passed to Electron before the application path), and
//! `--no-sandbox` where unprivileged user namespaces are restricted.  None
//! of that has been run.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::{
    env, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use rustix::process::{Pid, Signal, kill_process_group, test_kill_process};
use serde_json::Value;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    process::{Child, ChildStdin, Command},
    sync::mpsc,
    time::{sleep, timeout},
};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tunnel_catalog::{ApprovedJwk, Catalog, MemoryCatalog, OidcConfig, OidcVerifier};
use tunnel_relay::{
    DeviceKeyProofConfig, EmbeddedIngress, EmbeddedOptions, ListenerSocketOptions, Relay,
    RelayOptions, RunningRelay,
};
use tunnel_test_harness::{
    DeviceFixture, FixturePki, FixtureTopology, OidcFixture,
    node_addon::install_client_addon_package,
};

/// How long any one step may take.
const STEP: Duration = Duration::from_secs(30);
/// The hard timeout inside Electron: it kills the utility process and quits.
const ELECTRON_HARD_TIMEOUT: Duration = Duration::from_secs(90);
/// The bound on the whole scenario here; after it the process group is killed.
const SCENARIO_BOUND: Duration = Duration::from_secs(120);
const CANARY: &str = "e1-15-electron-canary:";
const PREFIX: &str = "/tunnel";

fn host_directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/electron-host")
}

/// The Electron version `tests/electron-host/package.json` pins.
fn pinned_electron_version() -> String {
    let manifest = fs::read_to_string(host_directory().join("package.json")).expect("package.json");
    let manifest: Value = serde_json::from_str(&manifest).expect("package.json is JSON");
    manifest["devDependencies"]["electron"]
        .as_str()
        .expect("an electron pin")
        .to_owned()
}

/// The installed Electron executable, or a failure that says how to install it.
fn electron_executable() -> PathBuf {
    let package = host_directory().join("node_modules/electron");
    let install = "Electron is not installed: run `(cd tests/electron-host && npm ci && node node_modules/electron/install.js)`";
    let relative = fs::read_to_string(package.join("path.txt"))
        .unwrap_or_else(|error| panic!("{install} ({}: {error})", package.display()));
    let executable = package.join("dist").join(relative.trim());
    assert!(
        executable.is_file(),
        "{install} ({} is missing)",
        executable.display()
    );
    let installed = fs::read_to_string(package.join("dist/version")).unwrap_or_default();
    assert_eq!(
        installed.trim().trim_start_matches('v'),
        pinned_electron_version(),
        "{install} (another Electron version is unpacked)"
    );
    executable
}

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

struct Deployment {
    running: RunningRelay,
    ingress: EmbeddedIngress,
    /// The TLS terminator's address: what the device dials.
    terminator: SocketAddr,
    pki: FixturePki,
    topology: FixtureTopology,
    oidc: OidcFixture,
}

/// Start an embedded relay that accepts key proofs for `localhost`, behind a
/// TLS terminator on loopback with no client authentication.
async fn deploy() -> Deployment {
    let pki = FixturePki::new().expect("PKI");
    let topology = FixtureTopology::new(&pki).expect("topology");
    let oidc = OidcFixture::new("https://issuer.e1.test/", "agent-tunnel-e1").expect("OIDC");
    let catalog = Arc::new(MemoryCatalog::new());
    catalog
        .seed_fixture(&topology.catalog_fixture(&oidc).expect("catalog fixture"))
        .await
        .expect("seed catalog");
    let verifier = Arc::new(
        OidcVerifier::new(
            OidcConfig::new(
                oidc.issuer.clone(),
                [oidc.audience.clone()],
                vec![
                    ApprovedJwk::from_rsa_pem(
                        oidc.key_id.clone(),
                        oidc.public_key_pem().as_bytes(),
                    )
                    .expect("approved key"),
                ],
            )
            .expect("OIDC config"),
        )
        .expect("verifier"),
    );
    let running = Relay::start_embedded(
        RelayOptions::new(verifier),
        catalog,
        None,
        ListenerSocketOptions::default(),
        EmbeddedOptions {
            device_key_proof: DeviceKeyProofConfig::new(
                pki.device_ca.certificate_pem.as_bytes(),
                ["localhost"],
            )
            .expect("key proof configuration"),
            path_prefix: Some(PREFIX.to_owned()),
            max_connections: 64,
        },
    )
    .await
    .expect("embedded relay");
    let ingress = running.embedded().expect("ingress").clone();

    let server = pki.issue_server("localhost").expect("server certificate");
    let tls = tunnel_transport::load_server_config_from_pem(
        server.certificate_pem.as_bytes(),
        server.private_key_pem.as_bytes(),
        None,
    )
    .expect("terminator TLS");
    let acceptor = TlsAcceptor::from(tls);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let terminator = listener.local_addr().expect("address");
    let handed = ingress.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let ingress = handed.clone();
            tokio::spawn(async move {
                if let Ok(stream) = acceptor.accept(stream).await {
                    let _ = ingress.serve_io(stream).await;
                }
            });
        }
    });
    Deployment {
        running,
        ingress,
        terminator,
        pki,
        topology,
        oidc,
    }
}

impl Deployment {
    fn device(&self) -> &DeviceFixture {
        &self.topology.devices_a[0]
    }

    fn service(&self) -> uuid::Uuid {
        self.topology.service_ids[&self.device().id]
    }

    /// The profile the application would hold: key proof, one echo export.
    /// The credential paths are required by the format and name nothing.
    fn profile(&self) -> String {
        format!(
            "device_id = \"{id}\"\nrelay_url = \"wss://localhost:{port}{PREFIX}/v1/tunnel/control\"\n\
             client_cert = \"unused-device-cert.pem\"\nprivate_key = \"unused-device-key.pem\"\nserver_ca = \"unused-server-ca.pem\"\n\n\
             [connection]\ndevice_auth = \"key-proof\"\n\n\
             [reconnect]\ninitial_delay_ms = 250\nmax_delay_ms = 2000\n\n\
             [exports.{service}]\ntype = \"echo\"\ndevice_canary = \"{CANARY}\"\n",
            id = self.device().id,
            port = self.terminator.port(),
            service = self.service(),
        )
    }

    /// One consumer echo through the relay's router.
    async fn echo(&self, body: &'static [u8]) -> (StatusCode, Vec<u8>) {
        let token = self
            .oidc
            .issue(&self.topology.consumers_a[0].name)
            .expect("consumer token");
        let request = Request::builder()
            .method("POST")
            .uri(format!(
                "{PREFIX}/v1/devices/{}/services/{}/echo",
                self.device().id,
                self.service()
            ))
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(body))
            .expect("request");
        let response = timeout(STEP, self.ingress.router().oneshot(request))
            .await
            .expect("echo answered in time")
            .expect("the router is infallible");
        let status = response.status();
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec();
        (status, body)
    }
}

/// Every process whose command line carries `marker`, as `pid command`.
fn processes_naming(marker: &str) -> Vec<String> {
    let output = std::process::Command::new("ps")
        .args(["-axww", "-o", "pid=,command="])
        .output()
        .expect("ps");
    assert!(output.status.success(), "ps failed");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.contains(marker))
        .map(|line| line.trim().to_owned())
        .collect()
}

fn alive(pid: i32) -> bool {
    Pid::from_raw(pid).is_some_and(|pid| test_kill_process(pid).is_ok())
}

/// The Electron main process and what it has printed.
struct Electron {
    child: Child,
    /// Electron runs in its own process group, so one signal ends it and
    /// every helper it started.
    group: Pid,
    stdin: Option<ChildStdin>,
    lines: mpsc::UnboundedReceiver<Value>,
    /// Every JSON line taken so far, in order.
    seen: Vec<Value>,
    started: Instant,
}

impl Drop for Electron {
    fn drop(&mut self) {
        // The bound on every failure path: a panic, the scenario timeout.
        // After an ordinary exit the group is empty and this finds nothing.
        let _ = kill_process_group(self.group, Signal::KILL);
    }
}

/// How the main process is started, beyond the fixed environment.
#[derive(Clone, Copy, Default)]
struct Launch {
    /// `START_ON_COMMAND=1`: the client starts on a `start` command, so
    /// other commands can be sent first.
    start_on_command: bool,
    /// A second instance on a directory `Electron::spawn` already prepared.
    second_instance: bool,
}

impl Electron {
    fn spawn(deployment: &Deployment, work: &Path, launch: Launch) -> Self {
        let application = work.join("app");
        let user_data = work.join("user-data");
        if !launch.second_instance {
            Self::prepare(deployment, work);
        }

        let mut command = Command::new(electron_executable());
        // Extra Chromium switches, for a host with no display; see the top.
        if let Ok(extra) = env::var("E1_ELECTRON_ARGS") {
            command.args(extra.split_whitespace());
        }
        if launch.start_on_command {
            command.env("START_ON_COMMAND", "1");
        }
        command
            .arg(&application)
            .env_remove("ELECTRON_RUN_AS_NODE")
            .env("USER_DATA_DIR", &user_data)
            .env("PROFILE_PATH", work.join("profile.toml"))
            .env("DEVICE_CERT_PATH", work.join("device-cert.pem"))
            .env("DEVICE_KEY_PATH", work.join("device-key.pem"))
            .env("SERVER_CA_PATH", work.join("server-ca.pem"))
            .env(
                "HARD_TIMEOUT_MS",
                ELECTRON_HARD_TIMEOUT.as_millis().to_string(),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true);
        Self::start(command)
    }

    /// Write the profile, the credentials and the application under `work`.
    fn prepare(deployment: &Deployment, work: &Path) {
        let write = |name: &str, contents: &str| {
            fs::write(work.join(name), contents).expect("fixture file");
        };
        let device = deployment.device();
        write("profile.toml", &deployment.profile());
        write("device-cert.pem", &device.certificate.certificate_pem);
        write("device-key.pem", &device.certificate.private_key_pem);
        write("server-ca.pem", &deployment.pki.server_ca.certificate_pem);
        // The application Electron runs: a copy of `tests/electron-host`
        // with the addon's package assembled under its `node_modules`, the
        // way an installed application has it.  Nothing in the environment
        // names the library.
        let application = work.join("app");
        fs::create_dir(&application).expect("application directory");
        for name in ["main.js", "utility.js", "package.json"] {
            fs::copy(host_directory().join(name), application.join(name))
                .expect("copy the application");
        }
        install_client_addon_package(&application, &client_addon())
            .expect("assemble the addon package");
        fs::create_dir(work.join("user-data")).expect("user data directory");
    }

    fn start(mut command: Command) -> Self {
        let mut child = command.spawn().expect("start Electron");
        let group = child
            .id()
            .and_then(|pid| i32::try_from(pid).ok())
            .and_then(Pid::from_raw)
            .expect("Electron's process id");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().expect("stdout");
        let stderr = child.stderr.take().expect("stderr");
        let (sender, lines) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut reader = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                // Chromium may print lines of its own; only ours are JSON.
                let value = serde_json::from_str(&line)
                    .unwrap_or_else(|_| serde_json::json!({"type": "main_output", "line": line}));
                if sender.send(value).is_err() {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            let mut reader = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                eprintln!("[electron stderr] {line}");
            }
        });
        Self {
            child,
            group,
            stdin,
            lines,
            seen: Vec::new(),
            started: Instant::now(),
        }
    }

    /// The next line `accept` takes; every line read on the way is kept.
    async fn wait(&mut self, label: &str, accept: impl Fn(&Value) -> bool) -> Value {
        loop {
            let line = timeout(STEP, self.lines.recv())
                .await
                .unwrap_or_else(|_| {
                    panic!("{label}: nothing within {STEP:?}; seen {:#?}", self.seen)
                })
                .unwrap_or_else(|| {
                    panic!("{label}: Electron's output ended; seen {:#?}", self.seen)
                });
            eprintln!("[{:>6} ms] {line}", self.started.elapsed().as_millis());
            self.seen.push(line.clone());
            if accept(&line) {
                return line;
            }
        }
    }

    /// The next message of `kind` the utility process sent over its port.
    async fn utility(&mut self, kind: &str) -> Value {
        let line = self
            .wait(&format!("utility message {kind}"), |line| {
                line["type"] == "utility_message" && line["message"]["type"] == kind
            })
            .await;
        line["message"].clone()
    }

    /// The next supervisor event of `kind`, relayed from the utility process.
    async fn event(&mut self, kind: &str) -> Value {
        let line = self
            .wait(&format!("supervisor event {kind}"), |line| {
                line["type"] == "utility_message"
                    && line["message"]["type"] == "event"
                    && line["message"]["event"]["type"] == kind
            })
            .await;
        line["message"]["event"].clone()
    }

    async fn command(&mut self, command: &str) {
        let stdin = self.stdin.as_mut().expect("stdin is open");
        stdin
            .write_all(format!("{command}\n").as_bytes())
            .await
            .expect("write the command");
        stdin.flush().await.expect("flush the command");
    }
}

/// What ends the run.
#[derive(Clone, Copy, Debug)]
enum Ending {
    /// The main process asks the utility process to stop.
    StopCommand,
    /// `app.quit()`: the menu, Cmd-Q, a log-out.  The main process must
    /// hold the quit until the client has stopped in order.
    Quit,
}

async fn scenario(
    deployment: &Deployment,
    electron: &mut Electron,
    work: &Path,
    marker: &str,
    ending: Ending,
) {
    let pinned = pinned_electron_version();

    // A real Electron main process, of the pinned version.
    let main = electron
        .wait("main ready", |line| line["type"] == "main_ready")
        .await;
    assert_eq!(main["electron"], pinned.as_str());
    assert_eq!(main["processType"], "browser");

    // A real utility process: another process, of type `utility`.
    let hello = electron.utility("hello").await;
    assert_eq!(hello["processType"], "utility");
    assert_eq!(hello["electron"], pinned.as_str());
    let utility_pid = i32::try_from(hello["pid"].as_i64().expect("utility pid")).expect("a pid");
    assert_ne!(
        i64::from(utility_pid),
        main["pid"].as_i64().expect("main pid")
    );
    assert!(alive(utility_pid), "the utility process is running");

    // The addon, built by plain `cargo build`, loads there and starts.
    electron.utility("loaded").await;
    electron.utility("started").await;

    // The supervisor reaches ready, and the event crossed the message port.
    let ready = electron.event("ready").await;
    let session = ready["sessionId"].as_str().expect("session id").to_owned();
    assert!(!session.is_empty());

    // The device in the utility process answers a consumer's echo.
    let (status, answered) = deployment
        .echo(b"through an Electron utility process")
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&answered)
    );
    assert_eq!(
        String::from_utf8_lossy(&answered),
        format!("{CANARY}through an Electron utility process")
    );
    eprintln!("echo answered: {}", String::from_utf8_lossy(&answered));

    // The status snapshot, asked for from the main process.
    electron.command("status").await;
    let status = electron.utility("status").await;
    assert_eq!(status["status"]["state"], "ready", "{status}");
    assert_eq!(status["status"]["sessions"], 1, "{status}");
    assert_eq!(
        status["status"]["device_id"],
        deployment.device().id.to_string().as_str()
    );
    assert_eq!(status["status"]["session"]["session_id"], session.as_str());

    // The marker the last check looks for does name this run's processes
    // while they live, so finding none afterwards means they are gone.
    let running = processes_naming(marker);
    assert!(
        !running.is_empty(),
        "no running process carries the run's user-data directory; the orphan check would prove nothing"
    );
    eprintln!("processes of this run while it is up: {}", running.len());

    // A second instance of the application, on the same user-data
    // directory, refuses to run: it would start a second client for the
    // same device.  The first is not disturbed.
    let mut second = Electron::spawn(
        deployment,
        work,
        Launch {
            second_instance: true,
            ..Launch::default()
        },
    );
    second
        .wait("the second instance refuses", |line| {
            line["type"] == "second_instance_refused"
        })
        .await;
    let refused = timeout(STEP, second.child.wait())
        .await
        .expect("the second instance exits in time")
        .expect("the second instance's exit status");
    assert_eq!(refused.code(), Some(7), "the second instance: {refused:?}");
    assert!(
        !second
            .seen
            .iter()
            .any(|line| line["type"] == "utility_spawned"),
        "the second instance started no utility process: {:#?}",
        second.seen
    );
    drop(second);
    let (status, answered) = deployment.echo(b"after a second instance").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&answered)
    );

    // A second `start` is refused and said so; it does not take the running
    // client down (second E1 review, item 4).  `reconnect-now` -- what the
    // fixture does on `powerMonitor`'s `resume` -- reaches the addon and,
    // with a live session, does nothing.
    electron.command("start").await;
    let refused = electron.utility("start_refused").await;
    assert_eq!(refused["reason"], "already_started", "{refused}");
    electron.command("reconnect-now").await;
    let woken = electron.utility("reconnect_now").await;
    assert_eq!(woken["started"], true, "{woken}");
    assert_eq!(woken["reason"], "command", "{woken}");
    electron.command("status").await;
    let status = electron.utility("status").await;
    assert_eq!(status["status"]["state"], "ready", "{status}");
    assert_eq!(status["status"]["sessions"], 1, "{status}");
    assert_eq!(status["status"]["session"]["session_id"], session.as_str());
    let (status, answered) = deployment.echo(b"after a second start").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&answered)
    );

    // An ordered stop: the supervisor says so, the utility process exits 0,
    // and Electron quits by itself with 0.  Every way of asking goes through
    // one guard in the fixture, so asking again -- `stop` twice, then a
    // quit on top -- is still one ordered stop.
    match ending {
        Ending::StopCommand => {
            electron.command("stop").await;
            electron.command("stop").await;
            electron.command("quit").await;
        }
        Ending::Quit => {
            electron.command("quit").await;
            electron
                .wait("the quit is held for the stop", |line| {
                    line["type"] == "quit_held_for_stop"
                })
                .await;
        }
    }
    let stopped = electron.event("stopped").await;
    assert_eq!(stopped["request"], "stop request", "{stopped}");
    let ended = electron.utility("ended").await;
    assert_eq!(ended["ok"], true, "{ended}");
    let exit = electron
        .wait("utility exit", |line| line["type"] == "utility_exit")
        .await;
    assert_eq!(exit["code"], 0, "{exit}");
    let last = electron
        .wait("main exit", |line| line["type"] == "main_exit")
        .await;
    assert_eq!(last["code"], 0, "{last}");
    assert_eq!(last["windows"], 0, "no window was ever created");
    assert_eq!(
        electron
            .seen
            .iter()
            .filter(|line| line["type"] == "stop_requested")
            .count(),
        1,
        "the utility process was asked to stop exactly once: {:#?}",
        electron.seen
    );
    let status = timeout(STEP, electron.child.wait())
        .await
        .expect("Electron exits in time")
        .expect("Electron's exit status");
    assert_eq!(status.code(), Some(0), "Electron's exit status: {status:?}");

    // Nothing is left: not the utility process, and no helper of this run
    // (each carries the run's user-data directory on its command line).
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let left = processes_naming(marker);
        if left.is_empty() && !alive(utility_pid) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "processes left after Electron exited (utility alive: {}): {left:#?}",
            alive(utility_pid)
        );
        sleep(Duration::from_millis(100)).await;
    }

    // The supervisor's events all crossed the port before the exit.
    assert!(
        !electron.seen.iter().any(|line| {
            matches!(
                line["type"].as_str(),
                Some("utility_error" | "hard_timeout" | "driver_gone" | "stop_bound_exceeded")
            ) || line["message"]["type"] == "failed"
        }),
        "an unexpected line: {:#?}",
        electron.seen
    );
}

async fn run_to(ending: Ending) {
    // Fail before anything starts if a prerequisite is missing.
    let _ = (electron_executable(), client_addon());
    let started = Instant::now();
    let deployment = deploy().await;
    let work = tempfile::tempdir().expect("work directory");
    // Resolved, because Electron reports its paths resolved (`/private/var`).
    let work_path = fs::canonicalize(work.path()).expect("work directory path");
    let marker = work_path.join("user-data").display().to_string();
    let mut electron = Electron::spawn(&deployment, &work_path, Launch::default());

    let outcome = timeout(
        SCENARIO_BOUND,
        scenario(&deployment, &mut electron, &work_path, &marker, ending),
    )
    .await;
    // Dropping ends whatever is left of Electron's process group.
    drop(electron);
    outcome.unwrap_or_else(|_| panic!("the scenario did not finish within {SCENARIO_BOUND:?}"));
    deployment.running.shutdown().await.expect("relay shutdown");
    eprintln!(
        "E1-15 Electron utilityProcess smoke ({ending:?}): passed in {:.1} s",
        started.elapsed().as_secs_f64()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Electron installed in tests/electron-host and a built client-napi; see the top of this file"]
async fn the_client_addon_runs_in_an_electron_utility_process() {
    run_to(Ending::StopCommand).await;
}

/// Quitting the application stops the client in order first: without the
/// fixture's `before-quit` handling the utility process dies with the
/// application and the `stopped` event never comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Electron installed in tests/electron-host and a built client-napi; see the top of this file"]
async fn quitting_the_application_stops_the_client_in_order() {
    run_to(Ending::Quit).await;
}

/// `status` and `stop` that reach the utility process before `start` find
/// no client: `status` answers null and `stop` ends the process in order,
/// instead of a null dereference.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Electron installed in tests/electron-host and a built client-napi; see the top of this file"]
async fn commands_before_start_find_no_client_and_do_not_fail() {
    let _ = (electron_executable(), client_addon());
    let deployment = deploy().await;
    let work = tempfile::tempdir().expect("work directory");
    let work_path = fs::canonicalize(work.path()).expect("work directory path");
    let mut electron = Electron::spawn(
        &deployment,
        &work_path,
        Launch {
            start_on_command: true,
            ..Launch::default()
        },
    );
    let outcome = timeout(SCENARIO_BOUND, async {
        electron.utility("hello").await;
        electron.command("status").await;
        let status = electron.utility("status").await;
        assert!(status["status"].is_null(), "{status}");
        electron.command("stop").await;
        let ended = electron.utility("ended").await;
        assert_eq!(ended["ok"], true, "{ended}");
        let exit = electron
            .wait("utility exit", |line| line["type"] == "utility_exit")
            .await;
        assert_eq!(exit["code"], 0, "{exit}");
        let status = timeout(STEP, electron.child.wait())
            .await
            .expect("Electron exits in time")
            .expect("Electron's exit status");
        assert_eq!(status.code(), Some(0), "Electron's exit status: {status:?}");
        assert!(
            !electron.seen.iter().any(|line| {
                line["message"]["type"] == "failed" || line["message"]["type"] == "loaded"
            }),
            "nothing failed and the addon was never started: {:#?}",
            electron.seen
        );
    })
    .await;
    drop(electron);
    outcome.unwrap_or_else(|_| panic!("the scenario did not finish within {SCENARIO_BOUND:?}"));
    deployment.running.shutdown().await.expect("relay shutdown");
}
