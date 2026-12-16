//! The sample applications under `examples/`, run from installed packages.
//!
//! `examples/node-server` and `examples/electron-app` are what an integrator
//! copies.  This gate runs them **unmodified**, from directories where the
//! two addon packages were installed from their packed tarballs with `npm
//! install`, and requires that they work end to end.  It is driven by
//! `scripts/napi-samples-verify.sh`, which makes those directories and names
//! them in the environment; see `examples/README.md`.
//!
//! Two ignored tests:
//!
//! * [`cluster::the_samples_run_from_their_installed_packages`] (Unix).
//!   `server.js` and `server-express.js` each embed a real relay in cluster
//!   mode, as two instances of one deployment: the real `tunnel-authority
//!   serve`, Redis behind a local TLS forwarder, a private peer listener
//!   each.  A TLS terminator in this process stands for the load balancer
//!   and sends connections to the two servers in turn, so the device's
//!   control and data sockets land on different instances.  The Electron
//!   sample's client must reach `ready` through them and answer an echo
//!   asked of each server as a logged-in user of the host application.
//!   Each server's `/readyz` must say what its relay's own `/readyz` and
//!   its `tunnel_relay_ready` series say, ready and (after a third instance
//!   is killed) not ready; the relay's metrics must be on the server's
//!   loopback listener and `404` on its public one.
//!   The cluster case also exercises the host application's anonymous
//!   prefix refusal on both server implementations, a token with the wrong
//!   scope, and an authenticated consumer echo WebSocket whose short-lived
//!   token expires before a fresh WebSocket succeeds through each server.
//! * [`the_electron_sample_runs_from_its_installed_package`] (every
//!   platform): the Electron sample alone, against an embedded relay in this
//!   process with the memory catalog, for Windows, where the relay addon
//!   does not exist.
//!
//! Both end the Electron sample the way the sample documents (a second
//! launch with `--quit`) and require an ordered stop: a `stopped` event, the
//! worker exiting 0 and Electron exiting 0.  The servers are ended with
//! `SIGTERM` and must log `stopped` and exit 0.  Nothing any process printed
//! may contain a native panic.
//!
//! The tests that are not ignored keep the example files honest in every
//! `cargo test`: the example configurations parse with the parsers that
//! read them, and the samples' package manifests say what the documentation
//! says.
//!
//! Environment (set by the script): `SAMPLES_ELECTRON_APP_DIR`, and for the
//! cluster test `SAMPLES_NODE_SERVER_DIR` and `TEST_REDIS_URL` (a disposable
//! loopback Redis with ACL administration).  `NODE_BIN` names `node`;
//! the words of `E1_ELECTRON_ARGS` are passed to Electron.  Every
//! certificate, key and token is generated for the run.
#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use std::{
    env, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{body::Body, http::Request};
use http_body_util::BodyExt;
use serde_json::Value;
#[cfg(unix)]
use tokio::{io::AsyncWriteExt, net::UnixStream};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::TcpListener,
    process::{Child, Command},
    sync::mpsc,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tunnel_catalog::{ApprovedJwk, Catalog, MemoryCatalog, OidcConfig, OidcVerifier};
use tunnel_relay::{
    DeviceKeyProofConfig, EmbeddedIngress, EmbeddedOptions, ListenerSocketOptions, Relay,
    RelayOptions, RunningRelay,
};
use tunnel_test_harness::{DeviceFixture, FixturePki, FixtureTopology, OidcFixture};

type Gate<T = ()> = Result<T, String>;

/// How long any one step may take.
const STEP: Duration = Duration::from_secs(30);
/// How long the output readers get to reach the end of Electron's streams
/// once it has exited.
const READER_BOUND: Duration = Duration::from_secs(5);
/// What a Rust panic prints.  The addons' runtimes catch a panic in one of
/// their tasks, so a scenario could otherwise pass over one.
const PANIC_MARKER: &str = "panicked at";
const PANIC_LINES: usize = 16;
/// Where the samples mount the relay (`PREFIX` in their sources).
const PREFIX: &str = "/tunnel";
const CANARY: &str = "e1-samples-device-canary:";

fn fail<T>(message: impl Into<String>) -> Gate<T> {
    Err(message.into())
}

fn require(condition: bool, message: impl Into<String>) -> Gate {
    if condition { Ok(()) } else { fail(message) }
}

/// The repository's `examples/<name>` directory.
fn example(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples")
        .join(name)
}

/// `path` resolved, without the `\\?\` prefix Windows' resolution adds,
/// which Chromium's switches do not carry.
fn resolved(path: &Path) -> Gate<PathBuf> {
    let resolved =
        fs::canonicalize(path).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(
        match resolved
            .to_str()
            .and_then(|text| text.strip_prefix(r"\\?\"))
        {
            Some(plain) if cfg!(windows) => PathBuf::from(plain),
            _ => resolved,
        },
    )
}

fn json_file(path: &Path) -> Gate<Value> {
    let text = fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))
}

/// The directory `variable` names: a copy of `examples/<name>` in which the
/// addon package was installed from its tarball.  Checked, so the gate cannot
/// pass on something else: every source file named is byte for byte the
/// repository's, and `node_modules/@agentuplink/<package>` is a real
/// directory (not a link into the source tree) holding the version this
/// workspace builds.
fn installed_sample(variable: &str, name: &str, sources: &[&str], package: &str) -> Gate<PathBuf> {
    let directory = env::var_os(variable).map(PathBuf::from).ok_or(format!(
        "{variable} is required: run scripts/napi-samples-verify.sh"
    ))?;
    let directory = resolved(&directory).map_err(|error| format!("{variable}: {error}"))?;
    for source in sources {
        let installed = fs::read(directory.join(source))
            .map_err(|error| format!("{variable}: {source}: {error}"))?;
        let ours = fs::read(example(name).join(source)).map_err(|error| error.to_string())?;
        require(
            installed == ours,
            format!(
                "{variable}: {source} is not examples/{name}/{source}: the samples run unmodified"
            ),
        )?;
    }
    let installed = directory
        .join("node_modules")
        .join("@agentuplink")
        .join(package);
    let kind = fs::symlink_metadata(&installed)
        .map_err(|error| format!("{}: {error}", installed.display()))?
        .file_type();
    require(
        kind.is_dir() && !kind.is_symlink(),
        format!(
            "{} is not an installed copy of the package",
            installed.display()
        ),
    )?;
    let manifest = json_file(&installed.join("package.json"))?;
    require(
        manifest["name"] == format!("@agentuplink/{package}")
            && manifest["version"] == env!("CARGO_PKG_VERSION"),
        format!(
            "{} is {} {}, expected @agentuplink/{package} {}",
            installed.display(),
            manifest["name"],
            manifest["version"],
            env!("CARGO_PKG_VERSION")
        ),
    )?;
    Ok(directory)
}

/// The Electron sample's installed directory.
fn installed_electron_app() -> Gate<PathBuf> {
    installed_sample(
        "SAMPLES_ELECTRON_APP_DIR",
        "electron-app",
        &[
            "main.js",
            "client-host.js",
            "client-diagnostics.js",
            "tunnel-worker.js",
        ],
        "client-napi",
    )
}

/// The profile the sample reads as `client.toml`: key proof, one echo
/// export.  The credential paths are required by the format and name nothing.
fn client_profile(port: u16, device: &DeviceFixture, service: uuid::Uuid) -> String {
    format!(
        "device_id = \"{id}\"\nrelay_url = \"wss://localhost:{port}{PREFIX}/v1/tunnel/control\"\n\
         client_cert = \"unused-device-cert.pem\"\nprivate_key = \"unused-device-key.pem\"\nserver_ca = \"unused-server-ca.pem\"\n\n\
         [connection]\ndevice_auth = \"key-proof\"\n\n\
         [reconnect]\ninitial_delay_ms = 250\nmax_delay_ms = 2000\n\n\
         [exports.{service}]\ntype = \"echo\"\ndevice_canary = \"{CANARY}\"\n",
        id = device.id,
    )
}

/// End whatever is left of an Electron run.  On Unix Electron leads its own
/// process group, so one signal ends it and every helper it started.
#[cfg(unix)]
fn end_run(main: u32, _exited: bool) {
    use rustix::process::{Pid, Signal, kill_process_group};
    if let Some(group) = i32::try_from(main).ok().and_then(Pid::from_raw) {
        let _ = kill_process_group(group, Signal::KILL);
    }
}

/// On Windows the main process's tree is ended by parent links, unless the
/// main process was already waited for (its id may then be another's).
#[cfg(windows)]
fn end_run(main: u32, exited: bool) {
    if !exited {
        let _ = std::process::Command::new("taskkill")
            .args(["/T", "/F", "/PID", &main.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// The Electron sample, running, and what it has logged.
struct Electron {
    child: Child,
    pid: u32,
    executable: PathBuf,
    application: PathBuf,
    user_data: PathBuf,
    /// The JSON lines `main.js` logs on stdout.
    lines: mpsc::Receiver<Value>,
    /// Every line taken so far, in order.
    seen: Vec<Value>,
    readers: Vec<tokio::task::JoinHandle<()>>,
    /// Lines of either stream that carry [`PANIC_MARKER`].  The utility
    /// process inherits the main process's streams, so its panics are here.
    panics: mpsc::Receiver<String>,
    started: Instant,
    /// Present only for the Unix-only credential-switch wrapper.  The normal
    /// sample launch has no test control socket and remains stock.
    switch_socket: Option<PathBuf>,
    switch_main: Option<PathBuf>,
}

impl Drop for Electron {
    fn drop(&mut self) {
        // The bound on every failure path.
        let exited = matches!(self.child.try_wait(), Ok(Some(_)));
        end_run(self.pid, exited);
    }
}

impl Electron {
    /// The Electron executable `npm` and `install.js` put under the sample's
    /// `node_modules`, which must be the version the sample pins.
    fn executable(application: &Path) -> Gate<PathBuf> {
        let package = application.join("node_modules").join("electron");
        let install = "Electron is not installed in the sample directory (scripts/napi-samples-verify.sh runs `node node_modules/electron/install.js`)";
        let relative = fs::read_to_string(package.join("path.txt"))
            .map_err(|error| format!("{install}: {}: {error}", package.display()))?;
        let executable = package.join("dist").join(relative.trim());
        require(
            executable.is_file(),
            format!("{install}: {} is missing", executable.display()),
        )?;
        let installed =
            fs::read_to_string(package.join("dist").join("version")).unwrap_or_default();
        let pinned = json_file(&example("electron-app").join("package.json"))?;
        require(
            Some(installed.trim().trim_start_matches('v'))
                == pinned["devDependencies"]["electron"].as_str(),
            format!(
                "Electron {} is installed, the sample pins {}",
                installed.trim(),
                pinned["devDependencies"]["electron"]
            ),
        )?;
        Ok(executable)
    }

    /// The command line of one launch.  The user-data directory is this
    /// run's own, so nothing lands in a real profile, and it is what the
    /// single-instance lock is taken on.
    fn command(executable: &Path, user_data: &Path, application: &Path, extra: &[&str]) -> Command {
        let mut command = Command::new(executable);
        if let Ok(words) = env::var("E1_ELECTRON_ARGS") {
            command.args(words.split_whitespace());
        }
        command
            .arg(format!("--user-data-dir={}", user_data.display()))
            .arg(application)
            .args(extra)
            .env_remove("ELECTRON_RUN_AS_NODE")
            .stdin(Stdio::null())
            .kill_on_drop(true);
        command
    }

    /// Cover an updater's first launch with no primary, and a rejected
    /// profile in the actual utility process. Never print the rejected
    /// profile or either captured stream, even on failure.
    async fn verify_launches(application: &Path) -> Gate {
        const CANARY_PROFILE: &str = "E1_REJECTED_PROFILE_MARKER";
        let executable = Self::executable(application)?;
        let work = tempfile::tempdir().map_err(|error| error.to_string())?;
        let base = resolved(work.path())?;
        for quit in [true, false] {
            let user_data = base.join(if quit { "quit" } else { "bad-profile" });
            fs::create_dir_all(&user_data).map_err(|error| error.to_string())?;
            let args: &[&str] = if quit { &["--quit"] } else { &[] };
            if !quit {
                for name in ["device-cert.pem", "device-key.pem", "relay-ca.pem"] {
                    fs::write(base.join(name), "invalid").map_err(|e| e.to_string())?;
                }
                fs::write(
                    base.join("client.toml"),
                    format!("device_id = \"{CANARY_PROFILE}"),
                )
                .map_err(|e| e.to_string())?;
            }
            let output = timeout(
                STEP,
                Self::command(&executable, &user_data, application, args)
                    .env("AGENTUPLINK_CONFIG_DIR", &base)
                    .output(),
            )
            .await
            .map_err(|_| "Electron startup case exceeded its bound")?
            .map_err(|e| e.to_string())?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            require(
                [CANARY_PROFILE, PANIC_MARKER]
                    .iter()
                    .all(|marker| !stdout.contains(marker) && !stderr.contains(marker)),
                "rejected profile marker or panic reached Electron output",
            )?;
            let events: Vec<Value> = stdout
                .lines()
                .filter_map(|line| serde_json::from_str(line).ok())
                .collect();
            if quit {
                require(
                    output.status.success()
                        && events.iter().any(|e| e["type"] == "quit_requested")
                        && !events.iter().any(|e| {
                            e["type"] == "worker_spawned" || e["type"] == "credentials_unavailable"
                        }),
                    "first --quit launch read credentials or started a worker",
                )?;
            } else {
                require(
                    output.status.code() == Some(1)
                        && events
                            .iter()
                            .any(|e| e["type"] == "worker_error" && e["code"] == "INVALID_CONFIG")
                        && !events.iter().any(|e| e["type"] == "ready"),
                    "the utility process did not reject a malformed profile with INVALID_CONFIG",
                )?;
            }
        }
        eprintln!("e1-samples: first-launch quit and redacted profile refusal verified");
        Ok(())
    }

    /// Write the sample's configuration directory under `work` and start
    /// the application on it.
    fn start(
        application: &Path,
        work: &Path,
        profile: &str,
        device: &DeviceFixture,
        relay_ca_pem: &str,
    ) -> Gate<Self> {
        Self::start_inner(
            application,
            application,
            work,
            profile,
            device,
            relay_ca_pem,
            None,
            None,
        )
    }

    /// Start the real sample through the test-only launcher.  The launcher
    /// requires `main.js` from the installed sample, so the client and worker
    /// code are exactly the same as the stock path; it only adds a private
    /// Unix-domain command socket for trusted test control.
    #[cfg(unix)]
    fn start_with_switch(
        application: &Path,
        work: &Path,
        profile: &str,
        device: &DeviceFixture,
        relay_ca_pem: &str,
    ) -> Gate<Self> {
        let launcher =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/e1_samples/electron-switch.cjs");
        require(
            launcher.is_file(),
            format!(
                "the Electron switch launcher is missing: {}",
                launcher.display()
            ),
        )?;
        let socket = work.join("electron-switch.sock");
        let sample_main = application.join("main.js");
        require(
            sample_main.is_file(),
            format!(
                "the installed Electron main.js is missing: {}",
                sample_main.display()
            ),
        )?;
        Self::start_inner(
            &launcher,
            application,
            work,
            profile,
            device,
            relay_ca_pem,
            Some(&socket),
            Some(&sample_main),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_inner(
        launch_application: &Path,
        sample_application: &Path,
        work: &Path,
        profile: &str,
        device: &DeviceFixture,
        relay_ca_pem: &str,
        switch_socket: Option<&Path>,
        switch_main: Option<&Path>,
    ) -> Gate<Self> {
        let config = work.join("config");
        let user_data = work.join("user-data");
        for directory in [&config, &user_data] {
            fs::create_dir_all(directory).map_err(|error| error.to_string())?;
        }
        // The file names the sample's README documents.
        for (name, contents) in [
            ("client.toml", profile),
            (
                "device-cert.pem",
                device.certificate.certificate_pem.as_str(),
            ),
            (
                "device-key.pem",
                device.certificate.private_key_pem.as_str(),
            ),
            ("relay-ca.pem", relay_ca_pem),
        ] {
            fs::write(config.join(name), contents).map_err(|error| error.to_string())?;
        }
        let executable = Self::executable(sample_application)?;
        let (sender, lines) = mpsc::channel(4096);
        let (panic_sender, panics) = mpsc::channel(PANIC_LINES);
        if let Some(socket) = switch_socket {
            let _ = fs::remove_file(socket);
        }
        let mut command = Self::command(&executable, &user_data, launch_application, &[]);
        command
            .env("AGENTUPLINK_CONFIG_DIR", &config)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(socket) = switch_socket {
            command.env("E1_ELECTRON_SWITCH_SOCKET", socket);
            #[cfg(unix)]
            command.env("TUNNEL_DEADMAN_BIN", cluster::built("tunnel-deadman")?);
        }
        if let Some(main) = switch_main {
            command.env("E1_ELECTRON_SWITCH_MAIN", main);
        }
        #[cfg(unix)]
        command.process_group(0);
        let mut child = command
            .spawn()
            .map_err(|error| format!("start Electron: {error}"))?;
        let pid = child.id().ok_or("Electron's process id")?;
        let stdout = child.stdout.take().ok_or("stdout")?;
        let stderr = child.stderr.take().ok_or("stderr")?;
        let stdout_panics = panic_sender.clone();
        let output = tokio::spawn(async move {
            let mut reader = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                if line.contains(PANIC_MARKER) {
                    let _ = stdout_panics.try_send(format!("stdout: {line}"));
                }
                // Chromium may print lines of its own; only ours are JSON.
                let value = serde_json::from_str(&line)
                    .unwrap_or_else(|_| serde_json::json!({"type": "other_output", "line": line}));
                if sender.send(value).await.is_err() {
                    break;
                }
            }
        });
        let errors = tokio::spawn(async move {
            let mut reader = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                eprintln!("[electron stderr] {line}");
                if line.contains(PANIC_MARKER) {
                    let _ = panic_sender.try_send(format!("stderr: {line}"));
                }
            }
        });
        Ok(Self {
            child,
            pid,
            executable,
            application: launch_application.to_owned(),
            user_data,
            lines,
            seen: Vec::new(),
            readers: vec![output, errors],
            panics,
            started: Instant::now(),
            switch_socket: switch_socket.map(Path::to_owned),
            switch_main: switch_main.map(Path::to_owned),
        })
    }

    /// The next logged line of `kind`, within [`STEP`] however many other
    /// lines arrive meanwhile; every line read on the way is kept.
    async fn wait(&mut self, kind: &str) -> Gate<Value> {
        let deadline = tokio::time::Instant::now() + STEP;
        loop {
            let line = tokio::time::timeout_at(deadline, self.lines.recv())
                .await
                .map_err(|_| {
                    format!(
                        "no `{kind}` line from the Electron sample within {STEP:?}; seen {}",
                        self.seen_tail()
                    )
                })?
                .ok_or_else(|| {
                    format!(
                        "the Electron sample's output ended before `{kind}`; seen {}",
                        self.seen_tail()
                    )
                })?;
            eprintln!(
                "[electron {:>6} ms] {line}",
                self.started.elapsed().as_millis()
            );
            self.seen.push(line.clone());
            if line["type"] == kind {
                return Ok(line);
            }
        }
    }

    /// The last lines taken, for a failure message.
    fn seen_tail(&self) -> String {
        let lines: Vec<String> = self
            .seen
            .iter()
            .rev()
            .take(12)
            .rev()
            .map(Value::to_string)
            .collect();
        lines.join(" | ")
    }

    /// Ask the private launcher to replace the live sample's credentials.
    /// The certificate and key are sent only over the mode-0600 local socket
    /// and never enter stdout, stderr or a diagnostic value.  The launcher
    /// returns the old worker's numeric ordered exit and the fresh worker's
    /// safe `ready` event only after both sides of the replacement completed.
    #[cfg(unix)]
    async fn replace(&mut self, work: &Path, next: &DeviceFixture) -> Gate<Value> {
        let socket = self
            .switch_socket
            .as_ref()
            .ok_or("the Electron instance has no credential-switch socket")?;
        let config = work.join("config");
        let profile = fs::read_to_string(config.join("client.toml"))
            .map_err(|error| format!("read replacement client profile: {error}"))?;
        let server_ca = fs::read_to_string(config.join("relay-ca.pem"))
            .map_err(|error| format!("read replacement relay CA: {error}"))?;
        let request = serde_json::json!({
            "type": "replace",
            "options": {
                "profileToml": profile,
                "certificatePem": next.certificate.certificate_pem.as_str(),
                "privateKeyPem": next.certificate.private_key_pem.as_str(),
                "serverCaPem": server_ca,
            },
        });
        let mut payload = serde_json::to_vec(&request)
            .map_err(|error| format!("encode credential replacement: {error}"))?;
        payload.push(b'\n');
        let mut stream = timeout(STEP, UnixStream::connect(socket))
            .await
            .map_err(|_| "connect to the Electron switch launcher timed out".to_owned())?
            .map_err(|error| format!("connect to the Electron switch launcher: {error}"))?;
        timeout(STEP, async {
            stream
                .write_all(&payload)
                .await
                .map_err(|error| format!("send credential replacement: {error}"))?;
            stream
                .shutdown()
                .await
                .map_err(|error| format!("finish credential replacement request: {error}"))
        })
        .await
        .map_err(|_| "send credential replacement timed out".to_owned())??;

        let mut response = String::new();
        let count = timeout(STEP, BufReader::new(stream).read_line(&mut response))
            .await
            .map_err(|_| "read Electron credential replacement timed out".to_owned())?
            .map_err(|error| format!("read Electron credential replacement: {error}"))?;
        require(
            count != 0,
            "the Electron switch launcher closed without a result",
        )?;
        let result: Value = serde_json::from_str(&response)
            .map_err(|_| "the Electron switch launcher returned malformed JSON".to_owned())?;
        require(
            result["ok"] == true,
            "the Electron credential replacement did not complete",
        )?;
        let old_worker = result
            .get("oldWorker")
            .ok_or("the Electron switch result omitted the old worker")?;
        require(
            old_worker["code"].as_i64() == Some(0) && old_worker["ordered"] == true,
            "the replaced Electron worker did not exit with ordered code 0",
        )?;
        let old_generation = old_worker["generation"]
            .as_u64()
            .ok_or("the Electron switch result omitted the old generation")?;
        let new_generation = result["newWorkerGeneration"]
            .as_u64()
            .ok_or("the Electron switch result omitted the new generation")?;
        require(
            new_generation > old_generation,
            "the Electron credential replacement did not advance worker generation",
        )?;
        let ready = result
            .get("ready")
            .cloned()
            .ok_or("the Electron switch result omitted the fresh ready event")?;
        require(
            ready["type"] == "ready" && ready["sessionId"].is_string(),
            "the Electron credential replacement did not produce a fresh ready event",
        )?;
        if let Some(previous) = self.seen.iter().rev().find(|line| line["type"] == "ready")
            && let (Some(previous), Some(fresh)) =
                (previous["sessionId"].as_str(), ready["sessionId"].as_str())
        {
            require(
                previous != fresh,
                "the Electron credential replacement reused the old session",
            )?;
        }
        // Keep the monotonic event history for a second replacement and for
        // diagnostics; this is the same safe event shape the sample logs.
        self.seen.push(ready.clone());
        Ok(ready)
    }

    /// Ask the running application to quit the way its README says (a
    /// second launch with `--quit`), and require the ordered stop: the quit
    /// is held, the client's last event is `stopped`, the worker exits 0,
    /// Electron exits 0, and nothing printed a native panic.
    async fn quit_in_order(mut self) -> Gate {
        let mut second_command = Self::command(
            &self.executable,
            &self.user_data,
            &self.application,
            &["--quit"],
        );
        if let Some(main) = &self.switch_main {
            second_command.env("E1_ELECTRON_SWITCH_MAIN", main);
        }
        if let Some(socket) = &self.switch_socket {
            second_command.env("E1_ELECTRON_SWITCH_SOCKET", socket);
        }
        let mut second = second_command
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| format!("start the second instance: {error}"))?;
        self.wait("quit_requested").await?;
        self.wait("stop_requested").await?;
        let stopped = self.wait("stopped").await?;
        let ended = self.wait("client_ended").await?;
        require(
            ended["ok"] == true,
            format!("the client did not end by an ordered stop: {ended}"),
        )?;
        let exit = self.wait("worker_exit").await?;
        require(exit["code"] == 0, format!("the worker exited {exit}"))?;
        require(
            !self
                .seen
                .iter()
                .any(|line| line["type"] == "stop_bound_exceeded"),
            "the ordered stop outlived the sample's own bound",
        )?;
        let status = timeout(STEP, self.child.wait())
            .await
            .map_err(|_| "Electron did not exit after its worker".to_owned())?
            .map_err(|error| error.to_string())?;
        require(status.success(), format!("Electron exited {status}"))?;
        let second = timeout(STEP, second.wait())
            .await
            .map_err(|_| "the second instance did not exit".to_owned())?
            .map_err(|error| error.to_string())?;
        require(
            second.success(),
            format!("the second instance exited {second}"),
        )?;
        for mut reader in self.readers.drain(..) {
            if timeout(READER_BOUND, &mut reader).await.is_err() {
                reader.abort();
                let _ = reader.await;
            }
        }
        let mut found = Vec::new();
        while let Ok(line) = self.panics.try_recv() {
            found.push(line);
        }
        require(
            found.is_empty(),
            format!(
                "the Electron sample printed a native panic: {}",
                found.join("; ")
            ),
        )?;
        eprintln!("e1-samples: the Electron sample stopped in order ({stopped})");
        Ok(())
    }
}

/// The client-only deployment: one embedded relay in this process with the
/// memory catalog, behind a TLS terminator with no client authentication.
struct LocalRelay {
    running: RunningRelay,
    ingress: EmbeddedIngress,
    terminator: SocketAddr,
    /// Classical CA trusted by Electron's external TLS stack.
    server_pki: FixturePki,
    topology: FixtureTopology,
    oidc: OidcFixture,
}

async fn local_relay() -> Gate<LocalRelay> {
    let text = |error: tunnel_test_harness::HarnessError| error.to_string();
    let pki = FixturePki::new().map_err(text)?;
    let server_pki = FixturePki::new_classical().map_err(text)?;
    let topology = FixtureTopology::new(&pki).map_err(text)?;
    let oidc = OidcFixture::new("https://issuer.e1-samples.test/", "agent-tunnel-samples")
        .map_err(text)?;
    let catalog = Arc::new(MemoryCatalog::new());
    catalog
        .seed_fixture(&topology.catalog_fixture(&oidc).map_err(text)?)
        .await
        .map_err(|error| format!("seed catalog: {error}"))?;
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
                    .map_err(|error| error.to_string())?,
                ],
            )
            .map_err(|error| error.to_string())?,
        )
        .map_err(|error| error.to_string())?,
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
            .map_err(|error| error.to_string())?,
            path_prefix: Some(PREFIX.to_owned()),
            max_connections: 64,
            drop_request_headers: Vec::new(),
        },
    )
    .await
    .map_err(|error| format!("embedded relay: {error}"))?;
    let ingress = running.embedded().ok_or("ingress")?.clone();

    let server = server_pki.issue_server("localhost").map_err(text)?;
    let tls = tunnel_transport::load_server_config_from_pem(
        server.certificate_pem.as_bytes(),
        server.private_key_pem.as_bytes(),
        None,
    )
    .map_err(|error| error.to_string())?;
    let acceptor = TlsAcceptor::from(tls);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|error| error.to_string())?;
    let terminator = listener.local_addr().map_err(|error| error.to_string())?;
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
    Ok(LocalRelay {
        running,
        ingress,
        terminator,
        server_pki,
        topology,
        oidc,
    })
}

impl LocalRelay {
    /// One consumer echo through the relay's router.
    async fn echo(&self, body: &'static [u8]) -> Gate<(u16, Vec<u8>)> {
        let device = &self.topology.devices_a[0];
        let token = self
            .oidc
            .issue(&self.topology.consumers_a[0].name)
            .map_err(|error| error.to_string())?;
        let request = Request::builder()
            .method("POST")
            .uri(format!(
                "{PREFIX}/v1/devices/{}/services/{}/echo",
                device.id, self.topology.service_ids[&device.id]
            ))
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(body))
            .map_err(|error| error.to_string())?;
        let Ok(response) = timeout(STEP, self.ingress.router().oneshot(request))
            .await
            .map_err(|_| "the echo was not answered in time".to_owned())?;
        let status = response.status().as_u16();
        let body = response
            .into_body()
            .collect()
            .await
            .map_err(|error| error.to_string())?
            .to_bytes()
            .to_vec();
        Ok((status, body))
    }
}

async fn electron_sample_alone() -> Gate {
    let application = installed_electron_app()?;
    Electron::verify_launches(&application).await?;
    let deployment = local_relay().await?;
    let work = tempfile::tempdir().map_err(|error| error.to_string())?;
    let work_path = resolved(work.path())?;
    let device = &deployment.topology.devices_a[0];
    let profile = client_profile(
        deployment.terminator.port(),
        device,
        deployment.topology.service_ids[&device.id],
    );
    // Before the device exists the same request must not be answered 200:
    // the echo below is the device's, not the relay's.
    let (status, _) = deployment.echo(b"before the device").await?;
    require(
        status != 200,
        "an echo was answered with no device connected",
    )?;
    let mut electron = Electron::start(
        &application,
        &work_path,
        &profile,
        device,
        &deployment.server_pki.server_ca.certificate_pem,
    )?;
    let ready = electron.wait("ready").await?;
    require(
        ready["sessionId"].is_string(),
        format!("the ready event names no session: {ready}"),
    )?;
    let (status, body) = deployment.echo(b"through the electron sample").await?;
    require(
        status == 200 && body == format!("{CANARY}through the electron sample").as_bytes(),
        format!(
            "the echo answered {status} {:?}",
            String::from_utf8_lossy(&body)
        ),
    )?;
    electron.quit_in_order().await?;
    deployment
        .running
        .shutdown()
        .await
        .map_err(|error| format!("relay shutdown: {error}"))?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run by scripts/napi-samples-verify.sh: needs SAMPLES_ELECTRON_APP_DIR, a copy of examples/electron-app with the client package and Electron installed"]
async fn the_electron_sample_runs_from_its_installed_package() {
    timeout(Duration::from_secs(180), electron_sample_alone())
        .await
        .expect("the scenario's deadline")
        .expect("the Electron sample, client only");
    eprintln!("e1-samples: ok client-only");
}

/// `examples/node-server/relay.example.toml` is an embedded relay
/// configuration the relay's own parser accepts, mounted where the gate
/// expects it, and the sample servers take the prefix from the running relay
/// instead of writing it a second time.
#[test]
fn the_example_relay_configuration_is_a_valid_embedded_configuration() {
    let text = fs::read_to_string(example("node-server").join("relay.example.toml"))
        .expect("relay.example.toml");
    let config = tunnel_relay::ServeConfig::parse(&text).expect("the relay accepts the example");
    let embedded = config.embedded.expect("an [embedded] table");
    assert_eq!(embedded.path_prefix.as_deref(), Some(PREFIX));
    assert!(
        config.cluster.is_some(),
        "an embedded relay is a cluster relay"
    );
    for server in ["server.js", "server-express.js"] {
        // The code, without its comments (which may name the prefix).
        let source: String = fs::read_to_string(example("node-server").join(server))
            .expect(server)
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .map(|line| format!("{line}\n"))
            .collect();
        assert!(
            source.contains("relay.pathPrefix") && source.contains("relay.wellKnownPath"),
            "{server} reads the prefix and the metadata path from the running relay"
        );
        assert!(
            !source.contains(&format!("'{PREFIX}'"))
                && !source.contains(&format!("'{PREFIX}/"))
                && !source.contains(&format!("`{PREFIX}/")),
            "{server} writes the path prefix a second time"
        );
        assert!(
            source.contains("error.code !== 'MEMBERSHIP_NOT_READY'")
                && !source.contains("did not reach ready"),
            "{server} decides its start retry on the code, not the message"
        );
        assert!(
            !source.contains("req.rawHeaders"),
            "{server} replaces credentials through the handlers' options"
        );
    }
}

/// The header drop list the example shows commented out is one the relay
/// accepts as written: uncommented, the file still parses and lists the
/// names.
#[test]
fn the_example_drop_list_is_accepted_when_uncommented() {
    let text = fs::read_to_string(example("node-server").join("relay.example.toml"))
        .expect("relay.example.toml");
    let start = text
        .find("# drop_request_headers = [")
        .expect("the commented example");
    let end = start + text[start..].find("\n# ]\n").expect("its last line") + "\n# ]\n".len();
    let uncommented: String = text[start..end]
        .lines()
        .map(|line| format!("{}\n", line.strip_prefix("# ").expect("a commented line")))
        .collect();
    let edited = format!("{}{uncommented}{}", &text[..start], &text[end..]);
    let config = tunnel_relay::ServeConfig::parse(&edited)
        .expect("the relay accepts the example's drop list");
    let names = config.embedded.expect("[embedded]").drop_request_headers;
    for name in [
        "x-forwarded-for",
        "forwarded",
        "via",
        "x-request-id",
        "traceparent",
    ] {
        assert!(
            names.iter().any(|listed| listed == name),
            "{name} is listed"
        );
    }
    // What the example says can never be listed is refused.
    let with_origin = edited.replace("\"x-forwarded-for\",", "\"x-forwarded-for\", \"origin\",");
    assert_ne!(with_origin, edited);
    let refusal = tunnel_relay::ServeConfig::parse(&with_origin)
        .expect_err("origin in the drop list must be refused")
        .to_string();
    assert!(refusal.contains("drop_request_headers"), "{refusal}");
}

/// `examples/electron-app/client.example.toml` is a profile the client
/// accepts, and it selects the key proof.
#[test]
fn the_example_client_profile_is_a_valid_key_proof_profile() {
    let text = fs::read_to_string(example("electron-app").join("client.example.toml"))
        .expect("client.example.toml");
    let profile =
        tunnel_exit_node::ConnectConfig::parse(&text).expect("the client accepts the example");
    assert_eq!(
        profile.connection.device_auth,
        tunnel_exit_node::DeviceAuth::KeyProof
    );
    assert!(
        profile
            .relay_url
            .ends_with(&format!("{PREFIX}/v1/tunnel/control"))
    );
}

/// The samples depend on the addon packages by this workspace's version, the
/// Electron sample pins the Electron the E1-15 gate runs, and neither brings
/// a packager (their dependency trees do not pass the licence policy).
#[test]
fn the_sample_manifests_name_the_packages_and_the_pinned_electron() {
    let node = json_file(&example("node-server").join("package.json")).expect("manifest");
    let electron = json_file(&example("electron-app").join("package.json")).expect("manifest");
    assert_eq!(
        node["dependencies"]["@agentuplink/relay-napi"],
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(
        electron["dependencies"]["@agentuplink/client-napi"],
        env!("CARGO_PKG_VERSION")
    );
    let fixture = json_file(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/electron-host/package.json"),
    )
    .expect("the fixture's manifest");
    assert!(electron["devDependencies"]["electron"].is_string());
    assert_eq!(
        electron["devDependencies"]["electron"],
        fixture["devDependencies"]["electron"]
    );
    for manifest in [&node, &electron] {
        for table in ["dependencies", "devDependencies", "optionalDependencies"] {
            for name in manifest[table]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(name, _)| name)
            {
                assert!(
                    !name.contains("electron-builder") && !name.contains("packager"),
                    "{name}: a packager's dependency tree does not pass the licence policy"
                );
            }
        }
    }
}

#[cfg(unix)]
#[path = "e1_samples/cluster.rs"]
mod cluster;
