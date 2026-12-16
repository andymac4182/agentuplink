//! Task rows E1-15 and E1-17: `client-napi` inside a real Electron
//! `utilityProcess`, run from the source tree and from a packaged layout.
//!
//! Run it (macOS, Linux with a display, or Windows; nothing is skipped
//! silently):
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
//!   client authentication, so the device proves its key in the protocol
//!   (no Redis, no container: the same on every platform);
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
//! Two hosts run the same scenario ([`Host`]):
//!
//! * **unpackaged**: `electron <directory>`, the application a directory
//!   with the addon's package under its `node_modules`;
//! * **packaged**: a copy of the Electron distribution with the application
//!   as `resources/app.asar`, the addon -- and nothing else -- under
//!   `app.asar.unpacked`, `default_app.asar` removed and the executable
//!   renamed, started with no argument.  The source directory is deleted
//!   before the start.  It must also hold that Electron says the application
//!   is packaged, that the scripts run from inside the archive, and that the
//!   library the utility process mapped is the one under
//!   `app.asar.unpacked`.  The archive is written by
//!   `tunnel_test_harness::asar` (why not by a packager: see that module).
//!   **Not covered:** code signing, notarisation, the hardened runtime,
//!   Windows Authenticode or SmartScreen, the asar-integrity fuse, an
//!   installer, and a rebranded bundle as a packager makes one.
//!
//! Every certificate and key is generated at test time.  A hard timeout in
//! `main.js` and a kill of everything the run started bound it.
//!
//! Platforms.  The orphan check has three parts: no process carries the
//! run's user-data directory on its command line; no process that was a
//! descendant of the Electron main process while it ran is still there; and,
//! on Unix, Electron's process group is empty.  A Windows process has no
//! process group, so there the third part does not exist and the first two
//! stand alone; the listing comes from `ps` on Unix and from
//! `Get-CimInstance Win32_Process` on Windows.  A Windows parent link is
//! followed only to a child created no earlier than that parent: Windows
//! leaves a dead parent's id in an orphan's row and reuses the id, so an
//! older orphan of something else (a compiler's telemetry process, once, in
//! the hosted job) would otherwise be taken for Electron's.  The listing's
//! parser and the descendant computation have their own cases at the end of
//! this file, which need no Electron and are not ignored.  On failure the run is ended
//! by a kill of the process group on Unix, and on Windows by
//! `taskkill /T /F` on the main process and then on whatever still carries
//! the user-data directory.
//!
//! A Linux host without a display needs `xvfb-run -a` in front of the
//! command, or `E1_ELECTRON_ARGS="--ozone-platform=headless"` (this
//! variable's words are passed to Electron before the application path).
//! Where unprivileged user namespaces are restricted (Ubuntu 24.04), either
//! lift the restriction (`sysctl kernel.apparmor_restrict_unprivileged_userns=0`,
//! what the hosted job does, which keeps Chromium's sandbox) or pass
//! `--no-sandbox` through `E1_ELECTRON_ARGS`.
//!
//! Verified locally on macOS only.  Linux and Windows run in the hosted job
//! `e1-electron`; see docs/embedding.md for what has and has not run.
#![cfg(any(target_os = "linux", target_os = "macos", windows))]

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
#[cfg(unix)]
use rustix::process::{
    Pid, Signal, kill_process_group, test_kill_process, test_kill_process_group,
};
use serde_json::Value;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    process::{Child, Command},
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
    DeviceFixture, FixturePki, FixtureTopology, OidcFixture, asar,
    node_addon::{CLIENT_ADDON_PACKAGE, install_client_addon_package},
};

/// How long any one step may take.
const STEP: Duration = Duration::from_secs(30);
/// The hard timeout inside Electron: it kills the utility process and quits.
const ELECTRON_HARD_TIMEOUT: Duration = Duration::from_secs(90);
/// The bound on the whole scenario here; after it the process group is killed.
const SCENARIO_BOUND: Duration = Duration::from_secs(120);
/// How long the processes of a run may take to be gone after Electron has
/// exited.  A bound, not a wait; a Windows process listing alone takes
/// seconds.
const ORPHAN_BOUND: Duration = Duration::from_secs(20);
const CANARY: &str = "e1-15-electron-canary:";
/// What a Rust panic prints.  The addon's runtime catches a panic in one of
/// its tasks, so a scenario can pass over one (task rows E1-64, E1-66).
const PANIC_MARKER: &str = "panicked at";
/// The most panic lines kept for the failure message; later ones are dropped.
const PANIC_LINES: usize = 16;
/// How long the output readers get to reach the end of Electron's streams
/// once it has exited.
const READER_BOUND: Duration = Duration::from_secs(5);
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

/// The installed Electron distribution (`node_modules/electron/dist`) and,
/// relative to it, its executable; or a failure that says how to install it.
fn electron_distribution() -> (PathBuf, PathBuf) {
    let package = host_directory().join("node_modules").join("electron");
    let install = "Electron is not installed: run `(cd tests/electron-host && npm ci && node node_modules/electron/install.js)`";
    let relative = fs::read_to_string(package.join("path.txt"))
        .unwrap_or_else(|error| panic!("{install} ({}: {error})", package.display()));
    let distribution = package.join("dist");
    let relative = PathBuf::from(relative.trim());
    let executable = distribution.join(&relative);
    assert!(
        executable.is_file(),
        "{install} ({} is missing)",
        executable.display()
    );
    let installed = fs::read_to_string(distribution.join("version")).unwrap_or_default();
    assert_eq!(
        installed.trim().trim_start_matches('v'),
        pinned_electron_version(),
        "{install} (another Electron version is unpacked)"
    );
    (distribution, relative)
}

/// The installed Electron executable.
fn electron_executable() -> PathBuf {
    let (distribution, relative) = electron_distribution();
    distribution.join(relative)
}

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

struct Deployment {
    running: RunningRelay,
    ingress: EmbeddedIngress,
    /// The TLS terminator's address: what the device dials.
    terminator: SocketAddr,
    /// The classical CA trusted by Electron's external TLS stack.
    server_ca_pem: String,
    topology: FixtureTopology,
    oidc: OidcFixture,
}

/// Start an embedded relay that accepts key proofs for `localhost`, behind a
/// TLS terminator on loopback with no client authentication.
async fn deploy() -> Deployment {
    let pki = FixturePki::new().expect("PKI");
    // Electron uses Chromium/BoringSSL for the outer TLS connection. Keep
    // that compatibility edge classical while the device identity and relay
    // key-proof CA above stay on the ML-DSA default.
    let server_pki = FixturePki::new_classical().expect("classical server PKI");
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
            drop_request_headers: Vec::new(),
        },
    )
    .await
    .expect("embedded relay");
    let ingress = running.embedded().expect("ingress").clone();

    let server = server_pki
        .issue_server("localhost")
        .expect("server certificate");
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
        server_ca_pem: server_pki.server_ca.certificate_pem,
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

/// One row of the operating system's process table.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Listed {
    pid: u32,
    parent: u32,
    /// When the process was created, where the listing says: on Windows the
    /// `Win32_Process.CreationDate` as a file time (100 ns ticks).  `None`
    /// on Unix, whose listing does not carry it (see [`may_be_parent`]).
    created: Option<u64>,
    command: String,
}

/// What a listing's lines carry between the parent id and the command line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListingColumns {
    /// `pid parent command-line`: `ps` on Unix.
    PidParentCommand,
    /// `pid parent created command-line`, `created` a file time or `-`
    /// where Windows gives none: [`WINDOWS_PROCESS_LIST`].
    PidParentCreatedCommand,
}

/// `pid parent created command-line`, one process a line.  `created` is the
/// creation time as a file time, or `-` for the few system processes that
/// have none.
#[cfg(windows)]
const WINDOWS_PROCESS_LIST: &str = "Get-CimInstance Win32_Process | ForEach-Object { $created = if ($_.CreationDate) { $_.CreationDate.ToFileTimeUtc() } else { '-' }; '{0} {1} {2} {3}' -f $_.ProcessId, $_.ParentProcessId, $created, $_.CommandLine }";

/// The rows of a listing's text.  A line that does not begin with two
/// process ids is not a row.
fn parse_listing(text: &str, columns: ListingColumns) -> Vec<Listed> {
    fn word(rest: &str) -> (&str, &str) {
        let rest = rest.trim_start();
        rest.split_once(char::is_whitespace).unwrap_or((rest, ""))
    }
    text.lines()
        .filter_map(|line| {
            let (pid, rest) = word(line);
            let (parent, rest) = word(rest);
            let (created, command) = match columns {
                ListingColumns::PidParentCommand => (None, rest),
                ListingColumns::PidParentCreatedCommand => {
                    let (created, rest) = word(rest);
                    // A word that is no time leaves the row in the table,
                    // without one: a row is never dropped for its time.
                    (created.parse().ok(), rest)
                }
            };
            Some(Listed {
                pid: pid.parse().ok()?,
                parent: parent.parse().ok()?,
                created,
                command: command.trim().to_owned(),
            })
        })
        .collect()
}

/// Every process, or `None` when the listing could not be made.
fn try_process_table() -> Option<Vec<Listed>> {
    #[cfg(unix)]
    let (output, columns) = (
        std::process::Command::new("ps")
            .args(["-axww", "-o", "pid=,ppid=,command="])
            .output(),
        ListingColumns::PidParentCommand,
    );
    #[cfg(windows)]
    let (output, columns) = (
        std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                WINDOWS_PROCESS_LIST,
            ])
            .output(),
        ListingColumns::PidParentCreatedCommand,
    );
    let output = output.ok().filter(|output| output.status.success())?;
    Some(parse_listing(
        &String::from_utf8_lossy(&output.stdout),
        columns,
    ))
}

/// Every process.  The listing must name this very process, with its
/// command line (and on Windows its creation time): an empty or truncated
/// listing would make every "nothing is left" below pass over nothing.
fn process_table() -> Vec<Listed> {
    let table = try_process_table().expect("the process listing");
    let own = std::process::id();
    assert!(
        table
            .iter()
            .any(|listed| listed.pid == own && !listed.command.is_empty()),
        "the process listing does not name this test process ({own}); {} rows",
        table.len()
    );
    // Likewise the creation times the descendant check orders parent and
    // child by: a Windows listing without them would follow every link.
    #[cfg(windows)]
    assert!(
        table
            .iter()
            .any(|listed| listed.pid == own && listed.created.is_some()),
        "the process listing gives this test process ({own}) no creation time"
    );
    table
}

/// Whether `command` carries `marker`.  A Windows path is not
/// case-sensitive, and Chromium may respell the drive letter.
fn names(command: &str, marker: &str) -> bool {
    if cfg!(windows) {
        command.to_lowercase().contains(&marker.to_lowercase())
    } else {
        command.contains(marker)
    }
}

/// Every process of `table` whose command line carries `marker`.
fn processes_naming(table: &[Listed], marker: &str) -> Vec<Listed> {
    table
        .iter()
        .filter(|listed| names(&listed.command, marker))
        .cloned()
        .collect()
}

/// Whether a process created at `child` can be the child of the process
/// listed with the id its parent link names, created at `parent`.
///
/// A parent link is only an id.  Windows keeps a dead parent's id in its
/// orphaned child's row and gives the id to a later process, so the link of
/// a long-lived orphan can name a process that did not exist when the
/// orphan was started.  A child cannot be older than its parent: such a
/// link is not followed.  Where either time is unknown the link is
/// followed, which errs towards calling a process a descendant.  That is
/// every link on Unix, where the listing carries no times and needs none:
/// an orphan is given a living parent (`init` or a subreaper) at once, so a
/// parent link never names a process that has gone.
fn may_be_parent(parent: Option<u64>, child: Option<u64>) -> bool {
    match (parent, child) {
        (Some(parent), Some(child)) => parent <= child,
        _ => true,
    }
}

/// `root`'s descendants in `table`: the rows reached from `root`'s by
/// parent links a child of that parent could have ([`may_be_parent`]).
fn descendants(table: &[Listed], root: u32) -> Vec<Listed> {
    let created = |pid: u32| {
        table
            .iter()
            .find(|listed| listed.pid == pid)
            .and_then(|listed| listed.created)
    };
    let mut found: Vec<Listed> = Vec::new();
    let mut parents = vec![(root, created(root))];
    while let Some((parent, parent_created)) = parents.pop() {
        for listed in table {
            if listed.parent == parent
                && listed.pid != root
                && may_be_parent(parent_created, listed.created)
                && !found.contains(listed)
            {
                parents.push((listed.pid, listed.created));
                found.push(listed.clone());
            }
        }
    }
    found
}

#[cfg(unix)]
fn unix_pid(pid: u32) -> Option<Pid> {
    i32::try_from(pid).ok().and_then(Pid::from_raw)
}

#[cfg(unix)]
fn alive(pid: u32) -> bool {
    unix_pid(pid).is_some_and(|pid| test_kill_process(pid).is_ok())
}

/// Windows has no signal 0: a process is alive while the table lists it.
#[cfg(windows)]
fn alive(pid: u32) -> bool {
    process_table().iter().any(|listed| listed.pid == pid)
}

/// [`alive`], for a caller that already holds a fresh table: on Windows a
/// listing takes seconds, so it is not made twice.
fn alive_at(table: &[Listed], pid: u32) -> bool {
    if cfg!(windows) {
        table.iter().any(|listed| listed.pid == pid)
    } else {
        alive(pid)
    }
}

/// Whether Electron's process group, which `main` led, still has a member.
#[cfg(unix)]
fn process_group_has_members(main: u32) -> bool {
    unix_pid(main).is_some_and(|group| test_kill_process_group(group).is_ok())
}

/// A Windows process has no process group; the descendant and command-line
/// checks are the whole orphan check there.
#[cfg(windows)]
fn process_group_has_members(_main: u32) -> bool {
    false
}

/// End whatever is left of a run: the bound on every failure path.
#[cfg(unix)]
fn end_run(main: u32, _exited: bool, _marker: Option<&str>) {
    // Electron runs in its own process group, so one signal ends it and
    // every helper it started.  After an ordinary exit the group is empty
    // and this finds nothing.
    if let Some(group) = unix_pid(main) {
        let _ = kill_process_group(group, Signal::KILL);
    }
}

/// End whatever is left of a run: the bound on every failure path.  The
/// main process's tree goes first, by parent links, unless the main process
/// has already been waited for (its id may then be another process's); then
/// whatever still carries the run's user-data directory.
#[cfg(windows)]
fn end_run(main: u32, exited: bool, marker: Option<&str>) {
    let taskkill = |arguments: &[&str]| {
        let _ = std::process::Command::new("taskkill")
            .args(arguments)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    };
    if !exited {
        taskkill(&["/T", "/F", "/PID", &main.to_string()]);
    }
    let Some(marker) = marker else { return };
    for listed in processes_naming(&try_process_table().unwrap_or_default(), marker) {
        taskkill(&["/F", "/PID", &listed.pid.to_string()]);
    }
}

/// `path` resolved, as Electron reports its own paths (`/private/var` on
/// macOS), without the `\\?\` prefix Windows' resolution adds, which
/// Chromium's switches do not carry.
fn resolved(path: &Path) -> PathBuf {
    let path = fs::canonicalize(path).expect("resolve the path");
    match path.to_str().and_then(|text| text.strip_prefix(r"\\?\")) {
        Some(plain) if cfg!(windows) => PathBuf::from(plain),
        _ => path,
    }
}

/// Copy the directory `source` to `target`, which must not exist, keeping
/// symbolic links as links (the macOS frameworks are full of them) and file
/// modes as they are.
fn copy_tree(source: &Path, target: &Path) {
    fs::create_dir(target).unwrap_or_else(|error| panic!("create {}: {error}", target.display()));
    for entry in fs::read_dir(source).expect("read the directory") {
        let entry = entry.expect("a directory entry");
        let kind = entry.file_type().expect("the entry's type");
        let (from, to) = (entry.path(), target.join(entry.file_name()));
        if kind.is_dir() {
            copy_tree(&from, &to);
        } else if kind.is_symlink() {
            #[cfg(unix)]
            std::os::unix::fs::symlink(fs::read_link(&from).expect("read the link"), &to)
                .expect("copy the link");
            #[cfg(windows)]
            panic!(
                "{}: a link in the Electron distribution on Windows",
                from.display()
            );
        } else {
            fs::copy(&from, &to).unwrap_or_else(|error| panic!("copy {}: {error}", from.display()));
        }
    }
}

/// Every file under `root`, as paths relative to it with `/` separators.
fn files_under(root: &Path) -> Vec<String> {
    fn walk(directory: &Path, prefix: &str, found: &mut Vec<String>) {
        for entry in fs::read_dir(directory).expect("read the directory") {
            let entry = entry.expect("a directory entry");
            let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
            if entry.file_type().expect("the entry's type").is_dir() {
                walk(&entry.path(), &format!("{name}/"), found);
            } else {
                found.push(name);
            }
        }
    }
    let mut found = Vec::new();
    walk(root, "", &mut found);
    found.sort();
    found
}

/// How the application reaches Electron.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Host {
    /// `electron <directory>`: the installed Electron on a source directory.
    Unpackaged,
    /// A copy of the Electron distribution with the application in
    /// `resources/app.asar`, started with no argument.
    Packaged,
}

/// The name the packaged executable is given.  Electron takes an
/// application for packaged when its executable is not called `electron`.
const PACKAGED_NAME: &str = "E1Smoke";

/// The addon's path inside the application, with `/` separators.
fn addon_in_application() -> String {
    format!("node_modules/{CLIENT_ADDON_PACKAGE}/client-napi.node")
}

/// What `Electron::prepare` made, and `Electron::spawn` starts.
#[derive(Clone, Debug)]
struct Application {
    host: Host,
    executable: PathBuf,
    /// The directory given to Electron as its argument; none when packaged.
    directory: Option<PathBuf>,
    /// Where the scripts and the addon are: the directory, or the packaged
    /// `resources` directory.
    resources: PathBuf,
}

/// The Electron main process and what it has printed.
struct Electron {
    child: Child,
    /// The main process.  On Unix it leads its own process group.
    pid: u32,
    /// The run's user-data directory, which every helper's command line
    /// carries; none for a second instance, whose end must not take the
    /// first instance's helpers with it.
    marker: Option<String>,
    /// Where the main process connects for its commands (`DRIVER_PORT`).
    /// Not its stdin: on Windows the main process of Electron, a
    /// GUI-subsystem program, saw a piped stdin end at once.  The connection
    /// is also how it knows this driver is alive: the listener and the
    /// connection close when this value is dropped, or the process dies.
    listener: Option<TcpListener>,
    /// The main process's connection, once accepted.
    control: Option<TcpStream>,
    lines: mpsc::UnboundedReceiver<Value>,
    /// Every JSON line taken so far, in order.
    seen: Vec<Value>,
    /// The tasks that hold the read ends of Electron's stdout and stderr.
    readers: Vec<tokio::task::JoinHandle<()>>,
    /// Lines of either stream that carry [`PANIC_MARKER`].  The utility
    /// process's stderr arrives on the main process's stdout, as
    /// `utility_output` lines, so both readers look.
    panics: mpsc::Receiver<String>,
    started: Instant,
}

impl Drop for Electron {
    fn drop(&mut self) {
        // The bound on every failure path: a panic, the scenario timeout.
        let exited = matches!(self.child.try_wait(), Ok(Some(_)));
        end_run(self.pid, exited, self.marker.as_deref());
    }
}

/// How the main process is started, beyond the fixed environment.
#[derive(Clone, Copy, Default)]
struct Launch {
    /// `START_ON_COMMAND=1`: the client starts on a `start` command, so
    /// other commands can be sent first.
    start_on_command: bool,
    /// A second instance of an application that is already running.
    second_instance: bool,
}

/// The run's user-data directory under `work`, as command lines carry it.
fn user_data_marker(work: &Path) -> String {
    work.join("user-data").display().to_string()
}

impl Electron {
    fn spawn(application: &Application, work: &Path, launch: Launch) -> Self {
        // The driver's listener, before the process that connects to it.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind the driver port");
        listener
            .set_nonblocking(true)
            .expect("a non-blocking listener");
        let port = listener.local_addr().expect("the driver port").port();
        let listener = TcpListener::from_std(listener).expect("the driver listener");
        let mut command = Command::new(&application.executable);
        // Extra Chromium switches, for a host with no display; see the top.
        if let Ok(extra) = env::var("E1_ELECTRON_ARGS") {
            command.args(extra.split_whitespace());
        }
        if launch.start_on_command {
            command.env("START_ON_COMMAND", "1");
        }
        if let Some(directory) = &application.directory {
            command.arg(directory);
        }
        command
            .env_remove("ELECTRON_RUN_AS_NODE")
            .env("USER_DATA_DIR", work.join("user-data"))
            .env("PROFILE_PATH", work.join("profile.toml"))
            .env("DEVICE_CERT_PATH", work.join("device-cert.pem"))
            .env("DEVICE_KEY_PATH", work.join("device-key.pem"))
            .env("SERVER_CA_PATH", work.join("server-ca.pem"))
            .env(
                "HARD_TIMEOUT_MS",
                ELECTRON_HARD_TIMEOUT.as_millis().to_string(),
            )
            .env("DRIVER_PORT", port.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        command.process_group(0);
        let marker = (!launch.second_instance).then(|| user_data_marker(work));
        Self::start(command, marker, listener)
    }

    /// Write the profile, the credentials and the application under `work`.
    fn prepare(deployment: &Deployment, work: &Path, host: Host) -> Application {
        let write = |name: &str, contents: &str| {
            fs::write(work.join(name), contents).expect("fixture file");
        };
        let device = deployment.device();
        write("profile.toml", &deployment.profile());
        write("device-cert.pem", &device.certificate.certificate_pem);
        write("device-key.pem", &device.certificate.private_key_pem);
        write("server-ca.pem", &deployment.server_ca_pem);
        fs::create_dir(work.join("user-data")).expect("user data directory");
        // The application Electron runs: a copy of `tests/electron-host`
        // with the addon's package assembled under its `node_modules`, the
        // way an installed application has it.  Nothing in the environment
        // names the library.
        let directory = work.join("app");
        fs::create_dir(&directory).expect("application directory");
        for name in ["main.js", "utility.js", "package.json"] {
            fs::copy(host_directory().join(name), directory.join(name))
                .expect("copy the application");
        }
        install_client_addon_package(&directory, &client_addon())
            .expect("assemble the addon package");
        match host {
            Host::Unpackaged => Application {
                host,
                executable: electron_executable(),
                resources: directory.clone(),
                directory: Some(directory),
            },
            Host::Packaged => Self::package(work, &directory),
        }
    }

    /// Make the packaged layout under `work` from the application in
    /// `directory`, and delete `directory`.
    fn package(work: &Path, directory: &Path) -> Application {
        let (distribution, relative) = electron_distribution();
        let packaged = work.join("packaged");
        copy_tree(&distribution, &packaged);

        // The executable under the application's own name.
        let installed = packaged.join(&relative);
        let executable =
            installed.with_file_name(format!("{PACKAGED_NAME}{}", env::consts::EXE_SUFFIX));
        fs::rename(&installed, &executable).expect("rename the executable");
        // `<bundle>.app/Contents/MacOS/<executable>` on macOS; the
        // executable beside `resources` elsewhere.
        let resources = if cfg!(target_os = "macos") {
            let contents = executable
                .parent()
                .and_then(Path::parent)
                .expect("the bundle's Contents directory");
            // The bundle names its executable.
            let manifest = contents.join("Info.plist");
            let text = fs::read_to_string(&manifest).expect("Info.plist");
            let key = text
                .find("<key>CFBundleExecutable</key>")
                .expect("CFBundleExecutable in Info.plist");
            let (before, after) = text.split_at(key);
            let named = after.replacen(
                "<string>Electron</string>",
                &format!("<string>{PACKAGED_NAME}</string>"),
                1,
            );
            assert_ne!(named, after, "Info.plist names the executable Electron");
            fs::write(&manifest, format!("{before}{named}")).expect("write Info.plist");
            contents.join("Resources")
        } else {
            packaged.join("resources")
        };

        // The application as an archive, the addon unpacked beside it; and
        // not Electron's own default application.
        fs::remove_file(resources.join("default_app.asar")).expect("remove default_app.asar");
        let archive = resources.join("app.asar");
        asar::pack(directory, &archive, &|path| {
            path.last().is_some_and(|name| name.ends_with(".node"))
        })
        .expect("pack the application");
        assert_eq!(
            files_under(&asar::unpacked_directory(&archive)),
            [addon_in_application()],
            "the addon, and only the addon, is unpacked"
        );
        // Nothing can be read from the source directory from here on.
        fs::remove_dir_all(directory).expect("remove the source directory");
        Application {
            host: Host::Packaged,
            executable,
            directory: None,
            resources,
        }
    }

    fn start(mut command: Command, marker: Option<String>, listener: TcpListener) -> Self {
        let mut child = command.spawn().expect("start Electron");
        let pid = child.id().expect("Electron's process id");
        let stdout = child.stdout.take().expect("stdout");
        let stderr = child.stderr.take().expect("stderr");
        let (sender, lines) = mpsc::unbounded_channel();
        let (panic_sender, panics) = mpsc::channel(PANIC_LINES);
        let stdout_panics = panic_sender.clone();
        let output = tokio::spawn(async move {
            let mut reader = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                if line.contains(PANIC_MARKER) {
                    let _ = stdout_panics.try_send(format!("stdout: {line}"));
                }
                // Chromium may print lines of its own; only ours are JSON.
                let value = serde_json::from_str(&line)
                    .unwrap_or_else(|_| serde_json::json!({"type": "main_output", "line": line}));
                if sender.send(value).is_err() {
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
        Self {
            child,
            pid,
            marker,
            listener: Some(listener),
            control: None,
            lines,
            seen: Vec::new(),
            readers: vec![output, errors],
            panics,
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

    /// Fail if any process of this run printed a native panic.  No scenario
    /// here expects one.  Called once the main process has exited: the
    /// readers are given [`READER_BOUND`] to reach the end of its streams, so
    /// a panic printed during the stop is seen too.  After [`Self::die`] the
    /// readers are gone and only what was printed before it is covered.
    async fn assert_no_native_panic(&mut self, label: &str) {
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
        assert!(
            found.is_empty(),
            "{label}: a native panic was printed:\n{}",
            found.join("\n")
        );
    }

    /// Close the driver's side of the channel, as the death of this
    /// process would.
    fn vanish(&mut self) {
        self.control = None;
        self.listener = None;
    }

    /// Close everything this process holds of Electron's, as its death
    /// would: the channel, and the read ends of Electron's stdout and
    /// stderr, so that whatever Electron writes from here on fails.
    async fn die(&mut self) {
        // A reset, not an orderly close: what the main process reads when
        // the driver is killed with the connection in use.
        if let Some(control) = &self.control {
            control.set_zero_linger().expect("make the close a reset");
        }
        self.vanish();
        for reader in self.readers.drain(..) {
            reader.abort();
            // The task, and with it the pipe's read end, is gone once this
            // returns.
            let _ = reader.await;
        }
    }

    async fn command(&mut self, command: &str) {
        self.commands(&[command]).await;
    }

    /// Several commands in one write, so that the main process reads them
    /// together.  Written one at a time, a command that follows a `stop`
    /// races the stop itself: the ordered stop takes about 10 ms, the main
    /// process then exits and closes this connection, and a later write
    /// fails with a broken pipe (task row E1-67).
    async fn commands(&mut self, commands: &[&str]) {
        if self.control.is_none() {
            let listener = self.listener.as_ref().expect("the driver is still there");
            let (stream, _) = timeout(STEP, listener.accept())
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "the main process did not connect to the driver port within {STEP:?}; seen {:#?}",
                        self.seen
                    )
                })
                .expect("accept the main process's connection");
            self.control = Some(stream);
        }
        let control = self.control.as_mut().expect("the connection");
        let mut text = String::new();
        for command in commands {
            text.push_str(command);
            text.push('\n');
        }
        control
            .write_all(text.as_bytes())
            .await
            .expect("write the command");
        control.flush().await.expect("flush the command");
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
    application: &Application,
    work: &Path,
    ending: Ending,
) {
    let pinned = pinned_electron_version();
    let marker = user_data_marker(work);
    let packaged = application.host == Host::Packaged;

    // A real Electron main process, of the pinned version.
    let main = electron
        .wait("main ready", |line| line["type"] == "main_ready")
        .await;
    assert_eq!(main["electron"], pinned.as_str());
    assert_eq!(main["processType"], "browser");
    let main_pid = u32::try_from(main["pid"].as_i64().expect("main pid")).expect("a pid");
    assert_eq!(
        main_pid, electron.pid,
        "the process started is the main one"
    );
    // Packaged or not, as Electron itself tells an application: by the
    // executable's name, by whether the application came as an argument,
    // and by where the application is.
    assert_eq!(main["packaged"], packaged, "{main}");
    assert_eq!(main["defaultApp"], !packaged, "{main}");
    let application_path = resolved(Path::new(main["appPath"].as_str().expect("appPath")));
    let expected = if packaged {
        application.resources.join("app.asar")
    } else {
        application.resources.clone()
    };
    assert_eq!(application_path, resolved(&expected), "{main}");

    // A real utility process: another process, of type `utility`.
    let hello = electron.utility("hello").await;
    assert_eq!(hello["processType"], "utility");
    assert_eq!(hello["electron"], pinned.as_str());
    let utility_pid = u32::try_from(hello["pid"].as_i64().expect("utility pid")).expect("a pid");
    assert_ne!(utility_pid, main_pid);
    assert!(alive(utility_pid), "the utility process is running");
    // Its script is the application's: inside the archive when packaged.
    let script = PathBuf::from(hello["script"].as_str().expect("the utility script"));
    assert_eq!(script.file_name(), Some("utility.js".as_ref()), "{hello}");
    assert_eq!(
        script.parent().and_then(Path::file_name),
        Some(if packaged { "app.asar" } else { "app" }.as_ref()),
        "{hello}"
    );

    // The addon, built by plain `cargo build`, loads there and starts.  The
    // library the process mapped (its own report of its shared objects) is
    // the application's: when packaged, the file under `app.asar.unpacked`,
    // not a copy Electron extracted from the archive to somewhere else.
    let loaded = electron.utility("loaded").await;
    let mapped = loaded["addon"]
        .as_str()
        .unwrap_or_else(|| panic!("the utility process did not find the mapped addon: {loaded}"));
    let on_disk = if packaged {
        asar::unpacked_directory(&application.resources.join("app.asar"))
    } else {
        application.resources.clone()
    };
    let on_disk = addon_in_application()
        .split('/')
        .fold(on_disk, |path, part| path.join(part));
    assert_eq!(resolved(Path::new(mapped)), resolved(&on_disk), "{loaded}");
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
    // The command went over the driver's connection, and the main process
    // said it had it.
    assert!(
        electron
            .seen
            .iter()
            .any(|line| line["type"] == "driver_connected"),
        "the main process never said it reached the driver: {:#?}",
        electron.seen
    );
    assert_eq!(status["status"]["state"], "ready", "{status}");
    assert_eq!(status["status"]["sessions"], 1, "{status}");
    assert_eq!(
        status["status"]["device_id"],
        deployment.device().id.to_string().as_str()
    );
    assert_eq!(status["status"]["session"]["session_id"], session.as_str());

    // The marker the last check looks for does name this run's processes
    // while they live, so finding none afterwards means they are gone.
    // Likewise the descendants of the main process, taken now: the utility
    // process is one of them, and none may be there afterwards.
    let table = process_table();
    let running = processes_naming(&table, &marker);
    assert!(
        !running.is_empty(),
        "no running process carries the run's user-data directory; the orphan check would prove nothing"
    );
    let tree = descendants(&table, main_pid);
    assert!(
        tree.iter().any(|listed| listed.pid == utility_pid),
        "the utility process is not among the main process's descendants: {tree:#?}"
    );
    #[cfg(unix)]
    assert!(
        process_group_has_members(main_pid),
        "Electron's process group is empty while it runs; the group check would prove nothing"
    );
    eprintln!(
        "processes of this run while it is up: {} carry the user-data directory, {} descend from the main process",
        running.len(),
        tree.len()
    );

    // A second instance of the application, on the same user-data
    // directory, refuses to run: it would start a second client for the
    // same device.  The first is not disturbed.
    let mut second = Electron::spawn(
        application,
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
    second.assert_no_native_panic("the second instance").await;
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
            electron.commands(&["stop", "stop", "quit"]).await;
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
    electron.assert_no_native_panic("Electron").await;

    // Nothing is left: not the utility process; no helper of this run (each
    // carries the run's user-data directory on its command line); none of
    // the processes that descended from the main process while it ran; and,
    // on Unix, no member of Electron's process group.
    let deadline = Instant::now() + ORPHAN_BOUND;
    loop {
        let table = process_table();
        let named = processes_naming(&table, &marker);
        // The same process: the same id and command line.  Not its parent,
        // which on Unix is no longer the main process once that has gone.
        let survivors: Vec<&Listed> = table
            .iter()
            .filter(|now| {
                tree.iter()
                    .any(|then| then.pid == now.pid && then.command == now.command)
            })
            .collect();
        let group = process_group_has_members(main_pid);
        let utility = alive_at(&table, utility_pid);
        if named.is_empty() && survivors.is_empty() && !group && !utility {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "processes left after Electron exited (utility alive: {utility}; process group has members: {group}); carrying the user-data directory: {named:#?}; descendants still there: {survivors:#?}"
        );
        sleep(Duration::from_millis(100)).await;
    }

    // The supervisor's events all crossed the port before the exit.
    assert!(
        !electron.seen.iter().any(|line| {
            matches!(
                line["type"].as_str(),
                Some(
                    "utility_error"
                        | "hard_timeout"
                        | "driver_gone"
                        | "stop_bound_exceeded"
                        | "main_uncaught"
                )
            ) || line["message"]["type"] == "failed"
        }),
        "an unexpected line: {:#?}",
        electron.seen
    );
}

async fn run_to(ending: Ending, host: Host) {
    // Fail before anything starts if a prerequisite is missing.
    let _ = (electron_executable(), client_addon());
    let started = Instant::now();
    let deployment = deploy().await;
    let work = tempfile::tempdir().expect("work directory");
    // Resolved, because Electron reports its paths resolved (`/private/var`).
    let work_path = resolved(work.path());
    let application = Electron::prepare(&deployment, &work_path, host);
    let mut electron = Electron::spawn(&application, &work_path, Launch::default());

    let outcome = timeout(
        SCENARIO_BOUND,
        scenario(&deployment, &mut electron, &application, &work_path, ending),
    )
    .await;
    // Dropping ends whatever is left of the run.
    drop(electron);
    outcome.unwrap_or_else(|_| panic!("the scenario did not finish within {SCENARIO_BOUND:?}"));
    deployment.running.shutdown().await.expect("relay shutdown");
    eprintln!(
        "E1-15 Electron utilityProcess smoke ({host:?}, {ending:?}): passed in {:.1} s",
        started.elapsed().as_secs_f64()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Electron installed in tests/electron-host and a built client-napi; see the top of this file"]
async fn the_client_addon_runs_in_an_electron_utility_process() {
    run_to(Ending::StopCommand, Host::Unpackaged).await;
}

/// Quitting the application stops the client in order first: without the
/// fixture's `before-quit` handling the utility process dies with the
/// application and the `stopped` event never comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Electron installed in tests/electron-host and a built client-napi; see the top of this file"]
async fn quitting_the_application_stops_the_client_in_order() {
    run_to(Ending::Quit, Host::Unpackaged).await;
}

/// E1-17: the same scenario from a packaged layout: the application in
/// `app.asar`, the addon in `app.asar.unpacked`, no argument.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Electron installed in tests/electron-host and a built client-napi; see the top of this file"]
async fn the_packaged_application_loads_the_addon_from_asar_unpacked() {
    run_to(Ending::StopCommand, Host::Packaged).await;
}

/// E1-17: quitting the packaged application stops the client in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Electron installed in tests/electron-host and a built client-napi; see the top of this file"]
async fn quitting_the_packaged_application_stops_the_client_in_order() {
    run_to(Ending::Quit, Host::Packaged).await;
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
    let work_path = resolved(work.path());
    let application = Electron::prepare(&deployment, &work_path, Host::Unpackaged);
    let mut electron = Electron::spawn(
        &application,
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
        electron.assert_no_native_panic("Electron").await;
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

/// The driver's channel is its liveness: when it closes -- as it does when
/// the driving process dies, however it dies -- the application stops the
/// client in order and exits by itself, and says why it concluded the
/// driver was gone.  (The exit is 0 because the ordered stop finished inside
/// the fixture's two seconds; past them it kills the utility process and
/// exits 6.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Electron installed in tests/electron-host and a built client-napi; see the top of this file"]
async fn a_vanished_driver_stops_the_application_in_order() {
    let _ = (electron_executable(), client_addon());
    let deployment = deploy().await;
    let work = tempfile::tempdir().expect("work directory");
    let work_path = resolved(work.path());
    let marker = user_data_marker(&work_path);
    let application = Electron::prepare(&deployment, &work_path, Host::Unpackaged);
    let mut electron = Electron::spawn(&application, &work_path, Launch::default());
    let outcome = timeout(SCENARIO_BOUND, async {
        electron.event("ready").await;
        // A command first, so the connection is one this driver accepted.
        electron.command("status").await;
        electron.utility("status").await;
        assert!(
            !processes_naming(&process_table(), &marker).is_empty(),
            "no running process carries the run's user-data directory"
        );

        electron.vanish();
        let gone = electron
            .wait("driver gone", |line| line["type"] == "driver_gone")
            .await;
        assert_eq!(gone["connected"], true, "{gone}");
        assert!(
            matches!(gone["reason"].as_str(), Some("end" | "close" | "error")),
            "{gone}"
        );
        let stopped = electron.event("stopped").await;
        assert_eq!(stopped["request"], "stop request", "{stopped}");
        let exit = electron
            .wait("utility exit", |line| line["type"] == "utility_exit")
            .await;
        assert_eq!(exit["code"], 0, "{exit}");
        let status = timeout(STEP, electron.child.wait())
            .await
            .expect("Electron exits in time")
            .expect("Electron's exit status");
        assert_eq!(status.code(), Some(0), "Electron's exit status: {status:?}");
        electron.assert_no_native_panic("Electron").await;
        assert!(
            !electron
                .seen
                .iter()
                .any(|line| line["type"] == "utility_error" || line["type"] == "hard_timeout"),
            "an unexpected line: {:#?}",
            electron.seen
        );

        let deadline = Instant::now() + ORPHAN_BOUND;
        loop {
            let named = processes_naming(&process_table(), &marker);
            let group = process_group_has_members(electron.pid);
            if named.is_empty() && !group {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "processes left after the driver vanished (process group has members: {group}): {named:#?}"
            );
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    drop(electron);
    outcome.unwrap_or_else(|_| panic!("the scenario did not finish within {SCENARIO_BOUND:?}"));
    deployment.running.shutdown().await.expect("relay shutdown");
}

/// The same when the driver is dead rather than only silent: with the
/// channel, Electron's stdout and its stderr all closed at the other end,
/// every line the fixture writes fails, and it must still stop and exit.
/// (Found by killing a driver by hand: a write to the closed stdout threw
/// in the main process before the call that ends it, and the main process
/// stayed.)  Nothing can be read from Electron here; what is checked is
/// that it exits, 0, and leaves nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Electron installed in tests/electron-host and a built client-napi; see the top of this file"]
async fn a_dead_driver_leaves_no_application() {
    let _ = (electron_executable(), client_addon());
    let deployment = deploy().await;
    let work = tempfile::tempdir().expect("work directory");
    let work_path = resolved(work.path());
    let marker = user_data_marker(&work_path);
    let application = Electron::prepare(&deployment, &work_path, Host::Unpackaged);
    let mut electron = Electron::spawn(&application, &work_path, Launch::default());
    let outcome = timeout(SCENARIO_BOUND, async {
        electron.event("ready").await;
        electron.command("status").await;
        electron.utility("status").await;
        assert!(
            !processes_naming(&process_table(), &marker).is_empty(),
            "no running process carries the run's user-data directory"
        );

        electron.die().await;
        let status = timeout(STEP, electron.child.wait())
            .await
            .expect("Electron exits in time")
            .expect("Electron's exit status");
        assert_eq!(status.code(), Some(0), "Electron's exit status: {status:?}");
        electron.assert_no_native_panic("Electron").await;
        // The fixture leaves this file for an exception nobody caught.
        let uncaught = work_path.join("user-data").join("main-uncaught.json");
        assert!(
            !uncaught.exists(),
            "an uncaught exception in the main process: {}",
            fs::read_to_string(&uncaught).unwrap_or_default()
        );
        let deadline = Instant::now() + ORPHAN_BOUND;
        loop {
            let named = processes_naming(&process_table(), &marker);
            let group = process_group_has_members(electron.pid);
            if named.is_empty() && !group {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "processes left after the driver died (process group has members: {group}): {named:#?}"
            );
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    drop(electron);
    outcome.unwrap_or_else(|_| panic!("the scenario did not finish within {SCENARIO_BOUND:?}"));
    deployment.running.shutdown().await.expect("relay shutdown");
}

// The listing and the descendant computation are functions of text and of a
// table, so these run on every platform, without Electron and not ignored.

fn row(pid: u32, parent: u32, created: Option<u64>, command: &str) -> Listed {
    Listed {
        pid,
        parent,
        created,
        command: command.to_owned(),
    }
}

fn pids(mut rows: Vec<Listed>) -> Vec<u32> {
    rows.sort_by_key(|listed| listed.pid);
    rows.into_iter().map(|listed| listed.pid).collect()
}

/// The hosted Windows failure: a compiler telemetry process outlived the
/// build step that started it, and the Electron utility process was then
/// given that dead parent's id.
#[test]
fn an_orphan_older_than_the_process_now_holding_its_parents_id_is_not_a_descendant() {
    let table = [
        row(4, 0, None, ""),
        row(7252, 5896, Some(2_000), "electron.exe packaged"),
        row(5048, 7252, Some(2_010), "electron.exe --type=utility"),
        row(6100, 7252, Some(2_005), "electron.exe --type=gpu-process"),
        row(8732, 5048, Some(1_000), "VCTIP.EXE"),
        // What the orphan started is older than the utility process too.
        row(8800, 8732, Some(1_001), "conhost.exe"),
    ];
    assert_eq!(pids(descendants(&table, 7252)), [5048, 6100]);
}

#[test]
fn a_chain_of_processes_each_no_older_than_its_parent_is_found_whole() {
    let table = [
        row(100, 1, Some(50), "electron"),
        row(200, 100, Some(60), "utility"),
        row(300, 200, Some(60), "started in the same tick as its parent"),
        row(400, 300, Some(75), "great-grandchild"),
        row(500, 1, Some(70), "another tree"),
        row(600, 500, Some(80), "another tree's child"),
    ];
    assert_eq!(pids(descendants(&table, 100)), [200, 300, 400]);
    assert_eq!(pids(descendants(&table, 500)), [600]);
}

/// A link is dropped only on evidence.  Without a time on either side
/// (every Unix row; a Windows system process; a root the table does not
/// list) it is followed, so a missing time can add a process to the check
/// and never take one out.
#[test]
fn a_link_without_both_creation_times_is_followed() {
    let unix = [
        row(100, 1, None, "electron"),
        row(200, 100, None, "utility"),
        row(300, 200, None, "helper"),
    ];
    assert_eq!(pids(descendants(&unix, 100)), [200, 300]);

    let mixed = [
        row(100, 1, None, "electron"),
        row(200, 100, Some(10), "child of a parent without a time"),
        row(300, 200, None, "child without a time"),
        row(400, 300, Some(5), "child of a parent without a time"),
    ];
    assert_eq!(pids(descendants(&mixed, 100)), [200, 300, 400]);

    let unlisted_root = [row(200, 100, Some(10), "utility")];
    assert_eq!(pids(descendants(&unlisted_root, 100)), [200]);
}

#[test]
fn a_table_whose_links_loop_ends_and_never_lists_the_root() {
    let table = [
        row(100, 300, Some(10), "root"),
        row(200, 100, Some(10), "child"),
        row(
            300,
            200,
            Some(10),
            "grandchild, and the root's listed parent",
        ),
    ];
    assert_eq!(pids(descendants(&table, 100)), [200, 300]);
}

#[test]
fn a_windows_listing_carries_each_creation_time() {
    let text = "0 0 - \r\n\
                4 0 134099999990000000 \r\n\
                7252 5896 134100000000000000 \"C:\\a b\\electron.exe\" --user-data-dir=C:\\t\r\n\
                not a row\r\n\
                8732 5048 yesterday VCTIP.EXE\r\n\
                8733 5048\r\n";
    assert_eq!(
        parse_listing(text, ListingColumns::PidParentCreatedCommand),
        [
            row(0, 0, None, ""),
            row(4, 0, Some(134_099_999_990_000_000), ""),
            row(
                7252,
                5896,
                Some(134_100_000_000_000_000),
                "\"C:\\a b\\electron.exe\" --user-data-dir=C:\\t"
            ),
            row(8732, 5048, None, "VCTIP.EXE"),
            row(8733, 5048, None, ""),
        ]
    );
}

#[test]
fn a_unix_listing_carries_no_creation_time() {
    let text = "    1     0 /sbin/launchd\n  812     1 /usr/bin/electron --type=utility 7 x\n  900   812\n";
    assert_eq!(
        parse_listing(text, ListingColumns::PidParentCommand),
        [
            row(1, 0, None, "/sbin/launchd"),
            row(812, 1, None, "/usr/bin/electron --type=utility 7 x"),
            row(900, 812, None, ""),
        ]
    );
}
