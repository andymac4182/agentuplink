//! Task row E1-10: the embedded deployment, end to end.
//!
//! What runs, all real processes on this host:
//!
//! * **Envoy** (a container) terminates TLS and balances every request and
//!   WebSocket upgrade round-robin across the hosts that pass its health
//!   check, and only those (its panic mode is off).  It asks for no client
//!   certificate and closes any stream silent for [`LB_IDLE_SECONDS`].
//! * three **Node hosts** (`e1_embedded_node/host.js`): an ordinary web
//!   application with its own routes and a stub login, each embedding the
//!   relay through `relay-napi` in cluster mode with a private TCP and UDP peer
//!   listener on loopback;
//! * the real **`tunnel-authority serve`**: membership publisher and
//!   checkpoint responder;
//! * **Redis** behind a local TLS forwarder (the relay requires `rediss://`);
//! * a headless **device** (`e1_embedded_node/device.js`): the supervised
//!   client through `client-napi`, with its credentials in memory, proving
//!   its key in protocol.
//!
//! The eight acceptance cases (and case 9, root discovery, E1-12) run in one scenario, in the order the comments
//! in [`scenario`] number them, because they share the deployment and several
//! depend on where earlier sockets landed.
//!
//! **A failing run keeps its evidence (task row E1-29).**  The failure names
//! a directory holding what every process wrote: each Node host's stdout and
//! stderr (the relay's own log, `info` unless `E1_HOST_LOG` says otherwise),
//! the device's events and stderr, the authority's streams, Envoy's access
//! log (one line a stream: request path, response flags, duration
//! and byte counts), Envoy's own view of the three hosts and its balancing
//! counters, and this gate's own record of scheduling stalls and load
//! average.  Hosts stopped or killed earlier in the scenario are kept too.
//! `E1_EVIDENCE_DIR` names the parent directory; the default is the system
//! temporary directory.  Lines carrying a per-run secret, a key, a bearer
//! token or the echo canary are withheld, so the directory holds identifiers,
//! phases and counters only.  A passing run writes nothing.
//!
//! Requirements: `TEST_REDIS_URL` (a disposable loopback Redis with ACL
//! administration), Docker, `node`, and built `tunnel-relay`,
//! `tunnel-authority`, `tunnel-mcp-fixture`, `relay-napi` and `client-napi`.  Every certificate,
//! key and token is generated for the run.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use redis_transport::Request as RedisRequest;
use std::{
    env, fs,
    net::{SocketAddr, TcpListener, UdpSocket},
    path::{Path, PathBuf},
    process::ExitStatus,
    sync::Arc,
    time::{Duration, Instant},
};
use tunnel_test_harness::redis_fixture;

use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{HeaderMap, Request, body::Bytes};
use hyper_util::rt::TokioIo;
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
};
use serde_json::{Value, json};
use tokio::{
    net::TcpStream,
    process::Command,
    sync::watch,
    time::{sleep, timeout},
};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::{
    Message, client::IntoClientRequest, http::HeaderValue, protocol::frame::coding::CloseCode,
};
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{Catalog, RedisCatalog};
use tunnel_protocol::device_proof::{
    CONTROL_KEY_PROOF_SUBPROTOCOL, DEVICE_PROOF_REJECTED_CLOSE_REASON, DeviceProof,
    DeviceProofMessage, DeviceProofRole, DeviceProofTranscript, decode_device_proof_message,
    encode_device_proof_message,
};
use tunnel_test_harness::{
    ClusterFixture, DeviceFixture, FixturePki, FixtureTopology, ManagedProcess, OidcFixture,
    ProcessSpec, RsaFixtureKey,
    node_addon::{install_client_addon_package, install_relay_addon_package},
};
use tunnel_transport::{load_server_config_from_pem, sign_key_proof};
use uuid::Uuid;

#[path = "common/m7_deployment.rs"]
mod common;
use common::{
    FixtureFiles, ProcessConfigFixture, RedisTlsProxy, base64_url, free_tcp_addr,
    parse_plaintext_upstream, relay_binary_path, toml_path, toml_string, wait_for_exit,
};

#[path = "common/listener_reservation.rs"]
mod listener_reservation;

type Gate<T = ()> = Result<T, String>;

/// Envoy's stream idle timeout.  Longer than the relay's 10 s Ping interval,
/// far shorter than a session is expected to live.
const LB_IDLE_SECONDS: u64 = 15;
/// How long the idle case leaves the session silent: several idle timeouts.
const IDLE_OBSERVATION: Duration = Duration::from_secs(50);
/// The device's data-socket rotation interval for this run.
const ROTATION_SECONDS: u64 = 100;
/// How many consecutive balanced answers show which hosts Envoy balances
/// over: two rounds of a three-host round-robin.
const BALANCED_PROOF: usize = 6;
/// How long Envoy may take to act on a host's changed health check answer.
/// It checks every 0.5 s and one answer decides.
const BALANCER_BOUND: Duration = Duration::from_secs(20);
/// The counters of the balanced cluster quoted in a failure.
const BALANCER_STATS: [&str; 6] = [
    "membership_total",
    "membership_healthy",
    "lb_healthy_panic",
    "upstream_cx_total",
    "upstream_cx_connect_fail",
    "upstream_rq_total",
];
const ENVOY_IMAGE: &str = include_str!("../../../examples/envoy/envoy-image.txt");
const PREFIX: &str = "/tunnel";
const CANARY: &str = "e1-10-device-canary:";
const STEP: Duration = Duration::from_secs(60);
const PROCESS_BOUND: Duration = Duration::from_secs(15);
const SCENARIO_BOUND: Duration = Duration::from_secs(900);
const NODE_IDS: [&str; 3] = ["relay-a", "relay-b", "relay-c"];
const INCARNATION: &str = "e1-incarnation-a";
/// Case 5: how soon after a member is killed a request for its device must be
/// refused at once, as not dispatched.  One refresh pass: a 5 s tick plus a
/// 5 s probe deadline, with margin.
const MISSED_BOUND: Duration = Duration::from_secs(14);
/// Case 5: the longest a request already riding the pooled peer connection
/// to a killed owner may wait for its typed answer (E1-23): the peer
/// connection liveness timeout (15 s, kept honest by QUIC keep-alive every
/// 5 s), with margin for scheduling on a loaded host.  It was the peer idle
/// timeout, 60 s, before E1-23.
const IN_WINDOW_BOUND: Duration = Duration::from_secs(22);

fn fail<T>(message: impl Into<String>) -> Gate<T> {
    Err(message.into())
}

fn require(condition: bool, message: impl Into<String>) -> Gate {
    if condition { Ok(()) } else { fail(message) }
}

fn here(name: &str) -> String {
    format!(
        "{}/tests/e1_embedded_node/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

/// A built artifact in Cargo's active profile directory.
fn built(name: &str) -> Gate<PathBuf> {
    common::built_binary_path(name).map_err(|error| error.to_string())
}

fn addon(name: &str) -> Gate<PathBuf> {
    built(&format!(
        "{}{name}{}",
        env::consts::DLL_PREFIX,
        env::consts::DLL_SUFFIX
    ))
}

async fn run(binary: &Path, args: &[String]) -> Gate {
    let mut spec = ProcessSpec::new(binary);
    for arg in args {
        spec = spec.arg(arg);
    }
    let mut process = ManagedProcess::spawn("e1-offline-command", spec)
        .await
        .map_err(|error| error.to_string())?;
    let status = wait_for_exit(&mut process, PROCESS_BOUND)
        .await
        .map_err(|error| error.to_string())?;
    let stderr = String::from_utf8_lossy(&process.stderr()).into_owned();
    let _ = process.shutdown(Duration::from_millis(100)).await;
    require(
        status.success(),
        format!("{} {:?} failed: {stderr}", binary.display(), args.first()),
    )
}

async fn docker(args: &[&str]) -> Gate<String> {
    let output = timeout(STEP, Command::new("docker").args(args).output())
        .await
        .map_err(|_| "docker command deadline".to_owned())?
        .map_err(|error| format!("docker: {error}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    } else {
        fail(format!(
            "docker {:?}: {}",
            args.first(),
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}

fn reserve_peer() -> Gate<(SocketAddr, (TcpListener, UdpSocket))> {
    listener_reservation::reserve_listener(|address| {
        let tcp = TcpListener::bind(address)?;
        let udp = UdpSocket::bind(address)?;
        Ok((tcp, udp))
    })
    .map_err(str::to_owned)
}

#[test]
fn peer_listeners_reserve_both_protocols_until_handoff() {
    let automatic = listener_reservation::automatic_ports().unwrap();
    let (peer, reservation) = reserve_peer().unwrap();
    let (sibling, sibling_reservation) = reserve_peer().unwrap();
    assert!(!automatic.contains(&peer.port()));
    assert_ne!(peer, sibling);
    assert!(TcpListener::bind(peer).is_err());
    assert!(UdpSocket::bind(peer).is_err());

    drop(reservation);
    let _tcp = TcpListener::bind(peer).unwrap();
    let _udp = UdpSocket::bind(peer).unwrap();
    assert!(TcpListener::bind(sibling).is_err());
    assert!(UdpSocket::bind(sibling).is_err());
    drop(sibling_reservation);
}

/// One Node host and the relay it embeds.
struct Host {
    index: usize,
    port: u16,
    spec: ProcessSpec,
    peer_reservation: Option<(TcpListener, UdpSocket)>,
    process: Option<ManagedProcess>,
}

struct Deployment {
    _files: FixtureFiles,
    pki: FixturePki,
    lb_port: u16,
    /// Envoy's administration listener, published on loopback: read for the
    /// balancer's own view of the hosts, never for traffic.
    admin_port: u16,
    envoy: String,
    hosts: Vec<Host>,
    authority: Option<ManagedProcess>,
    proxy: Option<RedisTlsProxy>,
    device_spec: ProcessSpec,
    device: Option<ManagedProcess>,
    second_device_spec: ProcessSpec,
    /// The case-7 device, held here so a failure keeps what it wrote.
    second_device: Option<ManagedProcess>,
    topology: FixtureTopology,
    mcp_service: Uuid,
    tls: TlsConnector,
    /// Streams of processes that already ended, for the evidence directory.
    kept: Vec<Kept>,
    /// This gate's own stall and load record, read at a failure.
    pressure: Option<PressureRecord>,
}

/// What one ended process wrote (task row E1-29).
struct Kept {
    name: String,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    /// Newest output past the capture bound, when there was any.
    stdout_newest: Vec<u8>,
    stderr_newest: Vec<u8>,
}

/// The most ended processes whose streams are kept.  The scenario ends
/// about ten; each stream is already bounded at 1 MiB by `ManagedProcess`.
const KEPT_PROCESSES: usize = 32;

/// What a Rust panic prints.  A panic in a task of the relay addon is caught
/// by its runtime, so the scenario can pass over one (task rows E1-64,
/// E1-66); no case here expects one.
const PANIC_MARKER: &str = "panicked at";

/// A line of evidence is withheld if it contains one of these.
const WITHHELD_MARKERS: [&str; 6] = [
    "private key",
    "bearer",
    "token=",
    "password",
    "authorization:",
    "secret",
];

/// A scheduling stall of this gate's own runtime worth recording: a
/// one-second sleep that returned this late.
const STALL_THRESHOLD: Duration = Duration::from_millis(250);
/// The most lines the pressure record keeps.
const PRESSURE_LINES: usize = 2_000;

/// This gate's own measurement of CPU pressure (task row E1-29): how late
/// its one-second timer fired, and the host's load average every ten
/// seconds.  One task owns the record and hands it back when stopped.
struct PressureRecord {
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Vec<String>>,
}

impl PressureRecord {
    fn start() -> Self {
        let (stop, mut stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let started = Instant::now();
            let mut lines = Vec::new();
            let mut tick = 0_u64;
            loop {
                let before = Instant::now();
                tokio::select! {
                    _ = &mut stopped => break,
                    () = sleep(Duration::from_secs(1)) => {}
                }
                let late = before.elapsed().saturating_sub(Duration::from_secs(1));
                if lines.len() >= PRESSURE_LINES {
                    continue;
                }
                if late >= STALL_THRESHOLD {
                    lines.push(format!(
                        "t_ms={} gate_timer_late_ms={}",
                        started.elapsed().as_millis(),
                        late.as_millis()
                    ));
                }
                if tick.is_multiple_of(10) {
                    lines.push(format!(
                        "t_ms={} load_average={}",
                        started.elapsed().as_millis(),
                        load_average().await
                    ));
                }
                tick += 1;
            }
            lines.push(format!(
                "t_ms={} load_average={} (at the failure)",
                started.elapsed().as_millis(),
                load_average().await
            ));
            lines
        });
        Self { stop, task }
    }

    async fn finish(self) -> Vec<String> {
        let _ = self.stop.send(());
        timeout(Duration::from_secs(5), self.task)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_else(|| vec!["the pressure record could not be read".to_owned()])
    }
}

/// The host's load averages as text, or `unavailable`.
async fn load_average() -> String {
    if let Ok(text) = fs::read_to_string("/proc/loadavg") {
        return text.trim().to_owned();
    }
    match timeout(
        Duration::from_secs(2),
        Command::new("sysctl").args(["-n", "vm.loadavg"]).output(),
    )
    .await
    {
        Ok(Ok(output)) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).trim().to_owned()
        }
        _ => "unavailable".to_owned(),
    }
}

/// `bytes` as text with every line that could carry a secret or a payload
/// replaced by a marker, and how many lines were withheld.
///
/// Withheld: a line naming a per-run secret; a line with a credential word
/// in any case ([`WITHHELD_MARKERS`]); a line carrying the echo canary; a
/// line holding something shaped like a JWT; and **every** line of a PEM
/// block, from its `-----BEGIN` to its `-----END`, not only the first.  A
/// block that never ends withholds the rest of the stream.
fn scrub(bytes: &[u8], secrets: &[&str]) -> (String, usize) {
    scrub_lines(bytes, secrets, false)
}

/// The body of [`scrub`].  With `maybe_inside_block` the stream may begin
/// inside a PEM block whose `-----BEGIN` line is not in it: until the first
/// PEM marker, a line shaped like a block's body is withheld as well.
fn scrub_lines(bytes: &[u8], secrets: &[&str], maybe_inside_block: bool) -> (String, usize) {
    let mut withheld = 0;
    let mut in_pem = false;
    let mut before_marker = maybe_inside_block;
    let mut text = String::with_capacity(bytes.len());
    for line in String::from_utf8_lossy(bytes).lines() {
        let begins = line.contains("-----BEGIN ");
        let ends = line.contains("-----END ");
        before_marker &= !begins && !ends;
        let lowered = line.to_ascii_lowercase();
        let secret = secrets
            .iter()
            .any(|secret| !secret.is_empty() && line.contains(secret));
        if in_pem
            || begins
            || ends
            || (before_marker && looks_like_a_pem_body_line(line))
            || secret
            || line.contains(CANARY)
            || looks_like_a_jwt(line)
            || WITHHELD_MARKERS
                .iter()
                .any(|marker| lowered.contains(marker))
        {
            withheld += 1;
            text.push_str("[line withheld]");
        } else {
            text.push_str(line);
        }
        text.push('\n');
        if begins && !ends {
            in_pem = true;
        } else if ends {
            in_pem = false;
        }
    }
    (text, withheld)
}

/// Whether `line` is shaped like a line of a PEM block's body: nothing but
/// base64, and long enough not to be a word.
fn looks_like_a_pem_body_line(line: &str) -> bool {
    let line = line.trim();
    line.len() >= 16
        && line
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
}

/// [`scrub`] for the newest-bytes tail of a stream that outgrew its capture.
///
/// The tail starts at an arbitrary byte, so a line-by-line scrub that
/// begins there is wrong twice.  Its first line is a fragment: the word that
/// would have withheld it (`Bearer`, the first part of a JWT) may be the
/// part that was cut off, so it is always withheld.  And the cut may fall
/// inside a PEM block, whose `-----BEGIN` line is then missing: if an
/// `-----END ` appears before any `-----BEGIN `, everything up to and
/// including that line is withheld.  If the block has not ended inside the
/// tail either, there is no marker at all to say so: until the first marker,
/// every line shaped like a block's body is withheld
/// ([`looks_like_a_pem_body_line`]).  A block that begins in the tail and
/// has not ended withholds the rest, as in [`scrub`].  The tail also ends
/// where the process had got to, so an unfinished last line is withheld as
/// in [`scrub_head`].  A stream with no newline at all is one fragment.
fn scrub_tail(bytes: &[u8], secrets: &[&str]) -> (String, usize) {
    const WITHHELD: &str = "[line withheld]\n";
    let Some(first_newline) = bytes.iter().position(|byte| *byte == b'\n') else {
        return (WITHHELD.to_owned(), 1);
    };
    let rest = String::from_utf8_lossy(&bytes[first_newline + 1..]);
    let begin = rest.find("-----BEGIN ");
    let orphan_end = rest
        .find("-----END ")
        .filter(|end| begin.is_none_or(|begin| *end < begin));
    let body_from = orphan_end.map_or(0, |end| {
        rest[end..]
            .find('\n')
            .map_or(rest.len(), |newline| end + newline + 1)
    });
    let block_lines = rest[..body_from].lines().count();
    let (body, body_withheld) =
        scrub_head_lines(rest[body_from..].as_bytes(), secrets, orphan_end.is_none());
    let mut text = String::with_capacity(body.len() + (block_lines + 1) * WITHHELD.len());
    for _ in 0..=block_lines {
        text.push_str(WITHHELD);
    }
    text.push_str(&body);
    (text, 1 + block_lines + body_withheld)
}

/// [`scrub`] for a stream whose end is not known to be the end of a line:
/// the capture of a stream that outgrew it ends at an arbitrary byte, and a
/// process that is still running may be half-way through writing a line.
/// An unfinished last line -- one with no newline after it -- is withheld:
/// the word that would have withheld it may not have been written yet.
fn scrub_head(bytes: &[u8], secrets: &[&str]) -> (String, usize) {
    scrub_head_lines(bytes, secrets, false)
}

fn scrub_head_lines(bytes: &[u8], secrets: &[&str], maybe_inside_block: bool) -> (String, usize) {
    let complete = bytes
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(0, |newline| newline + 1);
    let (mut text, mut withheld) = scrub_lines(&bytes[..complete], secrets, maybe_inside_block);
    if complete < bytes.len() {
        text.push_str("[line withheld]\n");
        withheld += 1;
    }
    (text, withheld)
}

/// Which end of a kept stream was cut by the capture bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Cut {
    /// The whole stream so far.  Its process may still be writing, so its
    /// last line may be unfinished.
    Neither,
    /// The first mebibyte of a longer stream.
    End,
    /// The newest bytes of a longer stream.
    Start,
}

/// [`scrub`] one kept stream according to where it was cut.  No kept stream
/// is known to end on a whole line: one that outgrew its capture ends at an
/// arbitrary byte, and one within the bound belongs to a process that was
/// read while it was alive.
fn scrub_stream(bytes: &[u8], secrets: &[&str], cut: Cut) -> (String, usize) {
    match cut {
        Cut::Neither | Cut::End => scrub_head(bytes, secrets),
        Cut::Start => scrub_tail(bytes, secrets),
    }
}

/// Whether `line` holds a compact JWT with no label: `eyJ`, then three
/// base64url parts separated by dots.
fn looks_like_a_jwt(line: &str) -> bool {
    let part = |text: &str| {
        text.len() >= 4
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    };
    line.match_indices("eyJ").any(|(start, _)| {
        let token: &str = line[start..]
            .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
            .next()
            .unwrap_or_default();
        let mut parts = token.split('.');
        matches!(
            (parts.next(), parts.next(), parts.next()),
            (Some(header), Some(claims), Some(signature))
                if part(header) && part(claims) && part(signature)
        )
    })
}

/// What one host reports about the tunnel traffic it carried.
#[derive(Debug, Default, Clone)]
struct Seen {
    control: usize,
    data: usize,
}

impl Deployment {
    fn device_fixture(&self, index: usize) -> &DeviceFixture {
        &self.topology.devices_a[index]
    }

    fn service(&self, device: usize) -> Uuid {
        self.topology.service_ids[&self.device_fixture(device).id]
    }

    fn mcp_service(&self) -> Uuid {
        self.mcp_service
    }

    /// One HTTPS request through Envoy.  `instance` pins it to one host.
    async fn request(
        &self,
        method: &str,
        path: &str,
        user: Option<&str>,
        instance: Option<usize>,
        body: &[u8],
    ) -> Gate<(u16, Vec<u8>)> {
        let (status, _headers, body) = self
            .request_with_headers(method, path, user, instance, &[], body)
            .await?;
        Ok((status, body))
    }

    /// One HTTPS request through Envoy, retaining response headers for
    /// protocol exchanges whose state is carried in them (MCP discovery and
    /// the legacy session identifier).  The extra request headers are sent
    /// exactly as supplied so this gate can exercise the embedded drop policy.
    async fn request_with_headers(
        &self,
        method: &str,
        path: &str,
        user: Option<&str>,
        instance: Option<usize>,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Gate<(u16, HeaderMap, Vec<u8>)> {
        let exchange = async {
            let stream = TcpStream::connect(("127.0.0.1", self.lb_port))
                .await
                .map_err(|error| format!("connect to Envoy: {error}"))?;
            let name = ServerName::try_from("localhost").map_err(|error| error.to_string())?;
            let stream = self
                .tls
                .connect(name, stream)
                .await
                .map_err(|error| format!("TLS to Envoy: {error}"))?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(|error| error.to_string())?;
            let connection = tokio::spawn(connection);
            let mut request = Request::builder()
                .method(method)
                .uri(path)
                .header("host", "localhost");
            if let Some(user) = user {
                request = request.header("x-stub-user", user);
            }
            if let Some(instance) = instance {
                request = request.header("x-e1-instance", instance.to_string());
            }
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            let request = request
                .body(Full::new(Bytes::copy_from_slice(body)))
                .map_err(|error| error.to_string())?;
            let response = sender
                .send_request(request)
                .await
                .map_err(|error| format!("request through Envoy: {error}"))?;
            let status = response.status().as_u16();
            let headers = response.headers().clone();
            let body = Limited::new(response.into_body(), 1 << 20)
                .collect()
                .await
                .map_err(|error| format!("response body: {error}"))?
                .to_bytes()
                .to_vec();
            connection.abort();
            Ok((status, headers, body))
        };
        timeout(Duration::from_secs(20), exchange)
            .await
            .map_err(|_| format!("{method} {path} through Envoy: deadline"))?
    }

    /// Exercise the legacy MCP profile through the real Envoy and the Node
    /// host boundary: public discovery, the host-issued login challenge,
    /// initialization, a session notification, and one tool call.  The
    /// request headers include the kinds Envoy and tracing middleware add;
    /// the configured embedded drop list must remove them before the strict
    /// MCP header policy runs.
    async fn mcp_exchange(&self) -> Gate {
        let route = format!(
            "{PREFIX}/v1/devices/{}/services/{}/http/mcp",
            self.device_fixture(0).id,
            self.mcp_service(),
        );
        let metadata_path = format!("/.well-known/oauth-protected-resource{route}");
        let (status, _headers, body) = self
            .request_with_headers("GET", &metadata_path, None, None, &[], b"")
            .await?;
        require(status == 200, format!("MCP discovery answered {status}"))?;
        let metadata: Value = serde_json::from_slice(&body)
            .map_err(|error| format!("MCP discovery document: {error}"))?;
        require(
            metadata["resource"] == json!(format!("https://localhost{route}")),
            format!("MCP discovery named {:?}", metadata["resource"]),
        )?;

        let json_headers = [
            ("content-type", "application/json"),
            ("accept", "application/json, text/event-stream"),
        ];
        let initialize = json!({
            "jsonrpc": "2.0",
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "clientInfo": {"name": "e1-embedded-node", "version": "1"},
                "capabilities": {},
            },
            "id": 1,
        })
        .to_string();
        let (status, headers, _body) = self
            .request_with_headers(
                "POST",
                &route,
                None,
                None,
                &json_headers,
                initialize.as_bytes(),
            )
            .await?;
        require(
            status == 401,
            format!("anonymous MCP request answered {status}"),
        )?;
        let challenge = headers
            .get("www-authenticate")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        require(
            challenge
                == format!(
                    "Bearer realm=\"agentuplink\", resource_metadata=\"https://localhost/.well-known/oauth-protected-resource{route}\""
                ),
            format!("MCP login challenge was {challenge:?}"),
        )?;

        let origin_headers = [
            ("content-type", "application/json"),
            ("accept", "application/json, text/event-stream"),
            ("x-stub-user", "alice"),
            ("origin", "https://example.invalid"),
        ];
        let (status, _headers, body) = self
            .request_with_headers(
                "POST",
                &route,
                None,
                None,
                &origin_headers,
                initialize.as_bytes(),
            )
            .await?;
        let refused_header = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|value| value["error"]["header"].as_str().map(str::to_owned));
        require(
            status == 400 && refused_header.as_deref() == Some("origin"),
            format!("MCP origin policy answered {status} for {refused_header:?}: {body:?}"),
        )?;

        let mut authenticated_headers = vec![
            ("content-type", "application/json"),
            ("accept", "application/json, text/event-stream"),
            // Envoy/tracing headers are deliberately present at the host
            // boundary.  `embedded.drop_request_headers` must remove them.
            ("x-forwarded-proto", "https"),
            ("x-request-id", "e1-envoy-request"),
            ("traceparent", "00-e1-embedded-0000000000000001-01"),
            ("x-stub-user", "alice"),
        ];
        let (status, headers, body) = self
            .request_with_headers(
                "POST",
                &route,
                None,
                None,
                &authenticated_headers,
                initialize.as_bytes(),
            )
            .await?;
        require(
            status == 200,
            format!("authenticated MCP initialize answered {status}: {body:?}"),
        )?;
        let session = headers
            .get("mcp-session-id")
            .and_then(|value| value.to_str().ok())
            .ok_or("MCP initialize did not return a session id")?
            .to_owned();
        authenticated_headers.push(("mcp-session-id", session.as_str()));
        authenticated_headers.push(("mcp-protocol-version", "2025-11-25"));

        let initialized =
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string();
        let (status, _headers, body) = self
            .request_with_headers(
                "POST",
                &route,
                None,
                None,
                &authenticated_headers,
                initialized.as_bytes(),
            )
            .await?;
        require(
            status == 202,
            format!("MCP initialized notification answered {status}: {body:?}"),
        )?;

        let list = json!({"jsonrpc": "2.0", "method": "tools/list", "id": 2}).to_string();
        let (status, _headers, body) = self
            .request_with_headers(
                "POST",
                &route,
                None,
                None,
                &authenticated_headers,
                list.as_bytes(),
            )
            .await?;
        require(
            status == 200 && body.windows(b"echo".len()).any(|window| window == b"echo"),
            format!("MCP tools/list answered {status} without echo: {body:?}"),
        )?;

        let call = json!({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {"message": "e1-envoy-mcp-echo"}},
            "id": 3,
        })
        .to_string();
        let (status, _headers, body) = self
            .request_with_headers(
                "POST",
                &route,
                None,
                None,
                &authenticated_headers,
                call.as_bytes(),
            )
            .await?;
        require(
            status == 200
                && body
                    .windows(b"e1-envoy-mcp-echo".len())
                    .any(|window| window == b"e1-envoy-mcp-echo"),
            format!("MCP echo answered {status} without the canary: {body:?}"),
        )?;

        let (status, _headers, body) = self
            .request_with_headers("DELETE", &route, None, None, &authenticated_headers, b"")
            .await?;
        require(
            status == 204,
            format!("MCP session close answered {status}: {body:?}"),
        )
    }

    /// One request Envoy balances itself (no pin): the status, and the host
    /// that answered when it was one of the three.
    async fn balanced(&self) -> Gate<(u16, Option<usize>)> {
        let (status, body) = self.request("GET", "/app/hello", None, None, b"").await?;
        let instance = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|value| value["instance"].as_str()?.parse::<usize>().ok());
        Ok((status, instance))
    }

    /// Wait until Envoy balances over exactly the hosts in `expected`:
    /// [`BALANCED_PROOF`] consecutive balanced requests all answered 200,
    /// by those hosts, every one of them, and no other.
    ///
    /// This reads the data path itself, the worker's view that the next
    /// device socket will be balanced by; the administration listener's
    /// health figures are the main thread's and can run ahead of it.  A
    /// round-robin over more hosts than `expected` cannot answer that many
    /// requests in a row from `expected` alone.
    async fn wait_balanced_over(&self, expected: &[usize], bound: Duration, what: &str) -> Gate {
        let deadline = Instant::now() + bound;
        let mut recent: Vec<String> = Vec::new();
        let mut run: Vec<usize> = Vec::new();
        loop {
            match self.balanced().await {
                Ok((200, Some(instance))) if expected.contains(&instance) => {
                    run.push(instance);
                    recent.push(instance.to_string());
                }
                Ok((status, instance)) => {
                    run.clear();
                    recent.push(match instance {
                        Some(instance) => format!("{instance}:{status}"),
                        None => status.to_string(),
                    });
                }
                Err(error) => {
                    run.clear();
                    recent.push(format!("error({error})"));
                }
            }
            if run.len() >= BALANCED_PROOF
                && expected
                    .iter()
                    .all(|instance| run[run.len() - BALANCED_PROOF..].contains(instance))
            {
                return Ok(());
            }
            if Instant::now() > deadline {
                let from = recent.len().saturating_sub(4 * BALANCED_PROOF);
                return fail(format!(
                    "{what}: Envoy did not balance over exactly hosts {expected:?} within {bound:?}; the last balanced answers (host, or host:status) were [{}]; Envoy: {}",
                    recent[from..].join(" "),
                    self.balancer_stats().await
                ));
            }
            sleep(Duration::from_millis(100)).await;
        }
    }

    /// One GET to Envoy's administration listener.
    async fn envoy_admin(&self, path: &str) -> Gate<Vec<u8>> {
        let exchange = async {
            let stream = TcpStream::connect(("127.0.0.1", self.admin_port))
                .await
                .map_err(|error| format!("connect to Envoy's administration listener: {error}"))?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(|error| error.to_string())?;
            let connection = tokio::spawn(connection);
            let request = Request::builder()
                .method("GET")
                .uri(path)
                .header("host", "localhost")
                .body(Full::new(Bytes::new()))
                .map_err(|error| error.to_string())?;
            let response = sender
                .send_request(request)
                .await
                .map_err(|error| format!("Envoy administration request: {error}"))?;
            let status = response.status().as_u16();
            let body = Limited::new(response.into_body(), 1 << 20)
                .collect()
                .await
                .map_err(|error| format!("Envoy administration body: {error}"))?
                .to_bytes()
                .to_vec();
            connection.abort();
            require(
                status == 200,
                format!("Envoy administration {path}: {status}"),
            )?;
            Ok(body)
        };
        timeout(Duration::from_secs(10), exchange)
            .await
            .map_err(|_| format!("Envoy administration {path}: deadline"))?
    }

    /// The balanced cluster's counters named in [`BALANCER_STATS`], as
    /// Envoy's main thread reports them: `name=value`, in that order.
    async fn balancer_counters(&self) -> Gate<Vec<(&'static str, u64)>> {
        let body = self.envoy_admin("/stats?filter=cluster.hosts.").await?;
        let text = String::from_utf8_lossy(&body);
        let mut counters = Vec::new();
        for name in BALANCER_STATS {
            let value = text
                .lines()
                .find_map(|line| line.strip_prefix(&format!("cluster.hosts.{name}: ")))
                .and_then(|value| value.trim().parse::<u64>().ok())
                .ok_or(format!("Envoy reported no cluster.hosts.{name}"))?;
            counters.push((name, value));
        }
        Ok(counters)
    }

    /// [`Self::balancer_counters`] for a failure message; never an error.
    async fn balancer_stats(&self) -> String {
        match self.balancer_counters().await {
            Ok(counters) => counters
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join(" "),
            Err(error) => format!("statistics unread ({error})"),
        }
    }

    /// How many balanced picks Envoy has made in panic mode, where it sends
    /// to hosts that fail their health check.
    async fn panic_picks(&self) -> Gate<u64> {
        self.balancer_counters()
            .await?
            .into_iter()
            .find(|(name, _)| *name == "lb_healthy_panic")
            .map(|(_, value)| value)
            .ok_or_else(|| "Envoy reported no panic counter".to_owned())
    }

    /// The embedded relay's own `/readyz` status on host `instance`.
    async fn relay_ready(&self, instance: usize) -> Gate<u16> {
        let (status, _body) = self
            .request(
                "GET",
                &format!("{PREFIX}/readyz"),
                Some("alice"),
                Some(instance),
                b"",
            )
            .await?;
        require(
            status == 200 || status == 503,
            format!("relay {instance} /readyz answered {status}"),
        )?;
        Ok(status)
    }

    /// Wait until every relay in `instances` answers `/readyz` with
    /// `status`, and return how long that took.
    async fn wait_relays(
        &self,
        instances: &[usize],
        status: u16,
        bound: Duration,
        what: &str,
    ) -> Gate<Duration> {
        let started = Instant::now();
        loop {
            let mut observed = Vec::new();
            for instance in instances {
                observed.push(self.relay_ready(*instance).await?);
            }
            if observed.iter().all(|got| *got == status) {
                return Ok(started.elapsed());
            }
            if started.elapsed() > bound {
                return fail(format!(
                    "{what}: relays {instances:?} answered {observed:?} after {bound:?}, expected {status}"
                ));
            }
            sleep(Duration::from_millis(250)).await;
        }
    }

    /// Ask every relay in `instances` for its readiness until one is not
    /// ready, and say which.
    async fn first_unready(&self, instances: &[usize]) -> Gate<String> {
        loop {
            for instance in instances {
                let status = self.relay_ready(*instance).await?;
                if status != 200 {
                    return Ok(format!("relay {instance} answered /readyz with {status}"));
                }
            }
            sleep(Duration::from_millis(250)).await;
        }
    }

    /// A consumer echo to `device` through host `instance`, as a logged-in
    /// user of the host application.
    async fn echo(&self, device: usize, instance: usize, body: &[u8]) -> Gate<(u16, Vec<u8>)> {
        let path = format!(
            "{PREFIX}/v1/devices/{}/services/{}/echo",
            self.device_fixture(device).id,
            self.service(device)
        );
        self.request("POST", &path, Some("alice"), Some(instance), body)
            .await
    }

    /// Wait until an echo to `device` through `instance` succeeds.
    async fn wait_echo(&self, device: usize, instance: usize, label: &str) -> Gate {
        let deadline = Instant::now() + STEP;
        let body = format!("{label}-{}", Uuid::new_v4().simple());
        let mut last = String::new();
        while Instant::now() < deadline {
            match self.echo(device, instance, body.as_bytes()).await {
                Ok((200, answer)) => {
                    let expected = format!("{CANARY}{body}");
                    return require(
                        answer == expected.as_bytes(),
                        format!("{label}: echo through host {instance} returned other bytes"),
                    );
                }
                Ok((status, answer)) => {
                    last = format!("{status} {}", String::from_utf8_lossy(&answer));
                }
                Err(error) => last = error,
            }
            sleep(Duration::from_millis(500)).await;
        }
        fail(format!(
            "{label}: no echo through host {instance} within {STEP:?}: {last}"
        ))
    }

    async fn seen(&self, instance: usize) -> Gate<Seen> {
        let (status, body) = self
            .request("GET", "/app/seen", None, Some(instance), b"")
            .await?;
        require(
            status == 200,
            format!("host {instance} /app/seen: {status}"),
        )?;
        let value: Value = serde_json::from_slice(&body).map_err(|error| error.to_string())?;
        let mut seen = Seen::default();
        for upgrade in value["upgrades"].as_array().into_iter().flatten() {
            match upgrade["path"].as_str() {
                Some("/v1/tunnel/control") => seen.control += 1,
                Some("/v1/tunnel/data") => seen.data += 1,
                _ => {}
            }
        }
        Ok(seen)
    }

    async fn seen_all(&self) -> Gate<Vec<Seen>> {
        let mut all = Vec::new();
        for instance in 0..3 {
            all.push(self.seen(instance).await?);
        }
        Ok(all)
    }

    /// Keep what `process` has written so far, before it is ended.
    fn keep(&mut self, name: String, process: &ManagedProcess) {
        if self.kept.len() < KEPT_PROCESSES {
            self.kept.push(Kept {
                name,
                stdout: process.stdout(),
                stderr: process.stderr(),
                stdout_newest: process.stdout_overflow_tail(),
                stderr_newest: process.stderr_overflow_tail(),
            });
        }
    }

    /// Fail if any process of this run printed a native panic on stderr:
    /// every process still running, and every ended one in `kept`.  Each
    /// stream is the first 1 MiB and the newest tail past it, so a panic in
    /// the middle of a longer stream is not seen.  Only the name of the
    /// process and the panic's own line are reported.
    fn no_native_panic(&self) -> Gate {
        let mut streams: Vec<(String, Vec<u8>, Vec<u8>)> = self
            .kept
            .iter()
            .map(|kept| {
                (
                    kept.name.clone(),
                    kept.stderr.clone(),
                    kept.stderr_newest.clone(),
                )
            })
            .collect();
        let running = self
            .hosts
            .iter()
            .filter_map(|host| Some((format!("host-{}", host.index), host.process.as_ref()?)))
            .chain(
                [
                    ("device", &self.device),
                    ("second-device", &self.second_device),
                    ("authority", &self.authority),
                ]
                .into_iter()
                .filter_map(|(name, process)| Some((name.to_owned(), process.as_ref()?))),
            );
        for (name, process) in running {
            streams.push((name, process.stderr(), process.stderr_overflow_tail()));
        }
        let found = native_panics(&streams);
        require(
            found.is_empty(),
            format!("a native panic was printed: {}", found.join("; ")),
        )
    }

    /// Write the evidence of a failed run and return its directory (task row
    /// E1-29).  Called before cleanup, so every process still running is read
    /// while it is alive.  Best effort: `None` if the directory cannot be
    /// made; a file that cannot be written is named in `summary.txt`.
    async fn write_evidence(&mut self, error: &str, secrets: &[&str]) -> Option<PathBuf> {
        let parent = env::var_os("E1_EVIDENCE_DIR").map_or_else(env::temp_dir, PathBuf::from);
        let directory = parent.join(format!("e1-10-evidence-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&directory).ok()?;
        // Owner only: the lines kept are identifiers and phases, but this is
        // a temp directory other local users could otherwise list and read.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).ok()?;
        }
        let mut streams: Vec<(String, Vec<u8>, Cut)> = Vec::new();
        // A stream with a newest-bytes tail outgrew its capture: the capture
        // is cut at its end and the tail at its start.
        let mut push = |stem: &str, suffix: &str, head: Vec<u8>, newest: Vec<u8>| {
            if newest.is_empty() {
                streams.push((format!("{stem}.{suffix}.log"), head, Cut::Neither));
            } else {
                streams.push((format!("{stem}.{suffix}.log"), head, Cut::End));
                streams.push((format!("{stem}.{suffix}.newest.log"), newest, Cut::Start));
            }
        };
        for (index, kept) in self.kept.iter().enumerate() {
            let stem = format!("ended-{index:02}-{}", kept.name);
            push(
                &stem,
                "stdout",
                kept.stdout.clone(),
                kept.stdout_newest.clone(),
            );
            push(
                &stem,
                "stderr",
                kept.stderr.clone(),
                kept.stderr_newest.clone(),
            );
        }
        let mut live: Vec<(String, &ManagedProcess)> = Vec::new();
        for host in &self.hosts {
            if let Some(process) = &host.process {
                live.push((format!("live-host-{}", host.index), process));
            }
        }
        if let Some(device) = &self.device {
            live.push(("live-device".to_owned(), device));
        }
        if let Some(device) = &self.second_device {
            live.push(("live-device-revoked".to_owned(), device));
        }
        if let Some(authority) = &self.authority {
            live.push(("live-authority".to_owned(), authority));
        }
        for (stem, process) in live {
            // The capture keeps the first mebibyte.  A process that wrote
            // more has its newest output beside it: those are the lines
            // from the time of the failure.
            push(
                &stem,
                "stdout",
                process.stdout(),
                process.stdout_overflow_tail(),
            );
            push(
                &stem,
                "stderr",
                process.stderr(),
                process.stderr_overflow_tail(),
            );
        }
        // Envoy's access log and its own warnings.  The container is removed
        // by cleanup, which runs after this.
        match timeout(
            STEP,
            Command::new("docker").args(["logs", &self.envoy]).output(),
        )
        .await
        {
            Ok(Ok(output)) => {
                streams.push(("envoy.stdout.log".to_owned(), output.stdout, Cut::Neither));
                streams.push(("envoy.stderr.log".to_owned(), output.stderr, Cut::Neither));
            }
            _ => streams.push((
                "envoy.stdout.log".to_owned(),
                b"docker logs did not answer\n".to_vec(),
                Cut::Neither,
            )),
        }
        // Envoy's own view of the balanced hosts (health flags and
        // per-host connection counters) and its counters.
        for (name, path) in [
            ("envoy-admin-clusters.txt", "/clusters"),
            ("envoy-admin-stats.txt", "/stats?filter=cluster.hosts."),
        ] {
            let body = match self.envoy_admin(path).await {
                Ok(body) => body,
                Err(error) => format!("unread: {error}\n").into_bytes(),
            };
            streams.push((name.to_owned(), body, Cut::Neither));
        }
        if let Some(pressure) = self.pressure.take() {
            streams.push((
                "gate-pressure.log".to_owned(),
                // The harness's own lines, every one complete.
                (pressure.finish().await.join("\n") + "\n").into_bytes(),
                Cut::Neither,
            ));
        }
        let mut summary = format!(
            "E1-10 gate failure evidence\nfailure: {}\nwritten_unix_ms: {}\n",
            scrub(error.as_bytes(), secrets).0.trim_end(),
            Utc::now().timestamp_millis()
        );
        for (name, bytes, cut) in streams {
            let (text, withheld) = scrub_stream(&bytes, secrets, cut);
            let written = fs::write(directory.join(&name), text).is_ok();
            summary.push_str(&format!(
                "{name}: bytes={} lines_withheld={withheld} written={written}\n",
                bytes.len()
            ));
        }
        let _ = fs::write(directory.join("summary.txt"), summary);
        Some(directory)
    }

    async fn start_host(&mut self, index: usize) -> Gate {
        let host = &mut self.hosts[index];
        require(host.process.is_none(), "host already running")?;
        // The embedded addon binds in the child. Hold both sockets through
        // setup and release just this host's reservation before spawning it.
        drop(host.peer_reservation.take());
        host.process = Some(
            ManagedProcess::spawn(format!("e1-host-{index}"), host.spec.clone())
                .await
                .map_err(|error| error.to_string())?,
        );
        Ok(())
    }

    /// Wait until host `index` listens and Envoy routes to it.
    async fn wait_host(&mut self, index: usize) -> Gate {
        let deadline = Instant::now() + STEP;
        loop {
            check_authority(self.authority.as_mut().ok_or("authority")?).await?;
            let host = &mut self.hosts[index];
            let process = host.process.as_mut().ok_or("host not started")?;
            if let Some(status) = process.try_wait().map_err(|error| error.to_string())? {
                return fail(format!(
                    "host {index} exited {status}: {}{}",
                    String::from_utf8_lossy(&process.stdout()),
                    String::from_utf8_lossy(&process.stderr())
                ));
            }
            let listening =
                String::from_utf8_lossy(&process.stdout()).contains("\"event\":\"listening\"");
            if listening
                && let Ok((200 | 503, body)) = self
                    .request("GET", "/app/hello", None, Some(index), b"")
                    .await
            {
                let value: Value =
                    serde_json::from_slice(&body).map_err(|error| error.to_string())?;
                require(
                    value["instance"] == json!(index.to_string()),
                    "Envoy pinned the request to another host",
                )?;
                return Ok(());
            }
            if Instant::now() > deadline {
                let process = self.hosts[index].process.as_ref().ok_or("host")?;
                return fail(format!(
                    "host {index} not serving within {STEP:?}: {}{}",
                    String::from_utf8_lossy(&process.stdout()),
                    String::from_utf8_lossy(&process.stderr())
                ));
            }
            sleep(Duration::from_millis(200)).await;
        }
    }

    /// Stop host `index` the way a deploy does: SIGINT/SIGTERM path, relay
    /// shutdown in order, exit 0.
    async fn stop_host(&mut self, index: usize) -> Gate {
        let mut process = self.hosts[index].process.take().ok_or("host not running")?;
        let ended = end_in_order(&mut process).await;
        self.settle_stop(index, process, ended, Ok(())).await
    }

    /// [`Self::stop_host`], with calls to the device through the others
    /// before, during and after it.  The first device must be there for
    /// those.  Returns what the host left at the authority, read as soon as
    /// it had exited: its departure marker does not last.
    async fn stop_host_beside_calls(
        &mut self,
        index: usize,
        catalog: &RedisCatalog,
    ) -> Gate<tunnel_catalog::RelayPresence> {
        let others: Vec<usize> = (0..self.hosts.len())
            .filter(|other| *other != index && self.hosts[*other].process.is_some())
            .collect();
        let mut process = self.hosts[index].process.take().ok_or("host not running")?;
        let served = watch::channel(0_usize).0;
        let exited = CancellationToken::new();
        let stop = async {
            // Every other host has served a call, or none will any more.
            let mut calls = served.subscribe();
            let _ = timeout(STEP, calls.wait_for(|served| *served >= others.len())).await;
            let ended = end_in_order(&mut process).await;
            let left = relay_presence(catalog, index).await;
            exited.cancel();
            (ended, left)
        };
        let ((ended, left), survivors) = tokio::join!(
            stop,
            self.survivors_keep_serving(index, &others, &served, &exited)
        );
        self.settle_stop(index, process, ended, survivors).await?;
        left
    }

    /// End `process`, keep what it wrote, and only then pass on a failure:
    /// first one of its own stop, then `beside`.
    async fn settle_stop(
        &mut self,
        index: usize,
        process: ManagedProcess,
        ended: Gate<ExitStatus>,
        beside: Gate,
    ) -> Gate {
        let stdout = String::from_utf8_lossy(&process.stdout()).into_owned();
        let stderr = String::from_utf8_lossy(&process.stderr()).into_owned();
        let label = if ended.is_ok() {
            "stopped"
        } else {
            "did-not-exit"
        };
        self.keep(format!("host-{index}-{label}"), &process);
        let _ = process.shutdown(Duration::from_millis(100)).await;
        let status = ended.map_err(|error| format!("host {index} did not exit: {error}"))?;
        beside?;
        require(
            status.success() && stdout.contains("\"event\":\"stopped\""),
            format!("host {index} did not stop in order: {status} {stdout}{stderr}"),
        )
    }

    /// Call the device through the `others` while host `index` stops in
    /// order, until each has served it again without that host (task row
    /// MPATH-07).  `served` counts those that have served their first call.
    ///
    /// Calls may be refused while the device moves, but no host may go on
    /// answering that its cluster is unready because the stopped one is away.
    /// Each did, for five to ten seconds, when a call was on its way to the
    /// stopping relay at the wrong moment.  And every call ends, those that
    /// were open when the host stopped too: served whole, or refused.
    async fn survivors_keep_serving(
        &self,
        index: usize,
        others: &[usize],
        served: &watch::Sender<usize>,
        exited: &CancellationToken,
    ) -> Gate {
        const PATIENCE: Duration = Duration::from_secs(1);
        let ask = |instance: usize| async move {
            let label = format!("host {instance}, while host {index} stopped");
            let body = format!("beside-{index}-{}", Uuid::new_v4().simple());
            let expected = format!("{CANARY}{body}");
            let give_up = Instant::now() + STEP;
            let mut ready_by: Option<Instant> = None;
            let mut first = true;
            loop {
                let after_exit = exited.is_cancelled();
                // A late answer is a failure whatever it says.
                let deadline = (Instant::now() + Duration::from_secs(10))
                    .min(give_up)
                    .min(ready_by.unwrap_or(give_up));
                let (status, answer) = timeout(
                    deadline.saturating_duration_since(Instant::now()),
                    self.echo(0, instance, body.as_bytes()),
                )
                .await
                .map_err(|_| match ready_by {
                    Some(_) => format!("{label}: unready for {PATIENCE:?}"),
                    None => format!("{label}: a call never ended, or none was served"),
                })?
                .map_err(|error| format!("{label}: a call ended without an answer: {error}"))?;
                if status == 200 {
                    require(
                        answer == expected.as_bytes(),
                        format!("{label}: an echo returned other bytes"),
                    )?;
                    if after_exit {
                        return Ok(());
                    }
                    if std::mem::take(&mut first) {
                        served.send_modify(|served| *served += 1);
                    }
                    ready_by = None;
                } else {
                    let refusal: Value = serde_json::from_slice(&answer).unwrap_or_default();
                    let code = refusal["code"].as_str().unwrap_or_default().to_owned();
                    // Without a code it is Envoy that found no ready host.
                    if !code.is_empty() && code != "CLUSTER_UNREADY" {
                        // A ready relay said this about the device or its owner.
                        ready_by = None;
                    } else {
                        ready_by.get_or_insert_with(|| Instant::now() + PATIENCE);
                    }
                }
                sleep(Duration::from_millis(2)).await;
            }
        };
        let ended = futures_util::future::try_join_all(others.iter().copied().map(ask))
            .await
            .map(drop);
        // After a failure the host must not wait for calls that never come.
        served.send_modify(|served| *served = usize::MAX);
        ended
    }

    /// Kill host `index` with no chance to release anything.
    async fn kill_host(&mut self, index: usize) -> Gate {
        let process = self.hosts[index].process.take().ok_or("host not running")?;
        self.keep(format!("host-{index}-killed"), &process);
        let pid = process.id().ok_or("host pid")?;
        let status = Command::new("kill")
            .arg("-KILL")
            .arg(pid.to_string())
            .status()
            .await
            .map_err(|error| error.to_string())?;
        require(status.success(), "kill -KILL failed")?;
        let _ = process.shutdown(Duration::from_secs(5)).await;
        Ok(())
    }

    fn device_events(&self) -> Vec<Value> {
        events(self.device.as_ref())
    }

    /// Wait for a device event at or after index `from` that `matches`.
    async fn wait_device_event(
        &self,
        from: usize,
        what: &str,
        bound: Duration,
        matches: impl Fn(&Value) -> bool,
    ) -> Gate<(usize, Value)> {
        wait_event(self.device.as_ref(), from, what, bound, matches).await
    }

    async fn cleanup(mut self) -> Gate {
        let mut failures = Vec::new();
        if let Some(mut device) = self.device.take() {
            let _ = device.request_stop().await;
            // Read after it has gone, so a panic during its stop is kept.
            let _ = wait_for_exit(&mut device, Duration::from_secs(10)).await;
            self.keep("device-cleanup".to_owned(), &device);
            let _ = device.shutdown(Duration::from_secs(10)).await;
        }
        if let Some(device) = self.second_device.take() {
            self.keep("second-device-cleanup".to_owned(), &device);
            let _ = device.shutdown(Duration::from_millis(100)).await;
        }
        if let Some(pressure) = self.pressure.take() {
            let _ = pressure.finish().await;
        }
        for index in 0..self.hosts.len() {
            if self.hosts[index].process.is_some()
                && let Err(error) = self.stop_host(index).await
            {
                failures.push(error);
            }
        }
        if let Some(mut authority) = self.authority.take() {
            let _ = authority.request_stop().await;
            let _ = wait_for_exit(&mut authority, PROCESS_BOUND).await;
            self.keep("authority-cleanup".to_owned(), &authority);
            let _ = authority.shutdown(PROCESS_BOUND).await;
        }
        // Everything has ended and is in `kept`: the hosts stopped above
        // and the processes ended during the scenario.
        if let Err(error) = self.no_native_panic() {
            failures.push(error);
        }
        let _ = docker(&["rm", "-f", &self.envoy]).await;
        if let Some(proxy) = self.proxy.take() {
            let _ = proxy.shutdown_allow_unused().await;
        }
        require(failures.is_empty(), failures.join("; "))
    }
}

/// The panic lines in `streams` (a name, the captured stderr, and its
/// newest tail), at most eight, each cut to 300 characters.
fn native_panics(streams: &[(String, Vec<u8>, Vec<u8>)]) -> Vec<String> {
    let mut found = Vec::new();
    for (name, stderr, newest) in streams {
        for bytes in [stderr, newest] {
            for line in String::from_utf8_lossy(bytes).lines() {
                if line.contains(PANIC_MARKER) && found.len() < 8 {
                    let line: String = line.chars().take(300).collect();
                    found.push(format!("{name}: {line}"));
                }
            }
        }
    }
    found
}

fn events(process: Option<&ManagedProcess>) -> Vec<Value> {
    let Some(process) = process else {
        return Vec::new();
    };
    String::from_utf8_lossy(&process.stdout())
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

async fn wait_event(
    process: Option<&ManagedProcess>,
    from: usize,
    what: &str,
    bound: Duration,
    matches: impl Fn(&Value) -> bool,
) -> Gate<(usize, Value)> {
    let deadline = Instant::now() + bound;
    loop {
        let all = events(process);
        if let Some((index, event)) = all
            .iter()
            .enumerate()
            .skip(from)
            .find(|(_, event)| matches(event))
        {
            return Ok((index, event.clone()));
        }
        if Instant::now() > deadline {
            let tail: Vec<String> = all
                .iter()
                .rev()
                .take(12)
                .rev()
                .map(Value::to_string)
                .collect();
            return fail(format!(
                "no device event `{what}` within {bound:?}; last events: {}",
                tail.join(" | ")
            ));
        }
        sleep(Duration::from_millis(200)).await;
    }
}

fn is(kind: &'static str) -> impl Fn(&Value) -> bool {
    move |event| event["type"] == json!(kind)
}

/// A session became ready: the first `ready`, or a `reconnected`.
fn became_ready(event: &Value) -> bool {
    event["type"] == json!("ready")
}

fn device_profile(
    lb_port: u16,
    device: &DeviceFixture,
    service: Uuid,
    mcp_service: Option<Uuid>,
    mcp_command: &Path,
    mcp_workspace: &Path,
) -> String {
    let mcp_export = mcp_service.map_or_else(String::new, |mcp_service| {
        format!(
            "\n[exports.\"{mcp_service}\"]\ntype = \"http-forward\"\n[exports.\"{mcp_service}\".mcp]\nprofile = \"mcp-2025-11-25\"\n[exports.\"{mcp_service}\".mcp.backend]\nkind = \"stdio\"\ncommand = {mcp_command}\nargs = [\"stdio\"]\nworkspace = {mcp_workspace}\n",
            mcp_command = toml_path(mcp_command),
            mcp_workspace = toml_path(mcp_workspace),
        )
    });
    format!(
        "device_id = {id}\nrelay_url = {url}\n\
         client_cert = \"unused-device-cert.pem\"\nprivate_key = \"unused-device-key.pem\"\nserver_ca = \"unused-server-ca.pem\"\n\n\
         [connection]\ndevice_auth = \"key-proof\"\n\n\
         [rotation]\ninterval_seconds = {ROTATION_SECONDS}\nhandshake_timeout_seconds = 5\noverlap_seconds = 15\n\n\
         [reconnect]\ninitial_delay_ms = 250\nmax_delay_ms = 2000\n\n\
         [exports.\"{service}\"]\ntype = \"echo\"\ndevice_canary = {canary}\n{mcp_export}",
        id = toml_string(&device.id.to_string()),
        url = toml_string(&format!(
            "wss://localhost:{lb_port}{PREFIX}/v1/tunnel/control"
        )),
        canary = toml_string(CANARY),
        mcp_export = mcp_export,
    )
}

#[allow(clippy::too_many_lines)]
async fn deploy(
    upstream_url: &str,
    upstream: SocketAddr,
    namespace: &str,
    username: &str,
    password: &str,
    catalog: &RedisCatalog,
) -> Gate<Deployment> {
    let text = |error: tunnel_test_harness::HarnessError| error.to_string();
    let authority_binary = built("tunnel-authority")?;
    let relay_binary = relay_binary_path().map_err(text)?;
    let mcp_fixture_binary = built("tunnel-mcp-fixture")?;
    let relay_addon = addon("relay_napi")?;
    let client_addon = addon("client_napi")?;
    let node = env::var("NODE_BIN").unwrap_or_else(|_| "node".to_owned());
    let files = FixtureFiles::new().map_err(text)?;
    let pki = FixturePki::new().map_err(text)?;
    // Envoy is an external OpenSSL/BoringSSL endpoint. Keep only the server
    // certificates it consumes on the explicit classical compatibility
    // profile; device and peer identities remain the ML-DSA default above.
    let server_pki = FixturePki::new_classical().map_err(text)?;
    let suffix = Uuid::new_v4().simple().to_string();
    let deployment = format!("e1-deployment-{suffix}");
    let incarnation = INCARNATION.to_owned();
    let mut cluster =
        ClusterFixture::with_deployment(&pki, &deployment, &incarnation).map_err(text)?;
    let peers = cluster
        .nodes
        .iter()
        .map(|_| reserve_peer())
        .collect::<Gate<Vec<_>>>()?;
    let ports = peers
        .iter()
        .map(|(address, _)| address.port().to_string())
        .collect::<Vec<_>>()
        .join(", ");

    // The membership authority: its own signing key, an approved inventory
    // of the three relays, then the real `serve`.
    let state = files.state_path().map_err(text)?;
    let signing = state.with_file_name("membership-signing.der");
    let trust = state.with_file_name("membership-trust.json");
    run(
        &authority_binary,
        &[
            "generate-key".into(),
            "--key-id".into(),
            "e1-authority".into(),
            "--private-key".into(),
            signing.display().to_string(),
            "--public-keys".into(),
            trust.display().to_string(),
            "--purpose".into(),
            "membership".into(),
        ],
    )
    .await?;
    let trust_document: Value =
        serde_json::from_slice(&fs::read(&trust).map_err(|error| error.to_string())?)
            .map_err(|error| error.to_string())?;
    let public = trust_document["keys"][0]["public_key"]
        .as_str()
        .ok_or("emitted membership public key")?
        .to_owned();
    let now = Utc::now();
    let mut nodes = Vec::new();
    for (node, (peer, _)) in cluster.nodes.iter().zip(&peers) {
        let spki = node.peer_spki_fingerprint().map_err(text)?;
        nodes.push(json!({
            "node_id": node.node_id, "peer_endpoint": peer.to_string(),
            "server_name": "localhost",
            "keys": [{"key_id": format!("{}-key", node.node_id), "spki_sha256": spki,
                "not_before": now - chrono::Duration::minutes(1),
                "expires_at": now + chrono::Duration::hours(2), "revoked": false}],
            "checkpoint_client_spkis": [spki],
        }));
    }
    let inventory = json!({"schema_version": 1, "deployment_id": deployment,
        "redis_namespace": namespace, "deployment_incarnation": incarnation, "revision": 1,
        "publisher_key_id": "e1-authority", "publisher_public_key": public, "nodes": nodes});

    let redis_leaf = server_pki.issue_server("e1-redis").map_err(text)?;
    let redis_tls = load_server_config_from_pem(
        redis_leaf.certificate_pem.as_bytes(),
        redis_leaf.private_key_pem.as_bytes(),
        None,
    )
    .map_err(|error| error.to_string())?;
    let proxy = RedisTlsProxy::bind(upstream, redis_tls)
        .await
        .map_err(text)?;
    let relay_redis = proxy.url();
    let authority_redis =
        relay_redis.replacen("rediss://", &format!("rediss://{username}:{password}@"), 1);
    let write = |name: &str, contents: &[u8]| files.write(name, contents).map_err(text);
    let redis_url = write("redis-url.txt", authority_redis.as_bytes())?;
    let ca = write(
        "server-ca.pem",
        server_pki.server_ca.certificate_pem.as_bytes(),
    )?;
    let authority_ca = write("authority-ca.pem", pki.server_ca.certificate_pem.as_bytes())?;
    let peer_ca = write("peer-ca.pem", pki.peer_ca.certificate_pem.as_bytes())?;
    let device_ca = write("device-ca.pem", pki.device_ca.certificate_pem.as_bytes())?;
    let authority_leaf = pki.issue_server("e1-authority").map_err(text)?;
    let authority_cert = write("authority.pem", authority_leaf.certificate_pem.as_bytes())?;
    let authority_key = write("authority.key", authority_leaf.private_key_pem.as_bytes())?;
    let authority_bind = free_tcp_addr();
    let endpoint = format!("https://localhost:{}/v1/checkpoint", authority_bind.port());
    let authority_config = write(
        "authority.toml",
        format!(
            "schema_version = 1\nbind = {}\nstate_path = {}\nsigning_key_path = {}\nredis_url_path = {}\nredis_ca_path = {}\ntls_cert_chain = {}\ntls_private_key = {}\ntls_client_ca = {}\n[endpoint_policy]\nallowed_hosts = [\"127.0.0.1\"]\nallowed_server_names = [\"localhost\"]\nallowed_ports = [{ports}]\n",
            toml_string(&authority_bind.to_string()),
            toml_path(&state),
            toml_path(&signing),
            toml_path(&redis_url),
            toml_path(&ca),
            toml_path(&authority_cert),
            toml_path(&authority_key),
            toml_path(&peer_ca)
        )
        .as_bytes(),
    )?;
    let inventory_path = write(
        "inventory.json",
        &serde_json::to_vec(&inventory).map_err(|error| error.to_string())?,
    )?;
    run(
        &authority_binary,
        &[
            "initialize-membership".into(),
            "--config".into(),
            authority_config.display().to_string(),
            "--inventory".into(),
            inventory_path.display().to_string(),
            "--expected-redis-run-id".into(),
            catalog.bound_redis_run_id(),
        ],
    )
    .await?;

    // The host application's own signing key: consumer tokens are minted by
    // Node, and the relays trust only its public half.
    let oidc = OidcFixture::new("https://host-app.e1.invalid", "agent-tunnel").map_err(text)?;
    let jwt_key = RsaFixtureKey::generate().map_err(text)?;
    let jwt_key_path = write("host-jwt-key.pem", jwt_key.private_key_pem.as_bytes())?;
    let jwt_kid = "host-app-1";
    let jwks = write(
        "jwks.json",
        json!({"keys": [{"kid": jwt_kid, "kty": "RSA", "alg": "RS256",
            "n": base64_url(&jwt_key.modulus),
            "e": base64_url(&jwt_key.exponent)}]})
        .to_string()
        .as_bytes(),
    )?;

    let topology = FixtureTopology::new(&pki).map_err(text)?;
    let mut catalog_fixture = topology.catalog_fixture(&oidc).map_err(text)?;
    let mcp_service = topology
        .push_http_forward_service_with_profile(
            &mut catalog_fixture,
            topology.devices_a[0].id,
            "mcp-2025-11-25",
            "MCP fixture",
        )
        .map_err(text)?;
    catalog
        .seed_fixture(&catalog_fixture)
        .await
        .map_err(|error| format!("seed catalog: {error}"))?;
    let consumer = topology.consumers_a.first().ok_or("consumer fixture")?;
    let users = json!({"alice": {"sub": consumer.name, "tenant_id": consumer.tenant_id, "scope": "echo:invoke http:invoke"}});

    // Unused by an embedded relay, required by the configuration renderer.
    let placeholder = write("unused.pem", b"unused")?;
    // The host application: `host.js` beside a `node_modules` holding the
    // assembled relay package, so the addon is loaded by name, as an
    // application loads it, and nothing in the environment says where its
    // library is.
    let host_script = write(
        "host.js",
        &fs::read(here("host.js")).map_err(|error| error.to_string())?,
    )?;
    install_relay_addon_package(
        host_script.parent().ok_or("host script directory")?,
        &relay_addon,
    )
    .map_err(|error| error.to_string())?;
    // The device's application: `device.js` beside a `node_modules` holding
    // the assembled client package, loaded the same way.
    let device_script = write(
        "device.js",
        &fs::read(here("device.js")).map_err(|error| error.to_string())?,
    )?;
    install_client_addon_package(
        device_script.parent().ok_or("device script directory")?,
        &client_addon,
    )
    .map_err(|error| error.to_string())?;
    let mcp_workspace = write("mcp-workspace/.keep", b"")?
        .parent()
        .ok_or("MCP workspace directory")?
        .to_owned();

    let mut hosts = Vec::new();
    let mut host_ports = Vec::new();
    for (index, (node_fixture, (peer, reservation))) in
        cluster.nodes.iter_mut().zip(peers).enumerate()
    {
        let peer_cert = write(
            &format!("{}-peer.pem", node_fixture.node_id),
            node_fixture.peer_certificate_chain_pem().as_bytes(),
        )?;
        let peer_key = write(
            &format!("{}-peer.key", node_fixture.node_id),
            node_fixture.peer_certificate.private_key_pem.as_bytes(),
        )?;
        let relay_state = state.with_file_name(format!("{}-versions.json", node_fixture.node_id));
        let rendered = ProcessConfigFixture {
            consumer_bind: node_fixture.addresses.tcp,
            device_bind: node_fixture.addresses.tcp,
            peer_bind: peer,
            redis_url: &relay_redis,
            namespace,
            deployment_id: &deployment,
            deployment_incarnation: &incarnation,
            oidc: &oidc,
            oidc_jwks_path: &jwks,
            server_chain_path: &placeholder,
            server_key_path: &placeholder,
            server_ca_path: &ca,
            device_ca_path: &device_ca,
            peer_chain_path: &peer_cert,
            peer_key_path: &peer_key,
            peer_ca_path: &peer_ca,
            signer_trust_path: &trust,
            state_path: &relay_state,
            checkpoint_endpoint: &endpoint,
            node_id: &node_fixture.node_id,
        }
        .render()
        .replace(
            &format!(
                "checkpoint_authority_trust_path = {}",
                toml_path(&ca)
            ),
            &format!(
                "checkpoint_authority_trust_path = {}",
                toml_path(&authority_ca)
            ),
        )
        .replace(
            "[cluster.endpoint_policy]",
            &format!(
                "checkpoint_authority_client_cert_chain = {}\ncheckpoint_authority_client_private_key = {}\n\n[cluster.endpoint_policy]",
                toml_path(&peer_cert),
                toml_path(&peer_key)
            ),
        )
        .replace(
            &format!("allowed_ports = [{}]", peer.port()),
            &format!("allowed_ports = [{ports}]"),
        );
        // An embedded relay opens no public listener and holds no listener
        // TLS material: TLS ended at the load balancer.
        let embedded: String = rendered
            .lines()
            .filter(|line| {
                ![
                    "device_tls_cert_chain",
                    "device_tls_private_key",
                    "consumer_tls_",
                ]
                .iter()
                .any(|listener| line.starts_with(listener))
            })
            .collect::<Vec<_>>()
            .join("\n");
        // Envoy supplies the forwarded/request-id headers, and the explicit
        // list keeps this fixture's policy stable even if its defaults change.
        let config = write(
            &format!("{}.toml", node_fixture.node_id),
            format!(
                "{embedded}\n\n[embedded]\nrelay_hostnames = [\"localhost\"]\npath_prefix = \"{PREFIX}\"\ndrop_request_headers = [\"x-forwarded-for\", \"x-forwarded-proto\", \"x-forwarded-port\", \"x-forwarded-host\", \"forwarded\", \"via\", \"x-request-id\", \"traceparent\", \"tracestate\", \"baggage\"]\n\n[http_forward]\nprofiles = [\"mcp-2025-11-25\"]\npublic_url = \"https://localhost\"\n"
            )
            .as_bytes(),
        )?;
        node_fixture.release_ports();
        run(
            &relay_binary,
            &[
                "initialize".into(),
                "--config".into(),
                config.display().to_string(),
            ],
        )
        .await?;
        let port = free_tcp_addr().port();
        host_ports.push(port);
        let spec = ProcessSpec::new(&node)
            .arg(host_script.display().to_string())
            .env("PORT", port.to_string())
            .env("INSTANCE", index.to_string())
            .env("RELAY_CONFIG", config.display().to_string())
            .env("JWT_KEY_PATH", jwt_key_path.display().to_string())
            .env("JWT_KID", jwt_kid)
            .env("JWT_ISSUER", oidc.issuer.clone())
            .env("JWT_AUDIENCE", oidc.audience.clone())
            .env("PUBLIC_ORIGIN", "https://localhost")
            .env("STUB_USERS", users.to_string())
            .env("RELAY_LOGS", "1")
            .env(
                "RUST_LOG",
                // `info` by default: the relay's session and rotation lines
                // are what a failure's evidence directory is read for.
                env::var("E1_HOST_LOG").unwrap_or_else(|_| "info".to_owned()),
            );
        hosts.push(Host {
            index,
            port,
            spec,
            peer_reservation: Some(reservation),
            process: None,
        });
    }

    // Envoy: its certificate, its configuration, one container.
    let lb_leaf = server_pki.issue_server("localhost").map_err(text)?;
    let lb_cert = write("envoy/lb-cert.pem", lb_leaf.certificate_pem.as_bytes())?;
    write("envoy/lb-key.pem", lb_leaf.private_key_pem.as_bytes())?;
    let mut envoy_config = fs::read_to_string(here("envoy.yaml.template"))
        .map_err(|error| error.to_string())?
        .replace("@IDLE_SECONDS@", &LB_IDLE_SECONDS.to_string());
    for (index, port) in host_ports.iter().enumerate() {
        envoy_config = envoy_config.replace(&format!("@PORT_{index}@"), &port.to_string());
    }
    write("envoy/envoy.yaml", envoy_config.as_bytes())?;
    let envoy_dir = lb_cert.parent().ok_or("envoy directory")?.to_owned();
    let lb_port = free_tcp_addr().port();
    let admin_port = free_tcp_addr().port();
    let envoy = format!("e1-envoy-{suffix}");
    docker(&[
        "run",
        "-d",
        "--name",
        &envoy,
        "-p",
        &format!("127.0.0.1:{lb_port}:8443"),
        "-p",
        &format!("127.0.0.1:{admin_port}:9901"),
        "--add-host",
        "host.docker.internal:host-gateway",
        "-e",
        "ENVOY_UID=0",
        "-v",
        &format!("{}:/e1:ro", envoy_dir.display()),
        ENVOY_IMAGE.trim(),
        "-c",
        "/e1/envoy.yaml",
        "--concurrency",
        "1",
        "-l",
        "warn",
    ])
    .await?;

    // The devices: the client addon, credentials in memory.
    let device_spec = |index: usize| -> Gate<ProcessSpec> {
        let device = &topology.devices_a[index];
        let service = topology.service_ids[&device.id];
        let profile = write(
            &format!("device-{index}.toml"),
            device_profile(
                lb_port,
                device,
                service,
                (index == 0).then_some(mcp_service),
                &mcp_fixture_binary,
                &mcp_workspace,
            )
            .as_bytes(),
        )?;
        let certificate = write(
            &format!("device-{index}.pem"),
            device.certificate.certificate_pem.as_bytes(),
        )?;
        let key = write(
            &format!("device-{index}.key"),
            device.certificate.private_key_pem.as_bytes(),
        )?;
        Ok(ProcessSpec::new(&node)
            .arg(device_script.display().to_string())
            .env("PROFILE_PATH", profile.display().to_string())
            .env("DEVICE_CERT_PATH", certificate.display().to_string())
            .env("DEVICE_KEY_PATH", key.display().to_string())
            .env("SERVER_CA_PATH", ca.display().to_string()))
    };
    let first = device_spec(0)?;
    let second = device_spec(1)?;

    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(
            server_pki.server_ca.certificate_der.clone(),
        ))
        .map_err(|error| error.to_string())?;
    let tls = TlsConnector::from(Arc::new(
        ClientConfig::builder_with_provider(rustls::crypto::aws_lc_rs::default_provider().into())
            .with_safe_default_protocol_versions()
            .map_err(|error| error.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));

    let mut deployment = Deployment {
        _files: files,
        pki,
        lb_port,
        admin_port,
        envoy,
        hosts,
        authority: None,
        proxy: Some(proxy),
        device_spec: first,
        device: None,
        second_device_spec: second,
        second_device: None,
        topology,
        mcp_service,
        tls,
        kept: Vec::new(),
        pressure: Some(PressureRecord::start()),
    };
    deployment.authority = Some(
        ManagedProcess::spawn(
            "e1-authority",
            ProcessSpec::new(&authority_binary)
                .arg("serve")
                .arg("--config")
                .arg(authority_config.display().to_string()),
        )
        .await
        .map_err(text)?,
    );
    let _ = upstream_url;
    Ok(deployment)
}

/// The device's rotation attempts in `events`, for a failure message: the
/// distinct rotation identifiers its status events named with the phases
/// each went through, and every event that is not a status, in order.
/// Identifiers, phases and types only.
fn rotation_summary(events: &[Value]) -> String {
    let mut attempts: Vec<(String, Vec<String>)> = Vec::new();
    let mut others: Vec<String> = Vec::new();
    for event in events {
        if event["type"] != json!("status") {
            others.push(event["type"].as_str().unwrap_or("?").to_owned());
            continue;
        }
        let Some(rotation) = event["rotationId"].as_str() else {
            continue;
        };
        let phase = event["phase"].as_str().unwrap_or("?").to_owned();
        let attempt = match attempts.iter().position(|(id, _)| id == rotation) {
            Some(index) => &mut attempts[index],
            None => {
                attempts.push((rotation.to_owned(), Vec::new()));
                let last = attempts.len() - 1;
                &mut attempts[last]
            }
        };
        if attempt.1.last() != Some(&phase) {
            attempt.1.push(phase);
        }
    }
    let attempts_text = attempts
        .iter()
        .map(|(id, phases)| format!("{id} [{}]", phases.join(">")))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "{} rotation attempt(s): {attempts_text}; other device events: [{}]",
        attempts.len(),
        others.join(" ")
    )
}

/// Open a device control socket through Envoy under the key-proof profile
/// and return it with the relay's challenge.
async fn open_proof_socket(
    deployment: &Deployment,
) -> Gate<(
    tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>,
    tunnel_protocol::device_proof::DeviceProofChallenge,
)> {
    let stream = TcpStream::connect(("127.0.0.1", deployment.lb_port))
        .await
        .map_err(|error| error.to_string())?;
    let name = ServerName::try_from("localhost").map_err(|error| error.to_string())?;
    let stream = deployment
        .tls
        .connect(name, stream)
        .await
        .map_err(|error| error.to_string())?;
    let mut request = format!(
        "wss://localhost:{}{PREFIX}/v1/tunnel/control",
        deployment.lb_port
    )
    .into_client_request()
    .map_err(|error| error.to_string())?;
    request.headers_mut().insert(
        "sec-websocket-protocol",
        HeaderValue::from_static(CONTROL_KEY_PROOF_SUBPROTOCOL),
    );
    let (mut socket, _) = tokio_tungstenite::client_async(request, stream)
        .await
        .map_err(|error| format!("key-proof upgrade through Envoy: {error}"))?;
    let challenge = match timeout(Duration::from_secs(10), socket.next()).await {
        Ok(Some(Ok(Message::Text(text)))) => match decode_device_proof_message(text.as_bytes()) {
            Ok(DeviceProofMessage::DeviceProofChallenge(challenge)) => challenge,
            _ => return fail("the relay's first message was not a challenge"),
        },
        other => return fail(format!("no challenge: {other:?}")),
    };
    Ok((socket, challenge))
}

fn sign_proof(
    device: &DeviceFixture,
    challenge: &tunnel_protocol::device_proof::DeviceProofChallenge,
    hostname: &str,
) -> Gate<DeviceProof> {
    let nonce = challenge
        .nonce_bytes()
        .map_err(|_| "challenge nonce".to_owned())?;
    let connector_id = device.id.to_string();
    let transcript = DeviceProofTranscript {
        nonce: &nonce,
        connector_id: &connector_id,
        relay_hostname: hostname,
        role: DeviceProofRole::Control,
        protocol_major: 1,
        attachment_ticket: None,
    }
    .to_bytes();
    let key: PrivateKeyDer<'static> =
        tunnel_transport::pem::private_key(&mut device.certificate.private_key_pem.as_bytes())
            .map_err(|error| error.to_string())?
            .ok_or("device key")?;
    let (scheme, signature) =
        sign_key_proof(key, &transcript).map_err(|error| error.to_string())?;
    let chain: Vec<CertificateDer<'static>> =
        tunnel_transport::pem::certs(&mut device.certificate.certificate_pem.as_bytes())
            .collect::<Result<_, _>>()
            .map_err(|error| error.to_string())?;
    let chain: Vec<&[u8]> = chain.iter().map(AsRef::as_ref).collect();
    Ok(DeviceProof::new(
        Uuid::new_v4().to_string(),
        challenge.message_id.clone(),
        connector_id,
        hostname,
        DeviceProofRole::Control,
        1,
        &chain,
        scheme,
        &signature,
    ))
}

async fn send_proof<S>(socket: &mut S, proof: &DeviceProof) -> Gate
where
    S: SinkExt<Message> + Unpin,
{
    let bytes = encode_device_proof_message(&DeviceProofMessage::DeviceProof(proof.clone()))
        .map_err(|_| "encode proof".to_owned())?;
    socket
        .send(Message::Text(
            String::from_utf8(bytes)
                .map_err(|error| error.to_string())?
                .into(),
        ))
        .await
        .map_err(|_| "send proof".to_owned())
}

/// The next message is the typed refusal close.
async fn expect_rejected<S>(socket: &mut S, label: &str) -> Gate
where
    S: StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    match timeout(Duration::from_secs(10), socket.next()).await {
        Ok(Some(Ok(Message::Close(Some(frame)))))
            if frame.code == CloseCode::Policy
                && frame.reason.as_str() == DEVICE_PROOF_REJECTED_CLOSE_REASON =>
        {
            Ok(())
        }
        other => fail(format!(
            "{label}: expected DEVICE_PROOF_REJECTED, got {other:?}"
        )),
    }
}

/// One consumer echo sent straight to a host's own port over plain
/// HTTP/1.1, bypassing Envoy and its stream idle timeout.  Returns the
/// status, the body and how long the answer took.
async fn direct_echo(port: u16, path: String) -> Gate<(u16, String, Duration)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let started = Instant::now();
    let exchange = async {
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .map_err(|error| format!("connect to host: {error}"))?;
        let body = b"case5-in-window";
        let head = format!(
            "POST {path} HTTP/1.1\r\nhost: localhost\r\nx-stub-user: alice\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        );
        stream
            .write_all(head.as_bytes())
            .await
            .map_err(|error| error.to_string())?;
        stream
            .write_all(body)
            .await
            .map_err(|error| error.to_string())?;
        let mut answer = Vec::new();
        stream
            .read_to_end(&mut answer)
            .await
            .map_err(|error| format!("read from host: {error}"))?;
        let text = String::from_utf8_lossy(&answer).into_owned();
        let status = text
            .split_whitespace()
            .nth(1)
            .and_then(|status| status.parse::<u16>().ok())
            .ok_or_else(|| format!("no status line from host: {text}"))?;
        let body = text
            .split_once("\r\n\r\n")
            .map(|(_, body)| body.to_owned())
            .unwrap_or_default();
        Ok::<_, String>((status, body))
    };
    let (status, body) = timeout(Duration::from_secs(120), exchange)
        .await
        .map_err(|_| "direct echo: no answer within 120 s".to_owned())??;
    Ok((status, body, started.elapsed()))
}

/// Ask a host to stop, and wait until it has exited.
async fn end_in_order(process: &mut ManagedProcess) -> Gate<ExitStatus> {
    process
        .request_stop()
        .await
        .map_err(|error| error.to_string())?;
    wait_for_exit(process, Duration::from_secs(30))
        .await
        .map_err(|error| error.to_string())
}

/// The liveness beacon and graceful-departure marker of host `index`'s relay
/// node, read from the authority (task row E1-33).
async fn relay_presence(
    catalog: &RedisCatalog,
    index: usize,
) -> Gate<tunnel_catalog::RelayPresence> {
    catalog
        .read_relay_presence(INCARNATION, NODE_IDS[index])
        .await
        .map_err(|error| format!("read relay presence of {}: {error}", NODE_IDS[index]))
}

async fn owner_node(
    catalog: &RedisCatalog,
    device: &DeviceFixture,
) -> Gate<Option<(usize, String, String)>> {
    let owner = catalog
        .current_owner(device.tenant_id, device.id, Utc::now())
        .await
        .map_err(|error| format!("read owner: {error}"))?;
    Ok(owner.and_then(|claim| {
        NODE_IDS
            .iter()
            .position(|node| *node == claim.token.node_id)
            .map(|index| (index, claim.token.session_id, claim.token.boot_id))
    }))
}

async fn wait_owner(
    catalog: &RedisCatalog,
    device: &DeviceFixture,
    label: &str,
    accept: impl Fn(&(usize, String, String)) -> bool,
) -> Gate<(usize, String, String)> {
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut last = None;
    while Instant::now() < deadline {
        if let Some(owner) = owner_node(catalog, device).await? {
            if accept(&owner) {
                return Ok(owner);
            }
            last = Some(owner);
        }
        sleep(Duration::from_millis(500)).await;
    }
    fail(format!("{label}: owner did not settle; last {last:?}"))
}

// An authority exit during a rolling restart otherwise looks like an
// individual host timing out on membership. Emit only fixed diagnostics
// and numeric timings, never arbitrary child output in the CI failure.
fn authority_diagnostic(stderr: &[u8]) -> String {
    let log = String::from_utf8_lossy(stderr);
    let rounds = log
        .lines()
        .filter(|line| *line == "authority_publication_confirmed")
        .count();
    let mut fields = vec![format!("confirmed_rounds={rounds}")];
    for line in log.lines().rev().take(8) {
        match line {
            "tunnel-authority: authority persistence failed closed"
            | "tunnel-authority: authority accept failed"
            | "tunnel-authority: authority connection task failed"
            | "tunnel-authority: publisher task failed"
            | "tunnel-authority: Redis run differs from independent durable approval; recovery required"
            | "tunnel-authority: membership publication conflict; independent authority state review required" =>
            {
                fields.push(line.to_owned());
            }
            _ => {}
        }
        if let Some(rest) = line.strip_prefix("authority_state_failure ") {
            fields.push("authority_state_failure".to_owned());
            for field in rest.split_whitespace().take(16) {
                let safe = match field.split_once('=') {
                    Some(("operation", "readiness" | "reserve" | "confirm" | "checkpoint"))
                    | Some(("cause", "state_write" | "timeout" | "worker_lost"))
                    | Some(("worker", "pending" | "lost" | "state_write_failed" | "returned")) => {
                        true
                    }
                    Some((
                        "elapsed_ms"
                        | "budget_ms"
                        | "spawn_to_start_ms"
                        | "worker_ms"
                        | "completion_scheduling_ms"
                        | "load_ms"
                        | "file_write_ms"
                        | "file_sync_ms"
                        | "recheck_ms"
                        | "rename_ms"
                        | "parent_sync_ms",
                        value,
                    )) => value.len() <= 10 && value.parse::<u32>().is_ok(),
                    _ => false,
                };
                if safe {
                    fields.push(field.to_owned());
                }
            }
            break;
        }
    }
    fields.join(" ")
}

async fn check_authority(authority: &mut ManagedProcess) -> Gate {
    if let Some(status) = authority
        .try_wait_with_output()
        .await
        .map_err(|error| error.to_string())?
    {
        return fail(format!(
            "checkpoint authority exited {status}, {}",
            authority_diagnostic(&authority.stderr())
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn scenario(deployment: &mut Deployment, catalog: &RedisCatalog) -> Gate {
    // Authority first, then all three hosts at once: required peer routes
    // need every approved node.
    {
        let authority = deployment.authority.as_mut().ok_or("authority")?;
        let deadline = Instant::now() + PROCESS_BOUND;
        while !String::from_utf8_lossy(&authority.stderr()).contains("authority_started") {
            check_authority(authority).await?;
            if Instant::now() > deadline {
                return fail(format!(
                    "authority did not start: {}",
                    authority_diagnostic(&authority.stderr())
                ));
            }
            sleep(Duration::from_millis(50)).await;
        }
    }
    for index in 0..3 {
        deployment.start_host(index).await?;
    }
    for index in 0..3 {
        deployment.wait_host(index).await?;
    }
    // Envoy was started before the hosts, so its first health checks failed.
    // Nothing balanced is asked of it until it balances over all three:
    // where the device's sockets land below is then the round-robin over
    // three healthy hosts, not whatever Envoy does while it knows of none.
    deployment
        .wait_balanced_over(&[0, 1, 2], STEP, "before the first balanced request")
        .await?;
    eprintln!("e1: three hosts serving behind Envoy");

    // The host application is still an application: its own route answers,
    // and the tunnel is closed to a caller who has not logged in to it.
    let (status, _) = deployment
        .request("GET", "/app/hello", None, None, b"")
        .await?;
    require(status == 200, "the host's own route through Envoy")?;
    let (status, _) = deployment
        .request(
            "POST",
            &format!(
                "{PREFIX}/v1/devices/{}/services/{}/echo",
                deployment.device_fixture(0).id,
                deployment.service(0)
            ),
            None,
            Some(0),
            b"anonymous",
        )
        .await?;
    require(status == 401, "an anonymous caller reached the tunnel")?;

    // Case 6 (before any device attaches, so the round-robin order of the
    // device's own sockets below is undisturbed only if this stays first):
    // a wrong-host proof and a replayed proof are refused.
    let device = deployment.device_fixture(0).clone();
    {
        let (mut socket, challenge) = open_proof_socket(deployment).await?;
        let proof = sign_proof(&device, &challenge, "relay.elsewhere.example")?;
        send_proof(&mut socket, &proof).await?;
        expect_rejected(&mut socket, "wrong-host proof").await?;

        // A truthful proof for socket A, presented again on socket B: B's
        // nonce is different, so A's signature does not answer it.
        let (mut first, first_challenge) = open_proof_socket(deployment).await?;
        let truthful = sign_proof(&device, &first_challenge, "localhost")?;
        let (mut second, second_challenge) = open_proof_socket(deployment).await?;
        require(
            first_challenge.nonce_bytes().ok() != second_challenge.nonce_bytes().ok(),
            "two sockets were issued the same nonce",
        )?;
        let mut replayed = truthful.clone();
        replayed.reply_to = second_challenge.message_id.clone();
        send_proof(&mut second, &replayed).await?;
        expect_rejected(&mut second, "replayed proof").await?;
        // The same captured proof, byte for byte, on the second relay socket.
        let (mut third, _) = open_proof_socket(deployment).await?;
        send_proof(&mut third, &truthful).await?;
        expect_rejected(&mut third, "replayed proof, unmodified").await?;
        let _ = first.close(None).await;
    }
    require(
        owner_node(catalog, &device).await?.is_none(),
        "a refused proof left an owner",
    )?;
    eprintln!("e1: case 6 passed (wrong-host and replayed proofs refused)");

    // Case 1: the device's control and data sockets land on different hosts
    // and the session reaches ready.
    let before = deployment.seen_all().await?;
    deployment.device = Some(
        ManagedProcess::spawn("e1-device", deployment.device_spec.clone())
            .await
            .map_err(|error| error.to_string())?,
    );
    let (ready_index, ready) = deployment
        .wait_device_event(0, "ready", STEP, became_ready)
        .await?;
    let first_session = ready["sessionId"].as_str().ok_or("session id")?.to_owned();
    let after = deployment.seen_all().await?;
    let delta = |before: &[Seen], after: &[Seen]| -> Vec<Seen> {
        before
            .iter()
            .zip(after)
            .map(|(before, after)| Seen {
                control: after.control - before.control,
                data: after.data - before.data,
            })
            .collect()
    };
    let landed = delta(&before, &after);
    let control_host = landed
        .iter()
        .position(|seen| seen.control == 1)
        .ok_or(format!("no host carried the control socket: {landed:?}"))?;
    let data_host = landed
        .iter()
        .position(|seen| seen.data == 1)
        .ok_or(format!("no host carried the data socket: {landed:?}"))?;
    require(
        landed.iter().map(|seen| seen.control).sum::<usize>() == 1
            && landed.iter().map(|seen| seen.data).sum::<usize>() == 1,
        format!("expected one control and one data socket: {landed:?}"),
    )?;
    require(
        control_host != data_host,
        format!("control and data landed on the same host {control_host}"),
    )?;
    let owner = wait_owner(catalog, &device, "first session", |owner| {
        owner.1 == first_session
    })
    .await?;
    eprintln!(
        "e1: case 1 passed (control on host {control_host}, data on host {data_host}, owner {})",
        NODE_IDS[owner.0]
    );

    // Case 2: a consumer request entering at each host reaches the device,
    // whichever relay owns it.
    for instance in 0..3 {
        deployment
            .wait_echo(0, instance, &format!("case2-host{instance}"))
            .await?;
    }
    let not_owner = (0..3).find(|index| *index != owner.0).ok_or("non-owner")?;
    let (status, _) = deployment.echo(0, not_owner, b"explicit non-owner").await?;
    require(
        status == 200,
        "echo through a host that does not own the device",
    )?;
    eprintln!(
        "e1: case 2 passed (echo through every host; owner is host {})",
        owner.0
    );

    // Case 8: idle sockets outlive Envoy's idle timeout.  Nothing is sent
    // for several timeouts; the same session and the same two sockets must
    // still be there, with no reconnect.
    let idle_from = deployment.device_events().len();
    let idle_sockets = deployment.seen_all().await?;
    let started = Instant::now();
    sleep(IDLE_OBSERVATION).await;
    let during: Vec<Value> = deployment.device_events().split_off(idle_from);
    require(
        !during.iter().any(|event| {
            [
                "disconnected",
                "backoff",
                "reconnecting",
                "reconnected",
                "ready",
                "exit",
            ]
            .iter()
            .any(|kind| event["type"] == json!(kind))
        }),
        format!("the idle session did not survive {LB_IDLE_SECONDS} s idle timeouts: {during:?}"),
    )?;
    let still = delta(&idle_sockets, &deployment.seen_all().await?);
    require(
        still.iter().all(|seen| seen.control == 0 && seen.data == 0),
        format!("a socket was reopened while idle: {still:?}"),
    )?;
    let owner_after_idle = owner_node(catalog, &device)
        .await?
        .ok_or("owner after idle")?;
    require(
        owner_after_idle.1 == first_session,
        "the session changed while idle",
    )?;
    deployment
        .wait_echo(0, not_owner, "case8-after-idle")
        .await?;
    eprintln!(
        "e1: case 8 passed (idle {:?} across a {LB_IDLE_SECONDS} s proxy idle timeout, same session)",
        started.elapsed()
    );

    // Case 3: the data socket rotates, and the replacement lands on the
    // third host -- neither the control socket's nor the first data socket's.
    // Round-robin does not promise that; draining the two hosts already in
    // use does.  They fail the balancer's health check, Envoy's panic mode
    // is off (`healthy_panic_threshold` 0 in the template: with one host of
    // three healthy it would otherwise balance over all three again), and
    // the gate waits until Envoy is seen to balance over the third alone.
    // The next balanced connection -- the rotation's data socket -- can then
    // only reach the third.
    let third = (0..3)
        .find(|index| *index != control_host && *index != data_host)
        .ok_or("third host")?;
    for busy in [control_host, data_host] {
        let (status, _) = deployment
            .request("POST", "/app/drain", None, Some(busy), b"")
            .await?;
        require(status == 200, "drain a host")?;
    }
    deployment
        .wait_balanced_over(&[third], BALANCER_BOUND, "case 3, two hosts drained")
        .await?;
    let rotation_sockets = deployment.seen_all().await?;
    let (_, rotated) = deployment
        .wait_device_event(
            ready_index + 1,
            "rotation committed",
            Duration::from_secs(ROTATION_SECONDS + 60),
            |event| {
                event["type"] == json!("status")
                    && event["sessionId"] == json!(first_session)
                    && event["generation"].as_u64().is_some_and(|generation| {
                        generation > ready["generation"].as_u64().unwrap_or(u64::MAX)
                    })
            },
        )
        .await?;
    let rotated_on = delta(&rotation_sockets, &deployment.seen_all().await?);
    // What a failure below has to say to be attributable: how many rotation
    // attempts the device made and what else it reported, the sockets each
    // host gained, and Envoy's own counters.
    let rotation_events: Vec<Value> = deployment.device_events().split_off(ready_index + 1);
    let observed = format!(
        "{}; new sockets by host {rotated_on:?} (control {control_host}, data {data_host}, third {third}); Envoy: {}",
        rotation_summary(&rotation_events),
        deployment.balancer_stats().await
    );
    let new_data_host = rotated_on
        .iter()
        .position(|seen| seen.data == 1)
        .ok_or(format!(
            "no host carried exactly one rotated data socket: {observed}"
        ))?;
    require(
        rotated_on.iter().map(|seen| seen.data).sum::<usize>() == 1
            && rotated_on.iter().all(|seen| seen.control == 0),
        format!("rotation opened other sockets: {observed}"),
    )?;
    require(
        new_data_host == third,
        format!(
            "the rotated data socket landed on host {new_data_host}, not the third: {observed}"
        ),
    )?;
    // The premise of the placement: Envoy never balanced in panic mode,
    // where a host failing its health check still receives connections.
    let panic_picks = deployment.panic_picks().await?;
    require(
        panic_picks == 0,
        format!("Envoy balanced {panic_picks} request(s) in panic mode: {observed}"),
    )?;
    for busy in [control_host, data_host] {
        let (status, _) = deployment
            .request("POST", "/app/undrain", None, Some(busy), b"")
            .await?;
        require(status == 200, "undrain a host")?;
    }
    for instance in 0..3 {
        deployment
            .wait_echo(0, instance, &format!("case3-host{instance}"))
            .await?;
    }
    let after_rotation = owner_node(catalog, &device)
        .await?
        .ok_or("owner after rotation")?;
    require(
        after_rotation.1 == first_session,
        "rotation replaced the session",
    )?;
    eprintln!(
        "e1: case 3 passed (generation {} on host {new_data_host}, same session)",
        rotated["generation"]
    );

    // Case 7: a revoked device is refused on its next proof and its streams
    // close.  A second device, so the first session carries on.
    let second = deployment.device_fixture(1).clone();
    deployment.second_device = Some(
        ManagedProcess::spawn("e1-device-revoked", deployment.second_device_spec.clone())
            .await
            .map_err(|error| error.to_string())?,
    );
    wait_event(
        deployment.second_device.as_ref(),
        0,
        "second device ready",
        STEP,
        became_ready,
    )
    .await?;
    deployment
        .wait_echo(1, 0, "case7-before-revocation")
        .await?;
    catalog
        .revoke_device(second.tenant_id, second.id, Utc::now())
        .await
        .map_err(|error| format!("revoke device: {error}"))?;
    // Its session ends, the reconnect proves the key again, and the relay
    // refuses the revoked device: a terminal credential error, no retry loop.
    let (_, exit) = wait_event(
        deployment.second_device.as_ref(),
        0,
        "revoked device exit",
        Duration::from_secs(120),
        is("exit"),
    )
    .await?;
    require(
        exit["ok"] == json!(false)
            && exit["message"]
                .as_str()
                .is_some_and(|message| message.starts_with("CREDENTIAL_ERROR")),
        format!("the revoked device did not end with a credential error: {exit}"),
    )?;
    let status = wait_for_exit(
        deployment
            .second_device
            .as_mut()
            .ok_or("the second device is gone")?,
        PROCESS_BOUND,
    )
    .await
    .map_err(|error| error.to_string())?;
    require(status.code() == Some(3), "revoked device exit status")?;
    if let Some(second_process) = deployment.second_device.take() {
        deployment.keep("device-revoked-exited".to_owned(), &second_process);
        let _ = second_process.shutdown(Duration::from_millis(100)).await;
    }
    let (status, _) = deployment.echo(1, 0, b"after revocation").await?;
    require(status != 200, "a revoked device still served a request")?;
    require(
        owner_node(catalog, &second).await?.is_none(),
        "a revoked device still has an owner",
    )?;
    deployment
        .wait_echo(0, 1, "case7-first-device-unaffected")
        .await?;
    eprintln!("e1: case 7 passed (revoked device refused; its session and owner are gone)");

    // Case 4: a rolling restart.  Each host is stopped in order and started
    // again; the device re-establishes by itself every time it loses a
    // socket, and nobody touches it.
    let sessions_before = deployment.device_events().len();
    for index in 0..3 {
        let before_stop = relay_presence(catalog, index).await?;
        require(
            before_stop.beacon.is_some() && before_stop.departed.is_none(),
            format!(
                "control: host {index} is not live and unmarked before its stop: {before_stop:?}"
            ),
        )?;
        let stopped = deployment.stop_host_beside_calls(index, catalog).await?;
        // E1-33, through the production path: the host's `relay.shutdown()`
        // is the addon's ordered stop, which runs `ClusterRelay::shutdown`.
        // It leaves the departure marker of the boot that was live, and no
        // beacon.
        require(
            stopped.departed.is_some()
                && stopped.departed == before_stop.beacon
                && stopped.beacon.is_none(),
            format!(
                "host {index}'s ordered stop did not announce its departure: before {before_stop:?}, after {stopped:?}"
            ),
        )?;
        deployment.start_host(index).await?;
        deployment.wait_host(index).await?;
        // The new boot cleared its node's marker before it bound a listener.
        let restarted = relay_presence(catalog, index).await?;
        require(
            restarted.departed.is_none()
                && restarted.beacon.is_some()
                && restarted.beacon != before_stop.beacon,
            format!("host {index}'s new boot kept its predecessor's marker: {restarted:?}"),
        )?;
        // Served again through every host before the next one goes down.
        for instance in 0..3 {
            deployment
                .wait_echo(
                    0,
                    instance,
                    &format!("case4-after-host{index}-via{instance}"),
                )
                .await?;
        }
        eprintln!("e1: host {index} restarted; device serving through all three");
    }
    let during_restart: Vec<Value> = deployment.device_events().split_off(sessions_before);
    require(
        during_restart
            .iter()
            .any(|event| event["type"] == json!("reconnected")),
        format!("the rolling restart never dropped the session: {during_restart:?}"),
    )?;
    require(
        !during_restart
            .iter()
            .any(|event| event["type"] == json!("exit")),
        "the device process ended during the rolling restart",
    )?;
    let device_process = deployment.device.as_mut().ok_or("device")?;
    require(
        device_process
            .try_wait()
            .map_err(|error| error.to_string())?
            .is_none(),
        "the device process is not running after the rolling restart",
    )?;
    eprintln!("e1: case 4 passed (rolling restart; the device reconnected by itself)");

    // Case 5 (task row E1-14): the owning host is killed outright, with no
    // chance to release its lease or delete its liveness beacon, and is NOT
    // brought back.  The survivors stay ready throughout (M7-C243): only
    // requests for the dead member's own device are refused, and typed, until
    // its lease has ended.  The device then gets a fresh session on a survivor
    // without anyone touching it, the inventory, or the survivors.
    let settled = wait_owner(catalog, &device, "owner before kill", |owner| {
        deployment.hosts[owner.0].process.is_some()
    })
    .await?;
    // The preceding echoes run sequentially. They can each succeed before
    // the last restarted peer has converged on all three readiness probes.
    // Establish the positive control in one pass and recheck the owner before
    // starting the fault clock. Do not relax either post-kill deadline.
    deployment
        .wait_relays(&[0, 1, 2], 200, STEP, "all relays ready before the kill")
        .await?;
    require(
        owner_node(catalog, &device).await?.as_ref() == Some(&settled),
        "control: owner changed while establishing pre-kill readiness",
    )?;
    let survivors: Vec<usize> = (0..3).filter(|index| *index != settled.0).collect();
    let kill_from = deployment.device_events().len();
    deployment.kill_host(settled.0).await?;
    let killed_at = Instant::now();
    // E1-33: a killed relay announces nothing.  Its beacon is still there.
    let killed = relay_presence(catalog, settled.0).await?;
    require(
        killed.departed.is_none() && killed.beacon.is_some(),
        format!("a killed host left a departure marker or no beacon: {killed:?}"),
    )?;
    // Measurement: a consumer request issued at once, before the survivors'
    // next refresh pass has noticed anything. A pooled peer connection can
    // still look live, or the transport can detect closure before dispatch.
    // Send straight to the host because the peer liveness timeout (15 s,
    // E1-23) can coincide with Envoy's 15 s stream idle timeout.
    let in_window = tokio::spawn(direct_echo(
        deployment.hosts[survivors[0]].port,
        format!(
            "{PREFIX}/v1/devices/{}/services/{}/echo",
            deployment.device_fixture(0).id,
            deployment.service(0)
        ),
    ));
    deployment
        .wait_device_event(
            kill_from,
            "disconnected after owner kill",
            STEP,
            is("disconnected"),
        )
        .await?;
    let recovered = async {
        // While the dead owner's lease is still live a request for its device
        // is never served, and once the peer is known to be missing it is
        // refused at once.  (A request in the few seconds before that still
        // rides the pooled peer connection; `in_window` measures that.)
        let refused_after = loop {
            let asked_at = Instant::now();
            let (status, body) = deployment.echo(0, survivors[0], b"case5-lease").await?;
            let text = String::from_utf8_lossy(&body).into_owned();
            require(
                status != 200,
                format!("a request for a device whose owner was just killed was served: {text}"),
            )?;
            if status == 503
                && text.contains("\"PEER_UNAVAILABLE\"")
                && text.contains("\"not_dispatched\"")
                && asked_at.elapsed() < Duration::from_secs(2)
            {
                eprintln!(
                    "e1: case 5 request while the dead owner's lease is live: {status} {}",
                    text.trim()
                );
                break killed_at.elapsed();
            }
            require(
                killed_at.elapsed() < MISSED_BOUND,
                format!(
                    "requests for the killed owner's device were not refused at once after {MISSED_BOUND:?}; the last answered {status} after {:?}: {text}",
                    asked_at.elapsed()
                ),
            )?;
            sleep(Duration::from_millis(250)).await;
        };
        let fresh = wait_owner(
            catalog,
            &device,
            "fresh session after owner kill",
            |owner| owner.0 != settled.0 && owner.1 != settled.1,
        )
        .await?;
        deployment
            .wait_device_event(
                kill_from,
                "reconnected after owner kill",
                STEP,
                is("reconnected"),
            )
            .await?;
        let reconnected_after = killed_at.elapsed();
        for instance in &survivors {
            deployment
                .wait_echo(0, *instance, &format!("case5-down-via{instance}"))
                .await?;
        }
        Ok::<_, String>((refused_after, fresh, reconnected_after))
    };
    let (refused_after, fresh, reconnected_after) = tokio::select! {
        recovered = recovered => recovered?,
        unready = deployment.first_unready(&survivors) => {
            return fail(format!("{} {:?} after another host was killed", unready?, killed_at.elapsed()));
        }
    };
    require(
        deployment.hosts[settled.0].process.is_none(),
        "control: the killed host is still down",
    )?;
    let (window_status, window_body, window_elapsed) = in_window
        .await
        .map_err(|error| format!("in-window request task: {error}"))??;
    eprintln!(
        "e1: case 5 request issued at the kill, before any refresh pass: {window_status} {} after {window_elapsed:?}",
        window_body.trim()
    );
    // The fault is injected before the request, without a dispatch barrier.
    // A stale connection may lose a dispatched request. A closed connection
    // can also refuse the request before any dispatch.
    let window_error: Value = serde_json::from_str(&window_body)
        .map_err(|error| format!("in-window response is not a relay error: {error}"))?;
    require(
        window_status == 503
            && window_error["code"] == "PEER_UNAVAILABLE"
            && matches!(
                window_error["execution"].as_str(),
                Some("unknown" | "not_dispatched")
            )
            && window_elapsed < IN_WINDOW_BOUND,
        format!(
            "a request issued as the owner was killed answered {window_status} after {window_elapsed:?} (bound {IN_WINDOW_BOUND:?}): {window_body}"
        ),
    )?;
    let while_down: Vec<Value> = deployment.device_events().split_off(kill_from);
    require(
        !while_down
            .iter()
            .any(|event| event["type"] == json!("exit")),
        format!("the device exited while a member was down: {while_down:?}"),
    )?;
    // The dead member returns: a new process, a new relay boot.  Its route
    // is proven again in the ordinary way and all three serve the device.
    let still_down = relay_presence(catalog, settled.0).await?;
    require(
        still_down.departed.is_none() && still_down.beacon.is_none(),
        format!("a killed host's marker or beacon exists after its beacon lapsed: {still_down:?}"),
    )?;
    deployment.start_host(settled.0).await?;
    deployment.wait_host(settled.0).await?;
    deployment
        .wait_relays(&[0, 1, 2], 200, STEP, "all relays ready after the return")
        .await?;
    for instance in 0..3 {
        deployment
            .wait_echo(0, instance, &format!("case5-via{instance}"))
            .await?;
    }
    eprintln!(
        "e1: case 5 passed (owner host {} killed; survivors ready throughout; requests for its device refused at once from {refused_after:?} after the kill; fresh session {} owned by host {} {reconnected_after:?} after the kill; host returned)",
        settled.0, fresh.1, fresh.0
    );

    // Case 9 (E1-12): RFC 9728 puts the metadata for a resource under the
    // prefix at the origin root, outside the prefix.  Every host hands that
    // one path to its relay unauthenticated; the document names the resource
    // with the prefix.  The unprefixed location stays the host's own.
    let route = format!(
        "/v1/devices/{}/services/{}/http/mcp",
        deployment.device_fixture(0).id,
        deployment.mcp_service()
    );
    for instance in 0..deployment.hosts.len() {
        let (status, body) = deployment
            .request(
                "GET",
                &format!("/.well-known/oauth-protected-resource{PREFIX}{route}"),
                None,
                Some(instance),
                b"",
            )
            .await?;
        require(
            status == 200,
            format!("case 9: root metadata via host {instance} answered {status}"),
        )?;
        let document: Value =
            serde_json::from_slice(&body).map_err(|error| format!("case 9: metadata: {error}"))?;
        let resource = document["resource"].as_str().unwrap_or_default();
        require(
            resource == format!("https://localhost{PREFIX}{route}"),
            format!("case 9: host {instance} named the resource {resource:?}"),
        )?;
        let (status, _) = deployment
            .request(
                "GET",
                &format!("/.well-known/oauth-protected-resource{route}"),
                None,
                Some(instance),
                b"",
            )
            .await?;
        require(
            status == 404,
            format!("case 9: the unprefixed location via host {instance} answered {status}"),
        )?;
    }
    eprintln!("e1: case 9 passed (root discovery document served by every host)");
    deployment.mcp_exchange().await?;
    eprintln!("e1: MCP discovery, challenge, initialize and echo passed through Envoy");
    let _ = deployment.hosts[settled.0].index;
    let _ = deployment.hosts[settled.0].port;
    let _ = &deployment.pki;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "E1-10 gate: requires TEST_REDIS_URL (disposable, ACL administration), Docker, node, and built relay/authority binaries and napi addons"]
async fn embedded_relay_behind_envoy_serves_a_key_proof_device_across_three_hosts() {
    let upstream_url = env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL is required");
    let upstream = parse_plaintext_upstream(&upstream_url).expect("disposable loopback Redis");
    let suffix = Uuid::new_v4().simple().to_string();
    let namespace = format!("test-e1-embedded-{suffix}");
    let username = format!("e1-authority-{suffix}");
    let password = Uuid::new_v4().simple().to_string();
    let mut admin = redis_fixture::Client::open(upstream_url.as_str())
        .expect("admin Redis client")
        .connect()
        .await
        .expect("admin Redis connection");
    admin
        .query::<()>(
            RedisRequest::new("ACL")
                .arg("SETUSER")
                .arg(&username)
                .arg("reset")
                .arg("on")
                .arg(format!(">{password}"))
                .arg(format!("~tunnel-catalog:{namespace}:membership:operator:*"))
                .args([
                    "+ping", "+info", "+eval", "+hget", "+hlen", "+hset", "+expire",
                ]),
        )
        .await
        .expect("create the publisher ACL user");
    let outcome: Gate = async {
        let catalog = RedisCatalog::connect_for_recovery(&upstream_url, &namespace, INCARNATION)
            .await
            .map_err(|error| format!("fixture catalog: {error}"))?;
        catalog
            .activate_deployment_incarnation()
            .await
            .map_err(|error| format!("activate incarnation: {error}"))?;
        let deployed = deploy(
            &upstream_url,
            upstream,
            &namespace,
            &username,
            &password,
            &catalog,
        )
        .await;
        let result = match deployed {
            Ok(mut deployment) => {
                let result = timeout(SCENARIO_BOUND, scenario(&mut deployment, &catalog))
                    .await
                    .map_err(|_| "the scenario exceeded its deadline".to_owned())
                    .and_then(|result| result)
                    // Here too, so that a panic fails the run while the
                    // evidence can still be written.
                    .and_then(|()| deployment.no_native_panic());
                let result = match result {
                    Ok(()) => Ok(()),
                    Err(error) => {
                        // Before cleanup, while every process can be read.
                        let evidence = deployment
                            .write_evidence(&error, &[password.as_str()])
                            .await
                            .map_or_else(
                                || "evidence could not be written".to_owned(),
                                |directory| format!("evidence kept in {}", directory.display()),
                            );
                        eprintln!("e1: {evidence}");
                        Err(format!("{error}; {evidence}"))
                    }
                };
                if let Err(error) = &result {
                    eprintln!("e1: FAILED: {error}");
                    for host in &deployment.hosts {
                        if let Some(process) = &host.process {
                            eprintln!(
                                "e1: host {} stderr tail: {}",
                                host.index,
                                tail(&process.stderr())
                            );
                        }
                    }
                    if let Some(device) = &deployment.device {
                        eprintln!("e1: device stderr tail: {}", tail(&device.stderr()));
                    }
                    eprintln!(
                        "e1: device events: {}",
                        deployment
                            .device_events()
                            .iter()
                            .rev()
                            .take(25)
                            .rev()
                            .map(Value::to_string)
                            .collect::<Vec<_>>()
                            .join("\n")
                    );
                }
                let cleanup = deployment.cleanup().await;
                result.and(cleanup)
            }
            Err(error) => Err(error),
        };
        let _ = catalog.cleanup_fixture_namespace().await;
        result
    }
    .await;
    let _: std::result::Result<i64, redis_transport::Error> = admin
        .query(RedisRequest::new("ACL").arg("DELUSER").arg(&username))
        .await;
    outcome.expect("E1-10 embedded deployment acceptance");
}

/// Task row E1-66: a panic line is found in the captured stream and in the
/// newest tail past the capture bound, and nothing else is.
#[test]
fn a_native_panic_line_is_found_in_either_part_of_a_stream() {
    let quiet = (
        "host-0".to_owned(),
        b"relay started\nan error that is not a panic\n".to_vec(),
        Vec::new(),
    );
    assert!(native_panics(std::slice::from_ref(&quiet)).is_empty());
    let captured = (
        "host-1".to_owned(),
        b"ok\nthread 'tokio-runtime-worker' panicked at src/lib.rs:1:1:\nboom\n".to_vec(),
        Vec::new(),
    );
    let tail = (
        "device".to_owned(),
        b"ok\n".to_vec(),
        b"thread 'main' panicked at src/main.rs:2:2:\n".to_vec(),
    );
    let found = native_panics(&[quiet, captured, tail]);
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found[0].starts_with("host-1: thread 'tokio-runtime-worker' panicked at"));
    assert!(found[1].starts_with("device: thread 'main' panicked at"));
}

#[tokio::test]
async fn a_dead_authority_reports_its_own_failure_before_the_host_deadline() {
    let spec = ProcessSpec::new("/bin/sh").arg("-c").arg(
        "echo authority_publication_confirmed >&2
         echo authority_state_failure operation=confirm cause=timeout elapsed_ms=1002 budget_ms=1000 worker=returned file_sync_ms=998 private=hidden load_ms=hidden >&2
         echo tunnel-authority: authority persistence failed closed >&2
         exit 1",
    );
    let mut process = ManagedProcess::spawn("authority-exit", spec).await.unwrap();
    let error = timeout(PROCESS_BOUND, async {
        loop {
            if let Err(error) = check_authority(&mut process).await {
                break error;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(error.contains("checkpoint authority exited"));
    assert!(error.contains("confirmed_rounds=1"));
    assert!(error.contains("persistence failed closed"));
    assert!(error.contains("operation=confirm cause=timeout elapsed_ms=1002 budget_ms=1000 worker=returned file_sync_ms=998"));
    assert!(!error.contains("hidden"));
}

/// Task row E1-29: the evidence directory holds no line that carries a
/// per-run secret, a key, a bearer token or the echo canary, and says how
/// many lines it withheld.
#[test]
fn evidence_withholds_secret_and_payload_lines() {
    let secret = "per-run-acl-password-value";
    // Assembled at run time.  This repository is public and its release gate
    // scans every blob for secret-shaped text (M6-04), so no literal here may
    // itself be a PEM key header, a URL with an inline password or a JWT.
    let jwt = [
        "eyJhbGciOiJFZERTQSJ9",
        "eyJzdWIiOiJkZXZpY2UifQ",
        "c2lnbmF0dXJl",
    ]
    .join(".");
    let jwt = jwt.as_str();
    let url = format!("{}://user:{secret}@127.0.0.1", "redis");
    let begin_key = format!("-----BEGIN {} KEY-----", "PRIVATE");
    let input = format!(
        "{{\"phase\":\"session_closed\",\"reason\":\"CONTROL_CLOSED\"}}\n\
         {url}\n\
         {begin_key}\n\
         MC4CAQAwBQYDK2VwBCIEIFirstLineOfKeyMaterial\n\
         SecondLineOfKeyMaterial==\n\
         -----END PRIVATE KEY-----\n\
         -----BEGIN CERTIFICATE-----\n\
         MIIBcertificatebody\n\
         -----END CERTIFICATE-----\n\
         authorization: Bearer abc.def\n\
         AUTHORIZATION: BEARER abc.def\n\
         proxy says bEaReR abc\n\
         GET /v1/thing?token=abc123\n\
         unlabelled {jwt} in a line\n\
         body {CANARY}payload\n\
         e1-access code=101 flags=SI duration_ms=15003\n\
         eyJ is only a prefix here, and a.b.c is only dots\n"
    );
    let (text, withheld) = scrub(input.as_bytes(), &[secret, ""]);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 17);
    assert_eq!(
        lines[0],
        "{\"phase\":\"session_closed\",\"reason\":\"CONTROL_CLOSED\"}"
    );
    for (index, line) in lines.iter().enumerate().take(15).skip(1) {
        assert_eq!(*line, "[line withheld]", "line {index} was kept");
    }
    assert_eq!(lines[15], "e1-access code=101 flags=SI duration_ms=15003");
    assert_eq!(
        lines[16], "eyJ is only a prefix here, and a.b.c is only dots",
        "a line that only resembles a token is evidence and is kept"
    );
    assert_eq!(withheld, 14);
    for forbidden in [
        secret,
        "PRIVATE KEY",
        "KeyMaterial",
        "certificatebody",
        "abc.def",
        "abc123",
        jwt,
        CANARY,
    ] {
        assert!(!text.contains(forbidden), "{forbidden} survived the scrub");
    }

    // A block that never ends withholds everything after it.
    let (open, withheld) = scrub(format!("kept\n{begin_key}\nAAAA\nBBBB\n").as_bytes(), &[]);
    assert_eq!(
        open,
        "kept\n[line withheld]\n[line withheld]\n[line withheld]\n"
    );
    assert_eq!(withheld, 3);
}

/// E1-29: the newest-bytes tail of a stream that outgrew its capture starts
/// at an arbitrary byte.  Scrubbed as a fresh stream, a PEM block whose
/// BEGIN line precedes the cut kept its body, and a cut `Bearer` or JWT line
/// kept its remainder.
#[test]
fn a_tail_cut_mid_line_or_mid_pem_block_withholds_what_the_cut_hid() {
    const KEY_BODY: &str = "MC4CAQAwBQYDK2VwBCIEIKeyMaterialAfterTheCut";
    // The cut fell inside the first body line of a private key.
    let mid_pem = format!(
        "IEIFragmentOfTheLineThatWasCut\n\
         {KEY_BODY}\n\
         MoreKeyMaterial==\n\
         -----END PRIVATE KEY-----\n\
         {{\"phase\":\"session_closed\"}}\n\
         -----BEGIN CERTIFICATE-----\n\
         MIIBlaterblock\n\
         -----END CERTIFICATE-----\n\
         e1-access code=101\n"
    );
    let (text, withheld) = scrub_tail(mid_pem.as_bytes(), &[]);
    assert_eq!(
        text.lines().collect::<Vec<_>>(),
        [
            "[line withheld]",
            "[line withheld]",
            "[line withheld]",
            "[line withheld]",
            "{\"phase\":\"session_closed\"}",
            "[line withheld]",
            "[line withheld]",
            "[line withheld]",
            "e1-access code=101",
        ]
    );
    assert_eq!(withheld, 7);
    for forbidden in ["KeyMaterial", "Fragment", "PRIVATE KEY", "laterblock"] {
        assert!(!text.contains(forbidden), "{forbidden} survived the scrub");
    }
    // The defect: the plain scrub keeps the key body.
    assert!(scrub(mid_pem.as_bytes(), &[]).0.contains(KEY_BODY));

    // The cut fell inside a credential line: what is left names no marker.
    let jwt_rest = "zdWIiOiJkZXZpY2UifQ.c2lnbmF0dXJl";
    let mid_line = format!("{jwt_rest}\nkept line\n");
    let (text, withheld) = scrub_tail(mid_line.as_bytes(), &[]);
    assert_eq!(text, "[line withheld]\nkept line\n");
    assert_eq!(withheld, 1);
    assert!(scrub(mid_line.as_bytes(), &[]).0.contains(jwt_rest));

    // A BEGIN before the first END is an ordinary block, not an orphan.
    let (text, withheld) = scrub_tail(
        b"cut\nkept\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\nalso kept\n",
        &[],
    );
    assert_eq!(
        text,
        "[line withheld]\nkept\n[line withheld]\n[line withheld]\n[line withheld]\nalso kept\n"
    );
    assert_eq!(withheld, 4);

    // No newline at all: the whole tail is one fragment.
    assert_eq!(
        scrub_tail(b"abc.def", &[]),
        ("[line withheld]\n".to_owned(), 1)
    );

    // The capture of the same stream is cut at its end.
    let (text, withheld) = scrub_head(b"kept\nauthorization: Bea", &[]);
    assert_eq!(text, "kept\n[line withheld]\n");
    assert_eq!(withheld, 1);
    let (text, withheld) = scrub_head(b"kept\neyJhbGciOiJFZERTQSJ9.eyJzdWIi", &[]);
    assert_eq!(text, "kept\n[line withheld]\n");
    assert_eq!(withheld, 1);
    assert_eq!(scrub_head(b"kept\n", &[]), ("kept\n".to_owned(), 0));
}

/// A case-3 failure names every rotation attempt the device made, with its
/// phases, and what else the device reported: one attempt and a second one
/// after a retired first are told apart.
#[test]
fn a_rotation_failure_names_each_attempt_and_the_other_events() {
    let status = |rotation: Option<&str>, phase: &str| json!({"type": "status", "phase": phase, "rotationId": rotation, "generation": 1});
    let one = [
        status(None, "active"),
        status(Some("rot-a"), "preparing"),
        status(Some("rot-a"), "preparing"),
        status(Some("rot-a"), "quiescing"),
        status(None, "active"),
    ];
    assert_eq!(
        rotation_summary(&one),
        "1 rotation attempt(s): rot-a [preparing>quiescing]; other device events: []"
    );
    let two = [
        status(Some("rot-a"), "preparing"),
        json!({"type": "event_loop_late", "ms": 700}),
        status(Some("rot-b"), "preparing"),
        status(Some("rot-b"), "draining"),
    ];
    assert_eq!(
        rotation_summary(&two),
        "2 rotation attempt(s): rot-a [preparing], rot-b [preparing>draining]; other device events: [event_loop_late]"
    );
}

/// E1-29 (third review, 3).  Two cuts the scrub could not see.  A tail that
/// begins inside a PEM block which has not ended inside it has no marker at
/// all, and a block that begins in the tail may not have ended: the body is
/// withheld in both.  And a process still running, whose stream is whole and
/// within the capture bound, may be half-way through a line: its unfinished
/// last line is withheld.  Every secret-shaped fixture is assembled here.
#[test]
fn a_block_with_no_end_and_an_unfinished_last_line_are_withheld() {
    let body = ["MC4CAQAwBQYDK2Vw", "BCIEIKeyMaterial"].concat();
    let more = ["Second", "Line", "Of", "Key", "Material", "=="].concat();
    let begin_key = format!("-----BEGIN {} KEY-----", "PRIVATE");

    // The tail begins inside a block and the block has not ended.
    let no_end = format!("FragmentOfTheCutLine\n{body}\n{more}\n");
    let (text, withheld) = scrub_tail(no_end.as_bytes(), &[]);
    assert_eq!(text, "[line withheld]\n".repeat(3));
    assert_eq!(withheld, 3);

    // The same, with ordinary lines after the block's last written line:
    // only the body-shaped lines go.
    let then_logs = format!("cut\n{body}\n{{\"phase\":\"active\"}}\ne1-access code=101\n");
    let (text, withheld) = scrub_tail(then_logs.as_bytes(), &[]);
    assert_eq!(
        text,
        "[line withheld]\n[line withheld]\n{\"phase\":\"active\"}\ne1-access code=101\n"
    );
    assert_eq!(withheld, 2);

    // A block that begins in the tail and has not ended: the rest is withheld.
    let open_block = format!("cut\nkept\n{begin_key}\n{body}\n{more}\n");
    let (text, withheld) = scrub_tail(open_block.as_bytes(), &[]);
    assert_eq!(
        text,
        format!("[line withheld]\nkept\n{}", "[line withheld]\n".repeat(3))
    );
    assert_eq!(withheld, 4);
    assert!(!text.contains("KeyMaterial") && !text.contains("PRIVATE"));

    // After the first marker a base64-shaped line is an ordinary line again.
    let after_block = format!("cut\n{more}\n-----END {} KEY-----\n{body}\n", "PRIVATE");
    let (text, withheld) = scrub_tail(after_block.as_bytes(), &[]);
    assert_eq!(text, format!("{}{body}\n", "[line withheld]\n".repeat(3)));
    assert_eq!(withheld, 3);

    // The tail ends where the process had got to: an unfinished line goes.
    // A token cut before its third part names nothing the scrub looks for.
    let bearer = ["authorization: ", "Bea"].concat();
    let jwt_start = ["eyJhbGciOiJFZERTQSJ9", "eyJzdWIi"].join(".");
    let (text, withheld) = scrub_tail(format!("cut\nkept\n{jwt_start}").as_bytes(), &[]);
    assert_eq!(text, "[line withheld]\nkept\n[line withheld]\n");
    assert_eq!(withheld, 2);

    // A whole stream within the bound, from a process still running.
    for unfinished in [bearer.as_str(), jwt_start.as_str(), begin_key.as_str()] {
        let live = format!("kept\n{unfinished}");
        for cut in [Cut::Neither, Cut::End] {
            let (text, withheld) = scrub_stream(live.as_bytes(), &[], cut);
            assert_eq!(text, "kept\n[line withheld]\n", "{cut:?}");
            assert_eq!(withheld, 1);
        }
        // The defect: the plain scrub keeps a token cut before its third part.
        if unfinished == jwt_start {
            assert!(scrub(live.as_bytes(), &[]).0.contains(unfinished));
        }
    }
    assert_eq!(
        scrub_head(b"kept\nwhole\n", &[]),
        ("kept\nwhole\n".to_owned(), 0)
    );
}

fn tail(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let start = text.len().saturating_sub(4000);
    text.get(start..).unwrap_or_default().to_owned()
}
