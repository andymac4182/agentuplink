//! Compressed HTTP bodies (`http-body-zstd-v2`) from a consumer to an HTTP
//! origin and back: real relays over Redis and HTTP/3, the real exit with its
//! configured HTTP proxy, and a real origin server.
//!
//! relay-a owns every device. A call goes to it directly or through relay-b
//! or relay-c. Each device reaches relay-a through a [`DeviceTap`], which
//! reads the records on the wire and can damage or cut one.
//!
//! An older relay or exit neither offers nor selects the feature, which is
//! what a peer with its switch off does, so the switch stands in for it here.
//! Set `TUNNEL_TEST_OLD_EXIT_BIN` to an older `tunnel-exit-node` to run that
//! binary as the old exit instead.
//!
//! The relays and exits of one phase share this process, and so do the
//! process-wide counts of [`tunnel_http_bridge::body_zstd_totals`]. The tap
//! gives each direction on its own. Each call checks both.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Response;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use tunnel_catalog::{Catalog as _, GrantSpec, PermissionSet, ServiceSpec};
use tunnel_core::RotationConfig;
use tunnel_exit_node::{
    ConnectOptions, ConnectionHandle, HttpProxyConfig, LocalExport, LocalExportKind,
};
use tunnel_http_bridge::{BodyZstdTotals, body_zstd_totals};
use tunnel_http_forward::proxy::{EXIT_NODE_ID, PROFILE_ID, SERVICE_ID};
use tunnel_relay::http_forward_diagnostics::HttpRecordPosition;
use tunnel_relay::{HttpForwardServeConfig, HttpRelayHoldPoint, HttpWindow, ServeConfig};
use uuid::Uuid;

use super::append_log::AppendLog;
use super::device_tap::{CutAt, DeviceTap, DirectionView, Fault, Relays, StreamView, Way};
use super::http_forward_real_path::{ConsumerStream, connect_consumer, request};
use super::{
    CLEANUP_TIMEOUT, ProductionCluster, RunningHarness, STARTUP_TIMEOUT,
    finish_scenario_with_cleanup, push_cleanup_error,
};
use crate::acceptance::helpers::{DeviceProfile, toml_string, write_device_profile};
use crate::http_relay_hold::HttpRelayHold;
use crate::oidc::OidcTokenOptions;
use crate::process::{ManagedProcess, ProcessSpec};
use crate::{DeviceFixture, Harness, HarnessError, HarnessOptions, Result};

const OWNER: &str = "relay-a";
const INGRESS: &str = "relay-b";
/// Has its switch off in the main phase.
const OLD_INGRESS: &str = "relay-c";
const OLD_EXIT_BIN: &str = "TUNNEL_TEST_OLD_EXIT_BIN";

const PHASE_TIMEOUT: Duration = Duration::from_secs(180);
const WAIT: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(20);
/// Rotates often. The record budget is 10 seconds, so a record held from just
/// after one rotation outlives the next freeze.
const FAST_ROTATION: RotationConfig = RotationConfig {
    interval_seconds: 6,
    handshake_timeout_seconds: 2,
    overlap_seconds: 5,
};
/// Tries for a reserved opening, whose offer lasts only seconds.
const TRIES: usize = 5;

const UPLOAD: usize = 200_000;
/// Fits the opening flight of a reserved POST.
const FIXED_POST: usize = 60_000;
const REPLY: usize = 300_000;
/// Compresses to more than every buffer between the exit and the consumer.
/// Linux takes 6 MiB of it into its sockets.
const LONG_REPLY: usize = 12 * 1024 * 1024;

fn failed(what: impl Into<String>) -> HarnessError {
    HarnessError::Process(format!("http body compression: {}", what.into()))
}

fn ensure(holds: bool, what: impl FnOnce() -> String) -> Result<()> {
    if holds { Ok(()) } else { Err(failed(what())) }
}

/// Run every phase, each on a fresh cluster.
///
/// # Errors
/// The first failed setup, check or cleanup.
pub async fn verify() -> Result<()> {
    for phase in [
        Phase::Main,
        Phase::OldOwner,
        Phase::ForwardedSocket,
        Phase::Rotation,
    ] {
        let started = Instant::now();
        run_phase(phase).await?;
        eprintln!(
            "http body compression: {phase:?} phase passed in {} ms",
            started.elapsed().as_millis()
        );
    }
    println!(
        "HTTP body compression passed: local=true forwarded=true both_directions=true old_ingress=true old_owner=true old_exit={} record_refuses=true incompressible=true reserved_post=true corrupt=true cut_carrier=true forwarded_socket=true rotation=true",
        if std::env::var_os(OLD_EXIT_BIN).is_some() {
            "binary"
        } else {
            "switched_off"
        }
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    /// The owner and relay-b compress; relay-c and one exit do not.
    Main,
    /// Only the relays in front of the owner have their switch on.
    OldOwner,
    /// Everything on, with the exit's data socket on relay-b, which forwards
    /// it to the owner.
    ForwardedSocket,
    /// Everything on, with a rotation every few seconds.
    Rotation,
}

impl Phase {
    fn tune(self) -> fn(&str, &mut ServeConfig) {
        match self {
            Self::Main => |node, config| {
                config.http_body_zstd = node != OLD_INGRESS;
                // Reserved POSTs need the small-256 profile.
                config.http_open_reservations = true;
                config.http_open_profile = tunnel_relay::HttpOpenProfile::Small256;
                config.http_window_kib = HttpWindow::MiB1;
                config.http_window_large_pool = true;
                config.max_queue_bytes = HttpWindow::RELAY_QUEUE_BYTES;
                config.max_queue_messages = 512;
                config.max_streams_per_device = 256;
                config.max_pending_operations = 512;
                config.max_pending_operations_per_owner = 256;
            },
            Self::OldOwner => |node, config| config.http_body_zstd = node != OWNER,
            Self::ForwardedSocket | Self::Rotation => |_, config| config.http_body_zstd = true,
        }
    }
}

async fn run_phase(phase: Phase) -> Result<()> {
    let mut options = HarnessOptions::from_env()?;
    if phase == Phase::Rotation {
        options = options.rotation(FAST_ROTATION);
    }
    let mut harness = timeout(STARTUP_TIMEOUT, Harness::start(options))
        .await
        .map_err(|_| HarnessError::Timeout("body compression harness startup".into()))??;
    let hold = HttpRelayHold::default();
    let exports = HttpForwardServeConfig {
        profiles: vec![PROFILE_ID.to_owned()],
        request_body_bytes: None,
        response_body_bytes: None,
        deadline_seconds: Some(60),
        public_url: None,
        mounts: Vec::new(),
    }
    .exports();
    let exports = match exports {
        Ok(exports) => exports.with_fixture_interposer(Arc::new(hold.clone())),
        Err(error) => {
            let _ = harness.shutdown().await;
            return Err(HarnessError::InvalidInput(error.to_string()));
        }
    };
    harness.http_forward = Some(exports);
    harness.tune_relay = Some(phase.tune());
    let mut cluster = match ProductionCluster::start(&mut harness).await {
        Ok(cluster) => cluster,
        Err(error) => {
            let _ = harness.shutdown().await;
            return Err(error);
        }
    };
    let scenario = async {
        for body in [json(1, UPLOAD), Reply::Json(REPLY).body()] {
            crate::c11_capture::record_payload_sentinel(&body)?;
        }
        cluster.start_membership_resigning().await?;
        let mut bench = Bench::start(&cluster, &harness, phase, hold).await?;
        let result = match timeout(PHASE_TIMEOUT, bench.run(phase)).await {
            Ok(result) => result,
            Err(_) => Err(HarnessError::Timeout(format!(
                "the {phase:?} phase exceeded its bounded deadline"
            ))),
        };
        let position = bench.position().await;
        if result.is_err() {
            eprintln!("{position}");
        }
        crate::c11_capture::record_snapshot("http-body-zstd", position.as_bytes())?;
        finish_scenario_with_cleanup(result, bench.shutdown().await)
    }
    .await;
    let mut cleanup = Vec::new();
    push_cleanup_error(&mut cleanup, "relay cleanup", cluster.shutdown().await);
    push_cleanup_error(&mut cleanup, "catalog cleanup", harness.shutdown().await);
    finish_scenario_with_cleanup(scenario, cleanup)
}

/// Text-like JSON that differs in every piece and compresses about five to one.
fn json(seed: u64, len: usize) -> Vec<u8> {
    const WORDS: [&str; 16] = [
        "tunnel", "relay", "owner", "stream", "window", "record", "answer", "please", "summary",
        "because", "should", "model", "context", "request", "between", "little",
    ];
    let mut state = seed | 1;
    let mut out = Vec::with_capacity(len + 64);
    while out.len() < len {
        state = next_random(state);
        let word = WORDS[(state >> 60) as usize];
        out.extend_from_slice(
            format!("{{\"id\":\"{:08x}\",\"text\":\"{word}\"}},", state as u32).as_bytes(),
        );
    }
    out.truncate(len);
    out
}

/// Bytes that no compressor can shrink.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state = next_random(state);
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// SplitMix64 over a Weyl sequence; the state is also the output.
fn next_random(state: u64) -> u64 {
    let mut mixed = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    mixed ^ (mixed >> 31)
}

/// What the origin answers, named in the request's query.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Reply {
    Json(usize),
    /// Noise, labelled as an image.
    Image(usize),
    /// Noise that only trying shows to be incompressible.
    Noise(usize),
}

impl Reply {
    fn query(self) -> String {
        let (kind, len) = match self {
            Self::Json(len) => ("json", len),
            Self::Image(len) => ("image", len),
            Self::Noise(len) => ("noise", len),
        };
        format!("kind={kind}&bytes={len}")
    }

    fn parse(query: &str) -> Option<Self> {
        let (kind, len) = query.strip_prefix("kind=")?.split_once("&bytes=")?;
        let len = len.parse().ok().filter(|len| *len <= LONG_REPLY)?;
        match kind {
            "json" => Some(Self::Json(len)),
            "image" => Some(Self::Image(len)),
            "noise" => Some(Self::Noise(len)),
            _ => None,
        }
    }

    const fn content_type(self) -> &'static str {
        match self {
            Self::Json(_) => "application/json",
            Self::Image(_) => "image/png",
            Self::Noise(_) => "application/octet-stream",
        }
    }

    fn body(self) -> Vec<u8> {
        match self {
            Self::Json(len) => json(len as u64, len),
            Self::Image(len) | Self::Noise(len) => noise(len as u64, len),
        }
    }
}

/// A request body the origin has finished with.
struct Receipt {
    call: u64,
    /// `None` when the body broke off instead of ending.
    body: Option<Vec<u8>>,
}

#[derive(Default)]
struct OriginLog {
    /// The call number of every request head, on arrival.
    heads: AppendLog<u64>,
    receipts: AppendLog<Receipt>,
}

/// A plain HTTP/1.1 server on loopback.
struct Origin {
    address: std::net::SocketAddr,
    log: Arc<OriginLog>,
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl Origin {
    async fn start() -> Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(HarnessError::Io)?;
        let address = listener.local_addr().map_err(HarnessError::Io)?;
        let log = Arc::new(OriginLog::default());
        let cancel = CancellationToken::new();
        let task = tokio::spawn(serve_origin(listener, Arc::clone(&log), cancel.clone()));
        Ok(Self {
            address,
            log,
            cancel,
            task,
        })
    }

    fn heads(&self, call: u64) -> usize {
        self.log.heads.iter().filter(|head| **head == call).count()
    }

    fn receipt(&self, call: u64) -> Option<&Receipt> {
        self.log
            .receipts
            .iter()
            .find(|receipt| receipt.call == call)
    }

    async fn shutdown(self) -> Result<()> {
        self.cancel.cancel();
        timeout(CLEANUP_TIMEOUT, self.task)
            .await
            .map_err(|_| HarnessError::Timeout("the origin did not stop".into()))?
            .map_err(|error| failed(format!("origin task: {error}")))
    }
}

async fn serve_origin(listener: TcpListener, log: Arc<OriginLog>, cancel: CancellationToken) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { break };
                let log = Arc::clone(&log);
                connections.spawn(async move {
                    let service = hyper::service::service_fn(move |request| {
                        answer(Arc::clone(&log), request)
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                        .await;
                });
            }
        }
    }
    connections.shutdown().await;
}

async fn answer(
    log: Arc<OriginLog>,
    request: http::Request<Incoming>,
) -> std::result::Result<Response<Full<Bytes>>, &'static str> {
    let call = request.uri().path().strip_prefix('/');
    let call = call.and_then(|call| call.parse().ok()).ok_or("path")?;
    let reply = Reply::parse(request.uri().query().unwrap_or_default()).ok_or("query")?;
    log.heads.push(call);
    let body = request.into_body().collect().await;
    let body = body.ok().map(|body| body.to_bytes().to_vec());
    let clean = body.is_some();
    log.receipts.push(Receipt { call, body });
    if !clean {
        return Err("the request body broke off");
    }
    Response::builder()
        .header("content-type", reply.content_type())
        .body(Full::new(Bytes::from(reply.body())))
        .map_err(|_| "response")
}

enum Runner {
    Library(Box<ConnectionHandle>),
    Process(Box<ManagedProcess>),
}

/// One connected device behind its tap.
struct Exit {
    device: DeviceFixture,
    tap: DeviceTap,
    runner: Runner,
    /// The exit reads its certificate files again for every connection.
    _files: (DeviceProfile, tempfile::TempDir),
}

/// One consumer request.
#[derive(Clone, Copy, Debug)]
struct Call<'a> {
    node: &'a str,
    exit: &'a Exit,
    service: Uuid,
    reply: Reply,
}

/// What the consumer got: no status when the connection closed first, and no
/// body when it broke off.
#[derive(Debug)]
struct Answer {
    status: Option<u16>,
    body: Option<Vec<u8>>,
}

struct Finished {
    call: u64,
    answer: Answer,
    stream: StreamView,
}

/// What one direction of a call must look like on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Wire {
    Compressed,
    Plain,
}

struct Bench<'a> {
    cluster: &'a ProductionCluster,
    ca: Vec<u8>,
    token: String,
    origin: Origin,
    hold: HttpRelayHold,
    exit: Exit,
    /// Does not offer the feature. Only in the main phase.
    old_exit: Option<Exit>,
    /// `http-proxy-v1` services: the catalog record of `opted` says nothing
    /// about compression, `plain` refuses it and `asked` asks for it. `old`
    /// asks for it on the old exit.
    opted: Uuid,
    asked: Uuid,
    plain: Uuid,
    old: Uuid,
    calls: AtomicU64,
}

impl<'a> Bench<'a> {
    async fn start(
        cluster: &'a ProductionCluster,
        harness: &RunningHarness,
        phase: Phase,
        hold: HttpRelayHold,
    ) -> Result<Self> {
        let [first, second, ..] = harness.topology.devices_a.as_slice() else {
            return Err(failed("the fixture needs two tenant-A devices"));
        };
        let opted = add_service(harness, first, None).await?;
        let asked = add_service(harness, first, Some(true)).await?;
        let plain = add_service(harness, first, Some(false)).await?;
        let old = add_service(harness, second, Some(true)).await?;
        let origin = Origin::start().await?;
        // The exit crate does not export this type, so read it as a
        // configuration file would.
        let small_256 = serde_json::from_value("small-256".into())
            .map_err(|error| failed(format!("the small-256 profile: {error}")))?;
        let data = if phase == Phase::ForwardedSocket {
            INGRESS
        } else {
            OWNER
        };
        let exit = Exit::start(
            cluster,
            harness,
            first,
            data,
            &[opted, asked, plain],
            &origin,
            |limits| {
                if phase == Phase::Main {
                    limits.http_open_profile = small_256;
                    limits.http_window_kib = HttpWindow::MiB1;
                    limits.http_window_large_pool = true;
                    limits.max_queue_bytes = HttpWindow::EXIT_QUEUE_BYTES;
                    limits.max_queue_frames = 512;
                    limits.max_streams = 256;
                }
            },
        )
        .await?;
        let old_exit = if phase == Phase::Main {
            Some(match std::env::var_os(OLD_EXIT_BIN) {
                Some(binary) => {
                    Exit::start_binary(cluster, harness, second, old, &origin, binary.into())
                        .await?
                }
                None => {
                    Exit::start(cluster, harness, second, OWNER, &[old], &origin, |limits| {
                        limits.http_body_zstd = false;
                    })
                    .await?
                }
            })
        } else {
            None
        };
        let bench = Self {
            cluster,
            ca: harness.pki.server_ca.certificate_der.clone(),
            token: harness.oidc.issue_with(
                &harness.topology.consumers_a[0].name,
                OidcTokenOptions {
                    expires_in: PHASE_TIMEOUT + Duration::from_secs(60),
                    scope: Some("echo:invoke http:invoke".to_owned()),
                    ..OidcTokenOptions::default()
                },
            )?,
            origin,
            hold,
            exit,
            old_exit,
            opted,
            asked,
            plain,
            old,
            calls: AtomicU64::new(0),
        };
        bench.wait_routes().await?;
        Ok(bench)
    }

    async fn shutdown(self) -> Vec<String> {
        let mut errors = Vec::new();
        for exit in [Some(self.exit), self.old_exit].into_iter().flatten() {
            push_cleanup_error(&mut errors, "exit cleanup", exit.shutdown().await);
        }
        push_cleanup_error(&mut errors, "origin cleanup", self.origin.shutdown().await);
        errors
    }

    /// Where the phase stands: identifiers, phases and counts only.
    async fn position(&self) -> String {
        let exit = self.exit.library().map(|exit| exit.status_snapshot());
        let exit = exit.map_or_else(
            |_| "not in this process".to_owned(),
            |status| {
                format!(
                    "phase {}, generation {:?}, candidate {:?}, {} streams, recovery {:?}, {:?}",
                    status.phase,
                    status.active_generation,
                    status.candidate_generation,
                    status.streams,
                    status.recovery_attempt,
                    status.http_body_zstd,
                )
            },
        );
        let tap = self.exit.tap.view().await.map_or_else(
            |error| error.to_string(),
            |view| {
                format!(
                    "{} data connections, {} faults used, last stream {:?}",
                    view.data_connections,
                    view.faults_used,
                    view.streams.last(),
                )
            },
        );
        format!("http body compression: exit: {exit}; wire: {tap}")
    }

    /// Wait until every device answers through every relay.
    async fn wait_routes(&self) -> Result<()> {
        let deadline = Instant::now() + WAIT;
        let targets = [
            (Some(&self.exit), self.opted),
            (self.old_exit.as_ref(), self.old),
        ];
        for node in [OWNER, INGRESS, OLD_INGRESS] {
            for (exit, service) in targets {
                let Some(exit) = exit else { continue };
                let call = Call {
                    node,
                    exit,
                    service,
                    reply: Reply::Json(16),
                };
                loop {
                    let (_, answer) = self.send(call, &[], once(Vec::new())).await?;
                    let answer = finish(answer).await?;
                    if answer.status == Some(200) {
                        break;
                    }
                    ensure(Instant::now() < deadline, || {
                        format!("no route through {node}: {}", describe(&answer))
                    })?;
                    sleep(POLL * 5).await;
                }
            }
        }
        Ok(())
    }

    async fn run(&mut self, phase: Phase) -> Result<()> {
        match phase {
            Phase::Main => {
                self.both_directions().await?;
                self.nothing_to_gain().await?;
                self.peers_without_it().await?;
                self.reserved_posts().await?;
                self.corrupt_records().await?;
                self.cut_carriers().await?;
                self.exit_status().await
            }
            Phase::OldOwner => self.old_owner().await,
            Phase::ForwardedSocket => {
                self.both_directions().await?;
                self.cut_carriers().await
            }
            Phase::Rotation => self.rotations().await,
        }
    }

    const fn to(&self, node: &'a str, reply: Reply) -> Call<'_> {
        Call {
            node,
            exit: &self.exit,
            service: self.opted,
            reply,
        }
    }

    /// Start one request and return its number and its pending answer.
    async fn send(
        &self,
        call: Call<'_>,
        headers: &[(&str, &str)],
        body: StreamBody<ConsumerStream>,
    ) -> Result<(u64, JoinHandle<Answer>)> {
        let number = self.calls.fetch_add(1, Ordering::Relaxed);
        let address = self.cluster.relay(call.node)?.consumer_addr()?;
        let (mut sender, connection) = connect_consumer(address, &self.ca).await?;
        let device = call.exit.device.id.to_string();
        let service = call.service.to_string();
        let mut all = vec![
            (EXIT_NODE_ID, device.as_str()),
            (SERVICE_ID, service.as_str()),
            ("content-type", "application/json"),
        ];
        all.extend_from_slice(headers);
        let uri = format!("/{number}?{}", call.reply.query());
        let request = request("POST", &uri, Some(&self.token), &all, body)?;
        let answer = tokio::spawn(async move {
            let answer = match sender.send_request(request).await {
                Ok(response) => Answer {
                    status: Some(response.status().as_u16()),
                    body: response
                        .into_body()
                        .collect()
                        .await
                        .ok()
                        .map(|body| body.to_bytes().to_vec()),
                },
                Err(_) => Answer {
                    status: None,
                    body: None,
                },
            };
            connection.abort();
            answer
        });
        Ok((number, answer))
    }

    /// The newest stream of the call's service on the exit's connections.
    async fn stream(&self, call: Call<'_>) -> Result<StreamView> {
        let service = call.service.to_string();
        call.exit
            .tap
            .view()
            .await?
            .streams
            .into_iter()
            .rfind(|stream| stream.service_id == service)
            .ok_or_else(|| failed("the tap saw no stream of the service"))
    }

    /// Send a whole body and wait for the answer. `fixed` declares its length.
    async fn finish_call(&self, call: Call<'_>, body: Vec<u8>, fixed: bool) -> Result<Finished> {
        let length = body.len().to_string();
        let headers = [("content-length", length.as_str())];
        let headers = if fixed { &headers[..] } else { &[] };
        let (number, answer) = self.send(call, headers, once(body)).await?;
        Ok(Finished {
            call: number,
            answer: finish(answer).await?,
            stream: self.stream(call).await?,
        })
    }

    /// The origin got exactly `sent`, once, and the consumer got the reply.
    fn delivered(&self, label: &str, sent: &[u8], reply: Reply, done: &Finished) -> Result<()> {
        ensure(done.answer.status == Some(200), || {
            format!("{label}: {}", describe(&done.answer))
        })?;
        ensure(
            done.answer.body.as_deref() == Some(&reply.body()[..]),
            || format!("{label}: the reply body changed on the way"),
        )?;
        ensure(self.origin.heads(done.call) == 1, || {
            format!(
                "{label}: the origin got {} requests, not one",
                self.origin.heads(done.call)
            )
        })?;
        let receipt = self.origin.receipt(done.call);
        ensure(
            receipt.is_some_and(|receipt| receipt.body.as_deref() == Some(sent)),
            || format!("{label}: the request body changed on the way"),
        )
    }

    /// One call end to end, with its wire form and the process counts.
    async fn check(
        &self,
        label: &str,
        call: Call<'_>,
        sent: Vec<u8>,
        fixed: bool,
        [request, response]: [Wire; 2],
        marked: bool,
    ) -> Result<StreamView> {
        let before = body_zstd_totals();
        let done = self.finish_call(call, sent.clone(), fixed).await?;
        self.delivered(label, &sent, call.reply, &done)?;
        let stream = done.stream;
        let marker = marked.then_some(tunnel_protocol::HTTP_BODY_ZSTD_V1);
        ensure(stream.marker.as_deref() == marker, || {
            format!("{label}: the OPEN marker is {:?}", stream.marker)
        })?;
        on_wire(
            &format!("{label} request"),
            &stream.request,
            sent.len(),
            request,
        )?;
        let reply = call.reply.body().len();
        on_wire(
            &format!("{label} response"),
            &stream.response,
            reply,
            response,
        )?;
        counted(label, &before, &stream)?;
        eprintln!(
            "http body compression: {label}: request {}, response {}",
            sizes(&stream.request),
            sizes(&stream.response),
        );
        Ok(stream)
    }

    async fn both_directions(&self) -> Result<()> {
        use Wire::{Compressed, Plain};
        for (label, node) in [("local", OWNER), ("forwarded", INGRESS)] {
            let call = self.to(node, Reply::Json(REPLY));
            let both = [Compressed; 2];
            self.check(label, call, json(1, UPLOAD), false, both, true)
                .await?;
            // One direction at a time, so neither count can cover for the
            // other.
            let up = self.to(node, Reply::Json(16));
            let label_up = format!("{label} upload");
            self.check(
                &label_up,
                up,
                json(2, UPLOAD),
                false,
                [Compressed, Plain],
                true,
            )
            .await?;
            let label_down = format!("{label} download");
            self.check(
                &label_down,
                call,
                json(3, 16),
                false,
                [Plain, Compressed],
                true,
            )
            .await?;
        }
        Ok(())
    }

    /// Content that is compressed already goes plain in both directions.
    async fn nothing_to_gain(&self) -> Result<()> {
        for node in [OWNER, INGRESS] {
            for (kind, reply) in [
                ("image", Reply::Image(REPLY)),
                ("noise", Reply::Noise(REPLY)),
            ] {
                let label = format!("{kind} through {node}");
                let misses = body_zstd_totals().misses();
                let call = self.to(node, reply);
                self.check(&label, call, noise(5, 16), false, [Wire::Plain; 2], true)
                    .await?;
                // An image is not even tried.
                let tried = body_zstd_totals().misses() > misses;
                ensure(tried == (kind == "noise"), || {
                    format!("{label}: tried to compress is {tried}")
                })?;
            }
            let label = format!("noise upload through {node}");
            let call = self.to(node, Reply::Json(16));
            self.check(
                &label,
                call,
                noise(6, UPLOAD),
                false,
                [Wire::Plain; 2],
                true,
            )
            .await?;
        }
        Ok(())
    }

    /// Everything still works when one side lacks the feature.
    async fn peers_without_it(&self) -> Result<()> {
        let old_exit = self
            .old_exit
            .as_ref()
            .ok_or_else(|| failed("the old exit is missing"))?;
        let reply = Reply::Json(REPLY);
        let base = self.to(OWNER, reply);
        let asked = Call {
            service: self.asked,
            ..base
        };
        self.check(
            "asked for in the record",
            asked,
            json(7, UPLOAD),
            false,
            [Wire::Compressed; 2],
            true,
        )
        .await?;
        for (label, call) in [
            ("old ingress, new owner", self.to(OLD_INGRESS, reply)),
            (
                "record refuses, local",
                Call {
                    service: self.plain,
                    ..base
                },
            ),
            (
                "record refuses, forwarded",
                Call {
                    service: self.plain,
                    ..self.to(INGRESS, reply)
                },
            ),
            (
                "new relay, old exit, local",
                Call {
                    exit: old_exit,
                    service: self.old,
                    ..base
                },
            ),
            (
                "new relays, old exit, forwarded",
                Call {
                    exit: old_exit,
                    service: self.old,
                    ..self.to(INGRESS, reply)
                },
            ),
        ] {
            self.check(label, call, json(7, UPLOAD), false, [Wire::Plain; 2], false)
                .await?;
        }
        Ok(())
    }

    async fn old_owner(&self) -> Result<()> {
        for (label, node) in [
            ("old relay, new exit", OWNER),
            ("new ingress, old owner", INGRESS),
        ] {
            let call = self.to(node, Reply::Json(REPLY));
            self.check(label, call, json(8, UPLOAD), false, [Wire::Plain; 2], false)
                .await?;
        }
        let status = self.exit.library()?.status_snapshot().http_body_zstd;
        ensure(status.offered && !status.selected, || {
            format!("the old owner's session status is {status:?}")
        })
    }

    /// A POST whose body travels with its OPEN. The marker is part of what
    /// both sides sign off in the opening nonce, so a mismatch would refuse
    /// the call.
    async fn reserved_posts(&self) -> Result<()> {
        for (label, len) in [("reserved POST", FIXED_POST), ("reserved upload", UPLOAD)] {
            let call = self.to(OWNER, Reply::Json(REPLY));
            let mut reserved = false;
            // An earlier reply makes the offer that a later call uses.
            for _ in 0..TRIES {
                let sent = json(9, len);
                let stream = self
                    .check(label, call, sent, true, [Wire::Compressed; 2], true)
                    .await?;
                reserved = stream.reserved;
                if reserved {
                    break;
                }
            }
            ensure(reserved, || format!("{label}: no call used an offer"))?;
        }
        Ok(())
    }

    /// The consumer must learn of a bad record, and never be told that a
    /// request which reached the origin did not.
    async fn corrupt_records(&self) -> Result<()> {
        for node in [OWNER, INGRESS] {
            let label = format!("corrupt response through {node}");
            let before = body_zstd_totals().corrupt_failures;
            let used = self.faults_used().await?;
            self.exit.tap.arm(Fault::Corrupt(Way::ToRelay)).await?;
            let call = self.to(node, Reply::Json(REPLY));
            let done = self.finish_call(call, json(10, 16), false).await?;
            self.refused(
                &label,
                before,
                used,
                &done.answer,
                &["dispatched", "unknown"],
            )
            .await?;
            ensure(self.origin.heads(done.call) == 1, || {
                format!("{label}: the origin got the request again")
            })?;

            // The record goes bad only once the origin has the request.
            let label = format!("corrupt request through {node}");
            let before = body_zstd_totals().corrupt_failures;
            let (pieces, body) = piecewise();
            let (number, answer) = self.send(call, &[], body).await?;
            let sent = json(11, UPLOAD);
            let (first, rest) = sent.split_at(UPLOAD / 2);
            push(&pieces, first).await?;
            self.until(&label, || self.origin.heads(number) == 1)
                .await?;
            // Let the first piece arrive, so that the fault hits the second.
            sleep(Duration::from_millis(200)).await;
            self.exit.tap.arm(Fault::Corrupt(Way::ToExit)).await?;
            push(&pieces, rest).await?;
            drop(pieces);
            let answer = finish(answer).await?;
            self.refused(
                &label,
                before,
                used + 1,
                &answer,
                &["dispatched", "unknown"],
            )
            .await?;
            self.until(&label, || self.origin.receipt(number).is_some())
                .await?;
            ensure(
                self.origin
                    .receipt(number)
                    .is_some_and(|receipt| receipt.body.is_none())
                    && self.origin.heads(number) == 1,
                || format!("{label}: the origin saw a complete request"),
            )?;
        }
        self.corrupt_reserved_post().await
    }

    /// A reserved POST is collected and checked before the origin is called.
    async fn corrupt_reserved_post(&self) -> Result<()> {
        let label = "corrupt reserved POST";
        let call = self.to(OWNER, Reply::Json(16));
        for _ in 0..TRIES {
            self.finish_call(call, json(12, FIXED_POST), true).await?;
            let before = body_zstd_totals().corrupt_failures;
            let used = self.faults_used().await?;
            self.exit.tap.arm(Fault::Corrupt(Way::ToExit)).await?;
            let done = self.finish_call(call, json(13, FIXED_POST), true).await?;
            let states = ["not_dispatched", "dispatched", "unknown"];
            self.refused(label, before, used, &done.answer, &states)
                .await?;
            if done.stream.reserved {
                return ensure(self.origin.heads(done.call) == 0, || {
                    format!("{label}: the origin was called")
                });
            }
        }
        Err(failed(format!("{label}: no call used an offer")))
    }

    async fn faults_used(&self) -> Result<u64> {
        Ok(self.exit.tap.view().await?.faults_used)
    }

    /// The armed fault hit one record, the receiver counted it as corrupt,
    /// and the consumer got an error with one of `states`, or a broken body.
    async fn refused(
        &self,
        label: &str,
        corrupt_before: u64,
        used_before: u64,
        answer: &Answer,
        states: &[&str],
    ) -> Result<()> {
        eprintln!("http body compression: {label}: {}", describe(answer));
        let used = self.faults_used().await? - used_before;
        let corrupt = body_zstd_totals().corrupt_failures - corrupt_before;
        ensure((used, corrupt) == (1, 1), || {
            format!("{label}: {used} records damaged, {corrupt} counted")
        })?;
        let explained = match (answer.status, &answer.body) {
            (None, _) | (Some(200), None) => true,
            (Some(502), Some(body)) => {
                let body: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
                let execution = body["error"]["execution"].as_str().unwrap_or_default();
                match body["error"]["code"].as_str() {
                    Some("HTTP_BAD_RECORD") => states.contains(&execution),
                    // The exit's RESET can arrive before its reason, while
                    // the relay is still sending the body. Any stream has
                    // this race, and the relay then claims nothing.
                    Some("HTTP_STREAM_INTERRUPTED") => execution == "unknown",
                    _ => false,
                }
            }
            _ => false,
        };
        ensure(explained, || {
            format!("{label}: unexpected answer: {}", describe(answer))
        })
    }

    /// Lose the data connection inside a compressed record, in each direction
    /// and at each point. The rest of the call uses a new connection, and what
    /// is sent again is the same bytes.
    async fn cut_carriers(&self) -> Result<()> {
        for way in [Way::ToExit, Way::ToRelay] {
            for at in [CutAt::RecordHeader, CutAt::RecordPayload] {
                let label = format!("{way:?} cut in {at:?}");
                let before = self.exit.tap.view().await?;
                self.exit.tap.arm(Fault::Cut(way, at)).await?;
                let call = self.to(INGRESS, Reply::Json(REPLY));
                let sent = json(14, UPLOAD);
                let done = self.finish_call(call, sent.clone(), false).await?;
                self.delivered(&label, &sent, call.reply, &done)?;
                let direction = match way {
                    Way::ToExit => &done.stream.request,
                    Way::ToRelay => &done.stream.response,
                };
                on_wire(&label, &done.stream.request, sent.len(), Wire::Compressed)?;
                on_wire(&label, &done.stream.response, REPLY, Wire::Compressed)?;
                self.replayed(&label, &done.stream, direction)?;
                self.reconnected(&label, before.data_connections).await?;
            }
        }
        // The exit already holds part of the record when the connection goes.
        for point in [
            HttpRelayHoldPoint::InsideBodyHeader { bytes: 3 },
            HttpRelayHoldPoint::InsideBodyPayload,
        ] {
            let label = format!("connection lost with half a record delivered at {point:?}");
            let before = self.exit.tap.view().await?;
            self.held_upload(&label, point, async |_| {
                let closed = self.exit.tap.close_data().await?;
                ensure(closed == 1, || {
                    format!("{label}: closed {closed} data connections")
                })?;
                self.reconnected(&label, before.data_connections).await
            })
            .await?;
        }
        Ok(())
    }

    fn replayed(&self, label: &str, stream: &StreamView, cut: &DirectionView) -> Result<()> {
        eprintln!(
            "http body compression: {label}: {} frames sent again",
            cut.replays
        );
        ensure(cut.replays > 0, || {
            format!("{label}: nothing was sent again")
        })?;
        unchanged(label, stream)
    }

    /// Wait for one more data connection, settled.
    async fn reconnected(&self, label: &str, before: u64) -> Result<()> {
        let exit = self.exit.library()?;
        let deadline = Instant::now() + WAIT;
        loop {
            let status = exit.status_snapshot();
            if self.exit.tap.view().await?.data_connections > before
                && status.phase == "active"
                && status.candidate_generation.is_none()
            {
                return Ok(());
            }
            ensure(Instant::now() < deadline, || {
                format!("{label}: no new data connection, phase {}", status.phase)
            })?;
            sleep(POLL).await;
        }
    }

    /// Upload through relay-b, stopping the owner inside a compressed record
    /// while `meanwhile` runs. It gets the stream's ID.
    async fn held_upload(
        &self,
        label: &str,
        point: HttpRelayHoldPoint,
        meanwhile: impl AsyncFnOnce(u64) -> Result<()>,
    ) -> Result<()> {
        ensure(self.hold.arm(point), || format!("{label}: hold not idle"))?;
        let call = self.to(INGRESS, Reply::Json(REPLY));
        let sent = json(15, UPLOAD);
        let (number, answer) = self.send(call, &[], once(sent.clone())).await?;
        let held = async {
            timeout(WAIT, self.hold.reached())
                .await
                .map_err(|_| failed(format!("{label}: the hold was not reached")))?;
            meanwhile(self.stream(call).await?.stream_id).await
        }
        .await;
        self.hold.release();
        held?;
        let done = Finished {
            call: number,
            answer: finish(answer).await?,
            stream: self.stream(call).await?,
        };
        self.delivered(label, &sent, call.reply, &done)?;
        on_wire(label, &done.stream.request, sent.len(), Wire::Compressed)?;
        on_wire(label, &done.stream.response, REPLY, Wire::Compressed)?;
        unchanged(label, &done.stream)
    }

    /// Rotations completed by relay-a's session with the exit.
    async fn rotations_completed(&self) -> Result<u64> {
        let device = self.exit.device.id.to_string();
        let snapshot = self.cluster.relay(OWNER)?.snapshot().await?;
        snapshot
            .sessions
            .iter()
            .find(|session| session.device_id == device)
            .map(|session| session.rotations_completed)
            .ok_or_else(|| failed("relay-a lost the exit's session"))
    }

    /// Wait for a rotation to finish, so that the next is a full interval off.
    async fn after_rotation(&self) -> Result<()> {
        let before = self.rotations_completed().await?;
        let deadline = Instant::now() + WAIT;
        while self.rotations_completed().await? == before {
            ensure(Instant::now() < deadline, || "no rotation finished".into())?;
            sleep(POLL).await;
        }
        Ok(())
    }

    /// Where the stream's two record sequences stood at its first freeze:
    /// the request's, then the response's.
    async fn frozen_at(&self, stream_id: u64) -> Result<[HttpRecordPosition; 2]> {
        let deadline = Instant::now() + WAIT;
        loop {
            let snapshot = self.cluster.relay(OWNER)?.snapshot().await?;
            if let Some(seen) = snapshot
                .http_forward
                .rotations
                .iter()
                .find(|seen| seen.stream_id == stream_id)
            {
                return Ok([seen.request, seen.response]);
            }
            ensure(Instant::now() < deadline, || {
                "no rotation froze the held stream".into()
            })?;
            sleep(POLL).await;
        }
    }

    /// Rotate while a compressed record is only partly across.
    async fn rotations(&self) -> Result<()> {
        for (point, expected) in [
            (
                HttpRelayHoldPoint::InsideBodyHeader { bytes: 3 },
                "partial_header",
            ),
            (HttpRelayHoldPoint::InsideBodyPayload, "partial_body"),
        ] {
            let label = format!("rotation in the {expected} of a request record");
            self.after_rotation().await?;
            self.held_upload(&label, point, async |stream| {
                let [request, _] = self.frozen_at(stream).await?;
                ensure(request.position == expected, || {
                    format!("{label}: the freeze came at {request:?}")
                })
            })
            .await?;
        }
        self.rotation_in_response().await
    }

    /// Rotate while the consumer does not read, so that compressed records
    /// wait at every step. The exit puts each response record in one DATA
    /// frame, so a rotation finds this direction between two records; the
    /// cut-connection cases cover the inside of one.
    async fn rotation_in_response(&self) -> Result<()> {
        let label = "rotation in a waiting response";
        let reply = Reply::Json(LONG_REPLY);
        let call = self.to(INGRESS, reply);
        self.after_rotation().await?;
        let number = self.calls.fetch_add(1, Ordering::Relaxed);
        let address = self.cluster.relay(call.node)?.consumer_addr()?;
        let (mut sender, connection) = connect_consumer(address, &self.ca).await?;
        let device = self.exit.device.id.to_string();
        let service = self.opted.to_string();
        let response = sender.send_request(request(
            "POST",
            &format!("/{number}?{}", reply.query()),
            Some(&self.token),
            &[(EXIT_NODE_ID, &device), (SERVICE_ID, &service)],
            once(Vec::new()),
        )?);
        let response = timeout(WAIT, response)
            .await
            .map_err(|_| failed(format!("{label}: no response head")))?
            .map_err(|error| failed(format!("{label}: {error}")))?;
        let [_, position] = self.frozen_at(self.stream(call).await?.stream_id).await?;
        ensure(
            position.heads == 1 && position.bodies > 0 && position.ends == 0,
            || format!("{label}: the freeze came at {position:?}"),
        )?;
        let status = Some(response.status().as_u16());
        let body = timeout(WAIT, response.into_body().collect())
            .await
            .map_err(|_| failed(format!("{label}: the body did not end")))?
            .ok()
            .map(|body| body.to_bytes().to_vec());
        connection.abort();
        let done = Finished {
            call: number,
            answer: Answer { status, body },
            stream: self.stream(call).await?,
        };
        self.delivered(label, &[], reply, &done)?;
        on_wire(label, &done.stream.response, LONG_REPLY, Wire::Compressed)?;
        unchanged(label, &done.stream)?;
        eprintln!(
            "http body compression: {label}: frozen after {} of {} records",
            position.bodies,
            done.stream.response.zstd_records + done.stream.response.plain_records,
        );
        Ok(())
    }

    /// The exit's own status agrees with what the calls did.
    async fn exit_status(&self) -> Result<()> {
        let view = self.exit.tap.view().await?;
        let marked = |wanted: bool| {
            let count = view
                .streams
                .iter()
                .filter(|stream| !stream.service_id.is_empty())
                .filter(|stream| stream.marker.is_some() == wanted)
                .count();
            count as u64
        };
        let status = self.exit.library()?.status_snapshot().http_body_zstd;
        ensure(status.offered && status.selected, || {
            format!("the exit's status is {status:?}")
        })?;
        ensure(
            (status.streams_on, status.streams_off) == (marked(true), marked(false)),
            || {
                format!(
                    "the exit counts {status:?}, the wire {} marked and {} not",
                    marked(true),
                    marked(false)
                )
            },
        )?;
        ensure(
            status.markers_not_selected
                + status.markers_unknown
                + status.welcomes_not_offered
                + status.welcomes_duplicate
                + status.local_failures
                == 0,
            || format!("the exit counts a problem: {status:?}"),
        )
    }

    async fn until(&self, label: &str, mut holds: impl FnMut() -> bool) -> Result<()> {
        let deadline = Instant::now() + WAIT;
        while !holds() {
            ensure(Instant::now() < deadline, || {
                format!("{label}: the origin did not get there in time")
            })?;
            sleep(POLL).await;
        }
        Ok(())
    }
}

/// Check one direction's records against the original body length.
fn on_wire(label: &str, seen: &DirectionView, len: usize, expected: Wire) -> Result<()> {
    let len = len as u64;
    ensure(seen.framing_errors == 0, || {
        format!("{label}: the records did not parse")
    })?;
    ensure(seen.body_raw_bytes() == len, || {
        format!(
            "{label}: {} of {len} body bytes crossed",
            seen.body_raw_bytes()
        )
    })?;
    let holds = match expected {
        Wire::Plain => seen.zstd_records == 0,
        // Small last pieces of a chunk may go plain.
        Wire::Compressed => {
            seen.zstd_raw_bytes * 10 >= len * 9 && seen.body_wire_bytes() * 10 <= len * 7
        }
    };
    ensure(holds, || {
        format!("{label}: not {expected:?}: {}", sizes(seen))
    })
}

/// Every record was made once and expanded once, by the process counts.
fn counted(label: &str, before: &BodyZstdTotals, stream: &StreamView) -> Result<()> {
    let after = body_zstd_totals();
    let both = |of: fn(&DirectionView) -> u64| of(&stream.request) + of(&stream.response);
    let expected = [
        both(|seen| seen.zstd_records),
        both(|seen| seen.zstd_raw_bytes),
        both(|seen| seen.zstd_wire_bytes),
    ];
    let made = [
        after.compress_records - before.compress_records,
        after.compress_raw_bytes - before.compress_raw_bytes,
        after.compress_wire_bytes - before.compress_wire_bytes,
    ];
    let expanded = [
        after.expand_records - before.expand_records,
        after.expand_raw_bytes - before.expand_raw_bytes,
        after.expand_wire_bytes - before.expand_wire_bytes,
    ];
    ensure(made == expected && expanded == expected, || {
        format!("{label}: wire {expected:?}, compressed {made:?}, expanded {expanded:?}")
    })
}

fn unchanged(label: &str, stream: &StreamView) -> Result<()> {
    let changed = stream.request.changed_replays + stream.response.changed_replays;
    ensure(changed == 0, || {
        format!("{label}: {changed} frames changed when sent again")
    })
}

fn sizes(seen: &DirectionView) -> String {
    format!(
        "{} bytes as {} on the wire in {} compressed and {} plain records",
        seen.body_raw_bytes(),
        seen.body_wire_bytes(),
        seen.zstd_records,
        seen.plain_records
    )
}

/// The status and, for a relay error, its fixed code and execution state.
fn describe(answer: &Answer) -> String {
    let body = answer.body.as_deref().map(|body| {
        let value: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
        let error = value.get("error").unwrap_or(&value);
        format!(
            "{} bytes, code {}, execution {}",
            body.len(),
            error["code"],
            error["execution"]
        )
    });
    match (answer.status, body) {
        (None, _) => "the connection closed before a status".into(),
        (Some(status), None) => format!("status {status}, then the body broke off"),
        (Some(status), Some(body)) => format!("status {status}, {body}"),
    }
}

async fn finish(answer: JoinHandle<Answer>) -> Result<Answer> {
    timeout(WAIT, answer)
        .await
        .map_err(|_| HarnessError::Timeout("a consumer request did not finish".into()))?
        .map_err(|error| failed(format!("consumer task: {error}")))
}

fn once(body: Vec<u8>) -> StreamBody<ConsumerStream> {
    StreamBody::new(Box::pin(futures_util::stream::once(async move {
        Ok(Frame::data(Bytes::from(body)))
    })))
}

fn piecewise() -> (mpsc::Sender<Bytes>, StreamBody<ConsumerStream>) {
    let (pieces, source) = mpsc::channel::<Bytes>(1);
    let stream = futures_util::stream::unfold(source, |mut source| async move {
        source
            .recv()
            .await
            .map(|piece| (Ok(Frame::data(piece)), source))
    });
    (pieces, StreamBody::new(Box::pin(stream)))
}

async fn push(pieces: &mpsc::Sender<Bytes>, piece: &[u8]) -> Result<()> {
    timeout(WAIT, pieces.send(Bytes::copy_from_slice(piece)))
        .await
        .ok()
        .and_then(std::result::Result::ok)
        .ok_or_else(|| failed("the consumer connection stopped reading its body"))
}

async fn add_service(
    harness: &RunningHarness,
    device: &DeviceFixture,
    body_zstd: Option<bool>,
) -> Result<Uuid> {
    let consumer = harness
        .topology
        .consumers_a
        .first()
        .ok_or_else(|| failed("the fixture has no consumer"))?;
    let service_id = Uuid::new_v4();
    let mut capabilities = serde_json::json!({
        "operations": ["http:invoke"],
        (tunnel_relay::HTTP_FORWARD_PROFILE_CAPABILITY): PROFILE_ID,
    });
    if let Some(allowed) = body_zstd {
        capabilities["http_body_zstd"] = allowed.into();
    }
    let redis = |error| HarnessError::Redis(format!("adding a proxy service: {error}"));
    let catalog = harness.production_catalog()?;
    catalog
        .add_service(&ServiceSpec {
            tenant_id: device.tenant_id,
            device_id: device.id,
            service_id,
            service_type: "http-forward".to_owned(),
            display_name: "Synthetic HTTP proxy".to_owned(),
            capabilities,
            version: 1,
            active: true,
        })
        .await
        .map_err(redis)?;
    catalog
        .upsert_grant(&GrantSpec {
            tenant_id: device.tenant_id,
            principal_id: consumer.id,
            device_id: device.id,
            service_id,
            permissions: PermissionSet {
                operations: ["http:invoke".to_owned()].into(),
            },
            constraints: serde_json::json!({}),
            expires_at: None,
            active: true,
        })
        .await
        .map_err(redis)?;
    Ok(service_id)
}

impl std::fmt::Debug for Exit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Exit")
            .field("device", &self.device.id)
            .finish_non_exhaustive()
    }
}

impl Exit {
    /// `data` names the relay that the exit's data sockets reach.
    async fn tap(
        cluster: &ProductionCluster,
        harness: &RunningHarness,
        device: &DeviceFixture,
        data: &str,
    ) -> Result<DeviceTap> {
        let listener = |node: &str| {
            let relay = cluster.relay(node)?.running.as_ref();
            relay
                .map(|relay| relay.device_addr)
                .ok_or_else(|| failed(format!("{node} is not running")))
        };
        let relays = Relays {
            control: listener(OWNER)?,
            data: listener(data)?,
        };
        DeviceTap::start(&harness.pki, device, relays).await
    }

    fn profile(
        harness: &RunningHarness,
        device: &DeviceFixture,
        tap: &DeviceTap,
        directory: &tempfile::TempDir,
    ) -> Result<DeviceProfile> {
        let echo = harness
            .topology
            .service_ids
            .get(&device.id)
            .ok_or_else(|| failed("the device has no echo service"))?;
        write_device_profile(
            directory.path(),
            device.id,
            *echo,
            "http-body-zstd-canary",
            tap.address(),
            &device.certificate.certificate_pem,
            &device.certificate.private_key_pem,
            &harness.pki.server_ca.certificate_pem,
        )
    }

    async fn start(
        cluster: &ProductionCluster,
        harness: &RunningHarness,
        device: &DeviceFixture,
        data: &str,
        services: &[Uuid],
        origin: &Origin,
        limits: impl FnOnce(&mut tunnel_exit_node::LimitsConfig),
    ) -> Result<Self> {
        let tap = Self::tap(cluster, harness, device, data).await?;
        let directory = tempfile::tempdir().map_err(HarnessError::Io)?;
        let mut profile = Self::profile(harness, device, &tap, &directory)?;
        limits(&mut profile.config.limits);
        profile.config.rotation = harness.rotation_config();
        for service in services {
            let export = LocalExport {
                kind: LocalExportKind::HttpForward,
                device_canary: None,
                mcp: None,
                acp: None,
                cua: None,
                fs: None,
                proxy: Some(HttpProxyConfig {
                    upstream: format!("http://{}", origin.address),
                    upstreams: vec![],
                    host_header: None,
                    forward_authorization: false,
                    keep_idle_seconds: None,
                    options: tunnel_http_forward::proxy::Options::default(),
                    connect_allow: vec![],
                }),
            };
            profile.config.exports.insert(service.to_string(), export);
        }
        profile
            .config
            .validate()
            .map_err(|error| HarnessError::InvalidInput(format!("exit config: {error}")))?;
        let connect = tunnel_exit_node::connect(ConnectOptions::new(profile.config.clone()));
        let mut handle = timeout(STARTUP_TIMEOUT, connect)
            .await
            .map_err(|_| HarnessError::Timeout("the exit did not start".into()))?
            .map_err(|error| failed(format!("the exit did not start: {error}")))?;
        timeout(STARTUP_TIMEOUT, handle.wait_ready())
            .await
            .map_err(|_| HarnessError::Timeout("the exit did not connect".into()))?
            .map_err(|error| failed(format!("the exit did not connect: {error}")))?;
        Ok(Self {
            device: device.clone(),
            tap,
            runner: Runner::Library(Box::new(handle)),
            _files: (profile, directory),
        })
    }

    /// Run another `tunnel-exit-node` binary, with a configuration that
    /// releases before this feature accept.
    async fn start_binary(
        cluster: &ProductionCluster,
        harness: &RunningHarness,
        device: &DeviceFixture,
        service: Uuid,
        origin: &Origin,
        binary: std::path::PathBuf,
    ) -> Result<Self> {
        let tap = Self::tap(cluster, harness, device, OWNER).await?;
        let directory = tempfile::tempdir().map_err(HarnessError::Io)?;
        let profile = Self::profile(harness, device, &tap, &directory)?;
        let mut text = std::fs::read_to_string(&profile.config_path).map_err(HarnessError::Io)?;
        let service = toml_string(&service.to_string());
        text.push_str(&format!(
            "\n[exports.{service}]\ntype = \"http-forward\"\n\n[exports.{service}.proxy]\nupstream = {}\n",
            toml_string(&format!("http://{}", origin.address)),
        ));
        std::fs::write(&profile.config_path, text).map_err(HarnessError::Io)?;
        let process = ManagedProcess::spawn(
            "http-body-zstd-old-exit",
            ProcessSpec::new(binary)
                .arg("connect")
                .arg("--config")
                .arg(profile.config_path.to_string_lossy().to_string())
                .arg("--json"),
        )
        .await?;
        Ok(Self {
            device: device.clone(),
            tap,
            runner: Runner::Process(Box::new(process)),
            _files: (profile, directory),
        })
    }

    fn library(&self) -> Result<&ConnectionHandle> {
        match &self.runner {
            Runner::Library(handle) => Ok(handle),
            Runner::Process(_) => Err(failed("this exit runs as a process")),
        }
    }

    async fn shutdown(self) -> Result<()> {
        match self.runner {
            Runner::Library(handle) => timeout(CLEANUP_TIMEOUT, handle.stop())
                .await
                .map_err(|_| HarnessError::Timeout("the exit did not stop".into()))?
                .map_err(|error| failed(format!("stopping the exit: {error}")))?,
            Runner::Process(mut process) => {
                process.request_stop().await?;
                process.shutdown(CLEANUP_TIMEOUT).await?;
            }
        }
        self.tap.shutdown().await
    }
}
