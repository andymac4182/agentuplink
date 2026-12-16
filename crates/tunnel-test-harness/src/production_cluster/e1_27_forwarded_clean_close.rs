//! Task row E1-27 end to end: a record and the owner's FIN held behind one
//! refresh, on the only path that can produce that.
//!
//! The public echo-stream handler of the relay that owns a device reads no
//! further consumer message while a record's answer is outstanding, so a
//! consumer attached to the owner cannot close behind an unanswered record.
//! A consumer attached to another relay can: the ingress reads its Close
//! while it waits for the answer, cancels both halves of the peer stream, and
//! the owner's peer handler ends the device stream with a clean FIN while the
//! record is still unanswered.
//!
//! Three production relays, the real client, real sockets.  The device
//! attaches to relay-a through a path that terminates its TLS and dials
//! relay-a again with the same device certificate, so the path can read the
//! WebSocket frames it carries.  It delays one thing: what the device sends
//! on its control socket while the switch is on.  That is two sockets with
//! different latency, which is all the race needs.
//!
//! 1. A consumer opens a stream through relay-b and one record goes each way.
//! 2. The switch goes on; the device's next refresh challenge stays in the
//!    path.  From here the device holds what arrives for the stream.
//! 3. The consumer writes a second record; relay-a puts it on the data
//!    socket.  The consumer closes; relay-a follows with its FIN.
//! 4. The switch goes off and the challenge reaches relay-a, whose stream is
//!    already terminal.  It must be confirmed, and the device must then answer
//!    the record and end the stream with its own FIN, in that order.

use super::{ProductionCluster, connect_failure_to_harness, open_consumer_stream};
use crate::{
    Harness, HarnessError, HarnessOptions, Result, RunningHarness,
    acceptance::helpers::write_device_profile,
};
use chrono::Utc;
use futures_util::SinkExt;
use rustls::pki_types::ServerName;
use std::{
    collections::VecDeque,
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
    task::JoinHandle,
    time::{Instant, sleep, timeout, timeout_at},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;
use tunnel_core::RotationConfig;
use tunnel_exit_node::{ConnectOptions, TransportProfile};
use tunnel_protocol::frame::{Frame, FrameKind};

const PHASE: Duration = Duration::from_secs(15);
const CANARY: &str = "e1-27-forwarded:";
const FIRST: &[u8] = b"E1-27 first record";
const SECOND: &[u8] = b"E1-27 record behind the refresh";
/// How many observations may wait for the test.  The path reports tunnel
/// frames and authorization messages only, a few dozen in the whole run; if
/// the queue ever filled, the reporting direction would wait.
const SEEN_QUEUE: usize = 1024;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires TEST_REDIS_URL; real three-relay forwarded clean-close refresh acceptance"]
async fn e1_27_a_record_and_a_fin_behind_one_refresh_are_confirmed_through_a_forwarded_ingress() {
    let mut harness = Harness::start(
        HarnessOptions::from_env()
            .expect("harness options")
            .rotation(RotationConfig::default()),
    )
    .await
    .expect("harness startup");
    let catalog = Arc::new(
        harness
            .production_catalog()
            .expect("production catalog")
            .clone(),
    );
    let mut cluster = ProductionCluster::start_with_catalog(&mut harness, catalog)
        .await
        .expect("three production relays");
    let resign = cluster.start_membership_resigning().await;
    let scenario = if resign.is_ok() {
        timeout(Duration::from_secs(90), run(&cluster, &harness))
            .await
            .map_err(|_| HarnessError::Timeout("E1-27 forwarded scenario".into()))
            .and_then(|result| result)
    } else {
        resign
    };
    let cluster_cleanup = cluster.shutdown().await;
    let harness_cleanup = harness.shutdown().await;
    scenario.expect("forwarded clean-close refresh acceptance");
    cluster_cleanup.expect("cluster cleanup joined");
    harness_cleanup.expect("harness cleanup joined");
}

async fn run(cluster: &ProductionCluster, harness: &RunningHarness) -> Result<()> {
    let device = &harness.topology.devices_a[0];
    let service_id = harness.topology.service_ids[&device.id];
    let owner_addr = cluster
        .relay("relay-a")?
        .running
        .as_ref()
        .map(|relay| relay.device_addr)
        .ok_or_else(|| failure("device address", "relay-a stopped"))?;
    let mut path = HeldPath::start(owner_addr, harness).await?;

    let files = tempfile::tempdir().map_err(HarnessError::Io)?;
    let mut profile = write_device_profile(
        files.path(),
        device.id,
        service_id,
        CANARY,
        path.address,
        &device.certificate.certificate_pem,
        &device.certificate.private_key_pem,
        &harness.pki.server_ca.certificate_pem,
    )?;
    profile.config.rotation = RotationConfig::default();
    profile
        .config
        .validate()
        .map_err(|error| failure("client config", error))?;
    let mut client = timeout(
        PHASE,
        tunnel_exit_node::connect(ConnectOptions {
            config: profile.config.clone(),
            cancellation: CancellationToken::new(),
            profile: TransportProfile::M2,
        }),
    )
    .await
    .map_err(|_| failure("client", "connect timed out"))?
    .map_err(|error| failure("client connect", error))?;
    let scenario = async {
        timeout(PHASE, client.wait_ready())
            .await
            .map_err(|_| failure("client", "readiness timed out"))?
            .map_err(|error| failure("client ready", error))?;
        let owner = cluster
            .catalog
            .current_owner(device.tenant_id, device.id, Utc::now())
            .await
            .map_err(|error| failure("owner", error))?
            .ok_or_else(|| failure("owner", "missing"))?;
        require(owner.token.node_id == "relay-a", "relay-a owns the device")?;
        require(
            cluster
                .relay("relay-b")?
                .snapshot()
                .await?
                .sessions
                .is_empty(),
            "the ingress owns no session",
        )?;
        exchange(cluster, harness, &mut path).await
    }
    .await;
    let stopped = client.stop().await;
    path.stop().await;
    scenario?;
    stopped.map_err(|error| failure("client stop", error))
}

async fn exchange(
    cluster: &ProductionCluster,
    harness: &RunningHarness,
    path: &mut HeldPath,
) -> Result<()> {
    let device = &harness.topology.devices_a[0];
    let service_id = harness.topology.service_ids[&device.id];
    let token = harness.oidc.issue(&harness.topology.consumers_a[0].name)?;
    let ingress = cluster.relay("relay-b")?.consumer_addr()?;
    let mut stream = open_consumer_stream(
        ingress,
        &harness.pki.server_ca.certificate_der,
        &token,
        device.id,
        service_id,
    )
    .await
    .map_err(connect_failure_to_harness)?;

    // A confirmed stream that has already carried a record each way.
    stream.round_trip(FIRST, CANARY.as_bytes()).await?;
    let relay_first = path
        .next("the first record to the device", |from_device, frame| {
            !from_device && frame.kind == FrameKind::Data
        })
        .await?;
    let stream_id = path.frames[relay_first].1.stream_id;
    let on_stream = move |frame: &Frame, kinds: &[FrameKind]| {
        frame.stream_id == stream_id && kinds.contains(&frame.kind)
    };
    let device_first = path
        .next("the first record from the device", |from_device, frame| {
            from_device && on_stream(frame, &[FrameKind::Data])
        })
        .await?;

    // From here the device's next refresh challenge stays in the path.
    path.held.send_replace(true);
    let challenge_id = path.held_challenge().await?;

    // The record reaches the device behind that refresh ...
    let mut record = Vec::with_capacity(SECOND.len() + 4);
    record.extend_from_slice(&(SECOND.len() as u32).to_be_bytes());
    record.extend_from_slice(SECOND);
    stream
        .socket
        .send(Message::Binary(record.into()))
        .await
        .map_err(|error| failure("second record", error))?;
    path.next("the second record to the device", |from_device, frame| {
        !from_device && on_stream(frame, &[FrameKind::Data])
    })
    .await?;
    // ... and the consumer closes with it unanswered.  The ingress cancels
    // the peer stream and the owner ends the device stream.
    stream.closed = true;
    stream
        .socket
        .send(Message::Close(None))
        .await
        .map_err(|error| failure("consumer close", error))?;
    let relay_end = path
        .next("the owner's terminal frame", |from_device, frame| {
            !from_device && on_stream(frame, &[FrameKind::Fin, FrameKind::Reset])
        })
        .await?;
    require(
        path.frames[relay_end].1.kind == FrameKind::Fin,
        &format!(
            "a consumer's close ends the device stream with FIN\n{}",
            path.dump()
        ),
    )?;

    // The race is set: a record and the FIN are on the data socket and the
    // owner has not seen the challenge.  A device that was not holding them
    // behind its refresh would have answered by now.
    sleep(Duration::from_millis(300)).await;
    path.drain();
    require(
        !path.frames[device_first + 1..]
            .iter()
            .any(|(from_device, frame)| {
                *from_device
                    && on_stream(frame, &[FrameKind::Data, FrameKind::Fin, FrameKind::Reset])
            }),
        &format!(
            "the device holds the record and the FIN behind its refresh\n{}",
            path.dump()
        ),
    )?;

    // The challenge reaches the owner, whose stream is already terminal.
    path.held.send_replace(false);
    let answer = path.answer(&challenge_id).await?;
    require(
        answer == Answer::Confirmed,
        &format!(
            "a still-valid authorization is confirmed for a stream a consumer closed, \
             got {answer:?}\n{}",
            path.dump()
        ),
    )?;
    let device_second = path
        .next(
            "the device's answer to the held record",
            |from_device, frame| {
                from_device
                    && on_stream(frame, &[FrameKind::Data, FrameKind::Fin, FrameKind::Reset])
            },
        )
        .await?;
    require(
        path.frames[device_second].1.kind == FrameKind::Data
            && path.frames[device_second].1.payload.ends_with(SECOND),
        &format!("the held record is answered first\n{}", path.dump()),
    )?;
    let device_end = path
        .next("the device's terminal frame", |from_device, frame| {
            from_device && on_stream(frame, &[FrameKind::Fin, FrameKind::Reset])
        })
        .await?;
    require(
        path.frames[device_end].1.kind == FrameKind::Fin,
        &format!("the device ends the stream with FIN\n{}", path.dump()),
    )?;

    // Nothing lapsed and nothing was reset: after the device's FIN the
    // stream is over in both directions, and each direction numbered a
    // record, a record and a FIN without a gap or a repeat.
    sleep(Duration::from_millis(300)).await;
    path.drain();
    for device_side in [false, true] {
        let sequenced: Vec<(FrameKind, u64)> = path
            .frames
            .iter()
            .filter(|(from_device, frame)| {
                *from_device == device_side
                    && on_stream(frame, &[FrameKind::Data, FrameKind::Fin, FrameKind::Reset])
            })
            .map(|(_, frame)| (frame.kind, frame.sequence))
            .collect();
        require(
            sequenced
                == [
                    (FrameKind::Data, 1),
                    (FrameKind::Data, 2),
                    (FrameKind::Fin, 3),
                ],
            &format!(
                "from_device={device_side}: record, record, FIN in order, got {sequenced:?}\n{}",
                path.dump()
            ),
        )?;
    }

    // The session is intact: one data socket throughout, and the device
    // still serves a new stream through the same ingress.
    require(path.attachments == 1, "one data socket throughout")?;
    let mut after = open_consumer_stream(
        ingress,
        &harness.pki.server_ca.certificate_der,
        &token,
        device.id,
        service_id,
    )
    .await
    .map_err(connect_failure_to_harness)?;
    after
        .round_trip(b"after the close", CANARY.as_bytes())
        .await?;
    after.close().await
}

fn failure(context: &str, error: impl std::fmt::Display) -> HarnessError {
    HarnessError::Process(format!("E1-27 forwarded {context}: {error}"))
}

fn require(condition: bool, what: &str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(failure("requirement", what))
    }
}

/// How the owner answered one authorization challenge.
#[derive(Debug, Eq, PartialEq)]
enum Answer {
    Confirmed,
    /// `AUTHORIZATION_INVALIDATED`, with its reason.
    Refused(String),
}

/// What the path saw cross the device's two sockets.
enum Seen {
    /// The device asked for a data socket.
    DataAttached,
    /// A tunnel frame on the data socket.
    Data { from_device: bool, frame: Frame },
    /// An `AUTHORIZATION_CHALLENGE` from the device, and whether the path is
    /// holding it.
    Challenge { held: bool, id: String },
    /// The owner's answer to a challenge.
    Answer { id: String, answer: Answer },
}

/// The device's path to its owner, with a switch on the control socket,
/// device to owner only: while `held` is true nothing the device sends on
/// that socket reaches the owner, and everything it sent is delivered in
/// order when `held` clears.  The data socket and the owner's own control
/// messages are never delayed.
struct HeldPath {
    address: SocketAddr,
    held: watch::Sender<bool>,
    seen: mpsc::Receiver<Seen>,
    /// `(from_device, frame)` on the data socket, in order.
    frames: Vec<(bool, Frame)>,
    cursor: usize,
    attachments: usize,
    challenges: VecDeque<(bool, String)>,
    answers: Vec<(String, Answer)>,
    stop: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl HeldPath {
    async fn start(owner: SocketAddr, harness: &RunningHarness) -> Result<Self> {
        let device = &harness.topology.devices_a[0];
        // What the device dials: a server certificate from the fixture CA.
        let server = harness
            .pki
            .issue_server("localhost")
            .map_err(|error| failure("path certificate", error))?;
        let acceptor = TlsAcceptor::from(
            tunnel_transport::load_server_config_from_pem(
                server.certificate_pem.as_bytes(),
                server.private_key_pem.as_bytes(),
                None,
            )
            .map_err(|error| failure("path TLS", error))?,
        );
        // What the path dials: the owner's device listener, as this device.
        let connector = TlsConnector::from(
            tunnel_transport::load_client_config_from_pem_with_alpn(
                device.certificate.certificate_pem.as_bytes(),
                device.certificate.private_key_pem.as_bytes(),
                harness.pki.server_ca.certificate_pem.as_bytes(),
                &[b"http/1.1"],
            )
            .map_err(|error| failure("device TLS", error))?,
        );
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(HarnessError::Io)?;
        let address = listener.local_addr().map_err(HarnessError::Io)?;
        let (held, held_rx) = watch::channel(false);
        let (seen_tx, seen) = mpsc::channel(SEEN_QUEUE);
        let stop = CancellationToken::new();
        let stopping = stop.clone();
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stopping.cancelled() => return,
                    accepted = listener.accept() => accepted,
                };
                let Ok((stream, _)) = accepted else { return };
                let acceptor = acceptor.clone();
                let connector = connector.clone();
                let held = held_rx.clone();
                let seen = seen_tx.clone();
                let stopping = stopping.clone();
                tokio::spawn(async move {
                    let Ok(device) = acceptor.accept(stream).await else {
                        return;
                    };
                    let Ok(upstream) = TcpStream::connect(owner).await else {
                        return;
                    };
                    let name = ServerName::try_from("localhost").expect("a DNS name");
                    let Ok(relay) = connector.connect(name, upstream).await else {
                        return;
                    };
                    tokio::select! {
                        () = stopping.cancelled() => {}
                        () = route(device, relay, held, seen) => {}
                    }
                });
            }
        });
        Ok(Self {
            address,
            held,
            seen,
            frames: Vec::new(),
            cursor: 0,
            attachments: 0,
            challenges: VecDeque::new(),
            answers: Vec::new(),
            stop,
            task: Some(task),
        })
    }

    async fn stop(&mut self) {
        self.stop.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }

    fn record(&mut self, seen: Seen) {
        match seen {
            Seen::DataAttached => self.attachments += 1,
            Seen::Data { from_device, frame } => self.frames.push((from_device, frame)),
            Seen::Challenge { held, id } => self.challenges.push_back((held, id)),
            Seen::Answer { id, answer } => self.answers.push((id, answer)),
        }
    }

    /// Take in everything the path has reported so far.
    fn drain(&mut self) {
        while let Ok(seen) = self.seen.try_recv() {
            self.record(seen);
        }
    }

    async fn wait(&mut self, what: &str, deadline: Instant) -> Result<()> {
        match timeout_at(deadline, self.seen.recv()).await {
            Ok(Some(seen)) => {
                self.record(seen);
                Ok(())
            }
            Ok(None) => Err(failure(what, format!("the path closed\n{}", self.dump()))),
            Err(_) => Err(failure(
                what,
                format!("not seen within {PHASE:?}\n{}", self.dump()),
            )),
        }
    }

    /// The next data-socket frame at or after the cursor that `wanted`
    /// accepts; the cursor moves past it.
    async fn next(&mut self, what: &str, wanted: impl Fn(bool, &Frame) -> bool) -> Result<usize> {
        let deadline = Instant::now() + PHASE;
        loop {
            while self.cursor < self.frames.len() {
                let index = self.cursor;
                self.cursor += 1;
                let (from_device, frame) = &self.frames[index];
                if wanted(*from_device, frame) {
                    return Ok(index);
                }
            }
            self.wait(what, deadline).await?;
        }
    }

    /// The first challenge the path is holding.
    async fn held_challenge(&mut self) -> Result<String> {
        let deadline = Instant::now() + PHASE;
        loop {
            while let Some((held, id)) = self.challenges.pop_front() {
                if held {
                    return Ok(id);
                }
            }
            self.wait("a held refresh challenge", deadline).await?;
        }
    }

    /// The owner's answer to `challenge_id`.
    async fn answer(&mut self, challenge_id: &str) -> Result<Answer> {
        let deadline = Instant::now() + PHASE;
        loop {
            if let Some(at) = self.answers.iter().position(|(id, _)| id == challenge_id) {
                return Ok(self.answers.swap_remove(at).1);
            }
            self.wait("the answer to the held challenge", deadline)
                .await?;
        }
    }

    /// The data socket's frames in order, one a line: direction, kind,
    /// stream, sequence and acknowledgement.  No payload.
    fn dump(&self) -> String {
        use std::fmt::Write as _;
        let mut out = format!(
            "data socket: {} frames, cursor {}, attachments {}\n",
            self.frames.len(),
            self.cursor,
            self.attachments
        );
        for (index, (from_device, frame)) in self.frames.iter().enumerate() {
            let direction = if *from_device {
                "device->relay"
            } else {
                "relay->device"
            };
            let _ = writeln!(
                out,
                "  [{index}] {direction} {:?} stream={} sequence={} ack={} payload_len={}",
                frame.kind,
                frame.stream_id,
                frame.sequence,
                frame.ack,
                frame.payload.len()
            );
        }
        out
    }
}

/// Which of the device's two sockets a connection is.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Socket {
    Control,
    Data,
    Other,
}

/// Carry one device connection to the owner and back.
async fn route<D, R>(device: D, relay: R, mut held: watch::Receiver<bool>, seen: mpsc::Sender<Seen>)
where
    D: AsyncRead + AsyncWrite,
    R: AsyncRead + AsyncWrite,
{
    let (mut from_device, mut to_device) = tokio::io::split(device);
    let (mut from_relay, mut to_relay) = tokio::io::split(relay);
    // Set from the device's request line, before the owner can answer it.
    let socket = OnceLock::new();
    let outbound = async {
        let mut parser = WireParser::default();
        // Set when the switch is gone: nothing is held any more.
        let mut released = false;
        let mut waiting: VecDeque<Vec<u8>> = VecDeque::new();
        let mut buffer = vec![0_u8; 16 * 1024];
        loop {
            tokio::select! {
                read = from_device.read(&mut buffer) => {
                    let Ok(read) = read else { return };
                    if read == 0 {
                        for chunk in waiting.drain(..) {
                            let _ = to_relay.write_all(&chunk).await;
                        }
                        let _ = to_relay.shutdown().await;
                        return;
                    }
                    let chunk = buffer[..read].to_vec();
                    let frames = parser.push(&chunk);
                    for wire in &frames {
                        if let Wire::Head(line) = wire {
                            let kind = if line.contains("/v1/tunnel/control") {
                                Socket::Control
                            } else if line.contains("/v1/tunnel/data") {
                                let _ = seen.send(Seen::DataAttached).await;
                                Socket::Data
                            } else {
                                Socket::Other
                            };
                            let _ = socket.set(kind);
                        }
                    }
                    let kind = socket.get().copied().unwrap_or(Socket::Other);
                    // Decided once for the chunk, so what is reported is
                    // what happens to it.
                    let holding = kind == Socket::Control && !released && *held.borrow();
                    for wire in frames {
                        match (kind, wire) {
                            (Socket::Control, Wire::Text(text)) => {
                                if let Some((name, id, _)) = control_fields(&text)
                                    && name == "AUTHORIZATION_CHALLENGE"
                                {
                                    let _ = seen.send(Seen::Challenge { held: holding, id }).await;
                                }
                            }
                            (Socket::Data, Wire::Binary(bytes)) => {
                                if let Ok(frame) = Frame::decode(&bytes) {
                                    let _ = seen
                                        .send(Seen::Data { from_device: true, frame })
                                        .await;
                                }
                            }
                            _ => {}
                        }
                    }
                    waiting.push_back(chunk);
                    if holding {
                        continue;
                    }
                }
                changed = held.changed(), if !released => {
                    if changed.is_err() {
                        released = true;
                    } else if *held.borrow() {
                        continue;
                    }
                }
            }
            for chunk in waiting.drain(..) {
                if to_relay.write_all(&chunk).await.is_err() {
                    return;
                }
            }
        }
    };
    let inbound = async {
        // Owner to device: never delayed, only read.
        let mut parser = WireParser::default();
        let mut buffer = vec![0_u8; 16 * 1024];
        while let Ok(read) = from_relay.read(&mut buffer).await {
            if read == 0 {
                break;
            }
            let kind = socket.get().copied().unwrap_or(Socket::Other);
            for wire in parser.push(&buffer[..read]) {
                match (kind, wire) {
                    (Socket::Control, Wire::Text(text)) => {
                        let Some((name, id, reason)) = control_fields(&text) else {
                            continue;
                        };
                        let answer = match name.as_str() {
                            "AUTHORIZATION_CONFIRMED" => Answer::Confirmed,
                            "AUTHORIZATION_INVALIDATED" => Answer::Refused(reason),
                            _ => continue,
                        };
                        let _ = seen.send(Seen::Answer { id, answer }).await;
                    }
                    (Socket::Data, Wire::Binary(bytes)) => {
                        if let Ok(frame) = Frame::decode(&bytes) {
                            let _ = seen
                                .send(Seen::Data {
                                    from_device: false,
                                    frame,
                                })
                                .await;
                        }
                    }
                    _ => {}
                }
            }
            if to_device.write_all(&buffer[..read]).await.is_err() {
                break;
            }
        }
        let _ = to_device.shutdown().await;
    };
    tokio::join!(outbound, inbound);
}

/// The `type` and `challenge_id` of a control message, and its `reason`.
fn control_fields(text: &str) -> Option<(String, String, String)> {
    let message: serde_json::Value = serde_json::from_str(text).ok()?;
    let field = |name: &str| message.get(name)?.as_str().map(str::to_owned);
    Some((
        field("type")?,
        field("challenge_id")?,
        field("reason").unwrap_or_default(),
    ))
}

enum Wire {
    /// The first line of the upgrade request or of its response.
    Head(String),
    Binary(Vec<u8>),
    Text(String),
    /// Any other WebSocket frame.
    Other,
}

/// One direction of a WebSocket connection, parsed just far enough to name
/// each frame: the HTTP head, then unfragmented frames, unmasked.
#[derive(Default)]
struct WireParser {
    head_done: bool,
    buffer: Vec<u8>,
}

impl WireParser {
    fn push(&mut self, bytes: &[u8]) -> Vec<Wire> {
        self.buffer.extend_from_slice(bytes);
        let mut seen = Vec::new();
        if !self.head_done {
            let Some(end) = self.buffer.windows(4).position(|w| w == b"\r\n\r\n") else {
                return seen;
            };
            let head: Vec<u8> = self.buffer.drain(..end + 4).collect();
            let line = head.split(|b| *b == b'\r').next().unwrap_or_default();
            seen.push(Wire::Head(String::from_utf8_lossy(line).into_owned()));
            self.head_done = true;
        }
        loop {
            let available = self.buffer.len();
            if available < 2 {
                return seen;
            }
            let (first, second) = (self.buffer[0], self.buffer[1]);
            assert_eq!(first & 0x80, 0x80, "the path expects unfragmented frames");
            let masked = second & 0x80 != 0;
            let (length, mut offset) = match second & 0x7f {
                126 if available >= 4 => (
                    u16::from_be_bytes([self.buffer[2], self.buffer[3]]) as usize,
                    4,
                ),
                127 if available >= 10 => {
                    let mut wide = [0_u8; 8];
                    wide.copy_from_slice(&self.buffer[2..10]);
                    (
                        usize::try_from(u64::from_be_bytes(wide)).expect("length"),
                        10,
                    )
                }
                126 | 127 => return seen,
                short => (short as usize, 2),
            };
            let mask = if masked {
                if available < offset + 4 {
                    return seen;
                }
                let mut mask = [0_u8; 4];
                mask.copy_from_slice(&self.buffer[offset..offset + 4]);
                offset += 4;
                Some(mask)
            } else {
                None
            };
            if available < offset + length {
                return seen;
            }
            let mut payload: Vec<u8> = self.buffer.drain(..offset + length).skip(offset).collect();
            if let Some(mask) = mask {
                for (index, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mask[index % 4];
                }
            }
            seen.push(match first & 0x0f {
                0x1 => Wire::Text(String::from_utf8_lossy(&payload).into_owned()),
                0x2 => Wire::Binary(payload),
                _ => Wire::Other,
            });
        }
    }
}
