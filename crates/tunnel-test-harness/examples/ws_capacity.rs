//! Transport-only comparison for up to eight synthetic data WebSockets.
//! Run the release build, optionally with --fingerprint to include the
//! receiver's SHA-256 pass. This uses isolated synthetic loopback peers.
//! No relay, exit, Redis, HTTP requests, ACK/replay logic or rotation runs here.
//! The production session still has one control and one data WebSocket.
#![forbid(unsafe_code)]

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{StatusCode, header::SEC_WEBSOCKET_PROTOCOL};
use sha2::{Digest, Sha256};
use std::{
    env,
    error::Error,
    net::Ipv4Addr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, mpsc},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use tokio_tungstenite::{
    WebSocketStream, accept_hdr_async_with_config, client_async_with_config,
    tungstenite::{
        Message,
        client::IntoClientRequest,
        handshake::server::{ErrorResponse, Request as WsRequest, Response as WsResponse},
        protocol::WebSocketConfig,
    },
};
use tunnel_protocol::{DATA_SUBPROTOCOL, Frame, MAX_FRAME_LEN, MAX_PAYLOAD_LEN};
use tunnel_test_harness::FixturePki;
use tunnel_transport::{
    load_direct_device_client_config_from_pem_with_alpn,
    load_direct_device_server_config_from_pem_with_alpn,
};
use uuid::Uuid;

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
type Socket = WebSocketStream<TlsStream<TcpStream>>;
const SOCKET_COUNTS: [usize; 4] = [1, 2, 4, 8];
const TOTAL_FRAMES: usize = 8192;
const DEFAULT_IN_FLIGHT_FRAMES: usize = 4;
const PAYLOAD_BYTES: usize = TOTAL_FRAMES * MAX_PAYLOAD_LEN;
const USAGE: &str = "usage: ws_capacity [--fingerprint] [--read-kib 4|8|16|32|64|128] \
    [--sockets 1|2|4|8] [--in-flight-frames 1|2|4|8|16|32] \
    [--verification inline|shared|per-socket|ordered-1|ordered-2|ordered-4]";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Verification {
    Inline,
    Shared,
    PerSocket,
    Ordered1,
    Ordered2,
    Ordered4,
}

impl Verification {
    fn label(self) -> &'static str {
        match self {
            Self::Inline => "inline",
            Self::Shared => "shared",
            Self::PerSocket => "per-socket",
            Self::Ordered1 => "ordered-1",
            Self::Ordered2 => "ordered-2",
            Self::Ordered4 => "ordered-4",
        }
    }

    fn ordered_workers(self) -> Option<usize> {
        match self {
            Self::Ordered1 => Some(1),
            Self::Ordered2 => Some(2),
            Self::Ordered4 => Some(4),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Options {
    fingerprint: bool,
    read_buffer_size: usize,
    sockets: Option<usize>,
    in_flight_frames: usize,
    verification: Verification,
}

impl Options {
    fn socket_counts(&self) -> &[usize] {
        // Eight sockets are opt-in. Preserve the original baseline series.
        self.sockets
            .as_ref()
            .map_or(&SOCKET_COUNTS[..3], std::slice::from_ref)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ParseError {
    Help,
    Usage,
}

fn choice(
    value: Option<impl AsRef<str>>,
    allowed: &[usize],
) -> std::result::Result<usize, ParseError> {
    value
        .and_then(|s| s.as_ref().parse().ok())
        .filter(|n| allowed.contains(n))
        .ok_or(ParseError::Usage)
}

fn parse_args(
    args: impl IntoIterator<Item = impl AsRef<str>>,
) -> std::result::Result<Options, ParseError> {
    let mut fingerprint = false;
    let mut read_buffer_size = None;
    let mut sockets = None;
    let mut in_flight_frames = None;
    let mut verification = None;
    let mut args = args.into_iter();

    while let Some(argument) = args.next() {
        match argument.as_ref() {
            "--fingerprint" if !fingerprint => fingerprint = true,
            "--help"
                if !fingerprint
                    && read_buffer_size.is_none()
                    && sockets.is_none()
                    && in_flight_frames.is_none()
                    && verification.is_none()
                    && args.next().is_none() =>
            {
                return Err(ParseError::Help);
            }
            "--read-kib" if read_buffer_size.is_none() => {
                read_buffer_size = Some(choice(args.next(), &[4, 8, 16, 32, 64, 128])? * 1024);
            }
            "--sockets" if sockets.is_none() => {
                sockets = Some(choice(args.next(), &SOCKET_COUNTS)?);
            }
            "--in-flight-frames" if in_flight_frames.is_none() => {
                in_flight_frames = Some(choice(args.next(), &[1, 2, 4, 8, 16, 32])?);
            }
            "--verification" if verification.is_none() => {
                let value = args.next().ok_or(ParseError::Usage)?;
                verification = Some(match value.as_ref() {
                    "inline" => Verification::Inline,
                    "shared" => Verification::Shared,
                    "per-socket" => Verification::PerSocket,
                    "ordered-1" => Verification::Ordered1,
                    "ordered-2" => Verification::Ordered2,
                    "ordered-4" => Verification::Ordered4,
                    _ => return Err(ParseError::Usage),
                });
            }
            _ => return Err(ParseError::Usage),
        }
    }

    let options = Options {
        fingerprint,
        read_buffer_size: read_buffer_size.unwrap_or(MAX_FRAME_LEN),
        sockets,
        in_flight_frames: in_flight_frames.unwrap_or(DEFAULT_IN_FLIGHT_FRAMES),
        verification: verification.unwrap_or(Verification::Inline),
    };
    if options.verification.ordered_workers().is_some() && options.sockets != Some(1) {
        return Err(ParseError::Usage);
    }
    Ok(options)
}

fn tls_configs() -> Result<(TlsAcceptor, TlsConnector)> {
    let pki = FixturePki::new()?;
    let server = pki.issue_server("ws-capacity")?;
    let exit = pki.issue_device(Uuid::from_u128(1), Uuid::from_u128(2))?;
    let acceptor = load_direct_device_server_config_from_pem_with_alpn(
        server.certificate_pem.as_bytes(),
        server.private_key_pem.as_bytes(),
        pki.device_ca.certificate_pem.as_bytes(),
        &[b"http/1.1"],
    )?;
    let connector = load_direct_device_client_config_from_pem_with_alpn(
        exit.certificate_pem.as_bytes(),
        exit.private_key_pem.as_bytes(),
        pki.server_ca.certificate_pem.as_bytes(),
        &[b"http/1.1"],
    )?;
    Ok((TlsAcceptor::from(acceptor), TlsConnector::from(connector)))
}

#[allow(clippy::result_large_err)]
fn select_data_protocol(
    request: &WsRequest,
    mut response: WsResponse,
) -> std::result::Result<WsResponse, ErrorResponse> {
    let offered = request
        .headers()
        .get(SEC_WEBSOCKET_PROTOCOL)
        .and_then(|value| value.to_str().ok());
    if offered != Some(DATA_SUBPROTOCOL) {
        return Err(http::Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Some("data subprotocol required".to_owned()))
            .expect("static handshake response"));
    }
    response.headers_mut().insert(
        SEC_WEBSOCKET_PROTOCOL,
        http::HeaderValue::from_static(DATA_SUBPROTOCOL),
    );
    Ok(response)
}

fn ws_config(read_buffer_size: usize) -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(read_buffer_size)
        .write_buffer_size(0)
        .max_write_buffer_size(2 * MAX_FRAME_LEN)
        .max_message_size(Some(MAX_FRAME_LEN))
        .max_frame_size(Some(MAX_FRAME_LEN))
        .accept_unmasked_frames(false)
}

async fn socket_pair(
    tls: &(TlsAcceptor, TlsConnector),
    read_buffer_size: usize,
) -> Result<(Socket, Socket)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let client = async {
        let tcp = TcpStream::connect(addr).await?;
        tcp.set_nodelay(true)?;
        let stream = tls.1.connect("localhost".try_into()?, tcp).await?;
        let mut request = "wss://localhost/ws-capacity".into_client_request()?;
        request
            .headers_mut()
            .insert(SEC_WEBSOCKET_PROTOCOL, DATA_SUBPROTOCOL.parse()?);
        let (socket, response) = client_async_with_config(
            request,
            TlsStream::Client(stream),
            Some(ws_config(read_buffer_size)),
        )
        .await
        .map_err(|_| "client upgrade failed")?;
        if response
            .headers()
            .get(SEC_WEBSOCKET_PROTOCOL)
            .and_then(|s| s.to_str().ok())
            != Some(DATA_SUBPROTOCOL)
        {
            return Err("missing data subprotocol".into());
        }
        Result::Ok(socket)
    };
    let server = async {
        let (tcp, _) = listener.accept().await?;
        tcp.set_nodelay(true)?;
        let stream = tls.0.accept(tcp).await?;
        Result::Ok(
            accept_hdr_async_with_config(
                TlsStream::Server(stream),
                select_data_protocol,
                Some(ws_config(read_buffer_size)),
            )
            .await
            .map_err(|_| "server upgrade failed")?,
        )
    };
    tokio::try_join!(server, client)
}

// Reuse the payload across sequences. Keep generation and the reference
// digest out of the timed path. The receiver checks every byte and header.
fn fixture(index: usize) -> Frame {
    let payload: Vec<u8> = (0..MAX_PAYLOAD_LEN)
        .map(|offset| (offset ^ index) as u8)
        .collect();
    Frame::data(1, 1, index as u64 + 1, 1, 0, payload)
}

async fn send_frames(
    mut sender: Socket,
    mut frame: Frame,
    count: usize,
    credit: Arc<Semaphore>,
) -> Result<()> {
    for seq in 1..=count {
        credit.acquire().await?.forget();
        frame.sequence = seq as u64;
        sender.send(Message::binary(frame.encode()?)).await?;
    }
    Ok(())
}

struct Expected {
    frame: Frame,
    digest: Option<[u8; 32]>,
}

impl Expected {
    fn new(frame: Frame, fingerprint: bool) -> Self {
        let digest = fingerprint.then(|| Sha256::digest(&frame.payload).into());
        Self { frame, digest }
    }

    fn verify(&self, encoded: &[u8]) -> Result<()> {
        let frame = Frame::decode(encoded)?;
        if frame != self.frame {
            return Err("incorrect payload or metadata".into());
        }
        if let Some(reference) = self.digest {
            let observed: [u8; 32] = Sha256::digest(&frame.payload).into();
            if observed != reference {
                return Err("payload fingerprint mismatch".into());
            }
        }
        Ok(())
    }

    fn check(&mut self, encoded: &[u8], credit: &Semaphore) -> Result<()> {
        self.verify(encoded)?;
        self.frame.sequence += 1;
        credit.add_permits(1);
        Ok(())
    }
}

enum Destination {
    Inline(Expected),
    Worker(mpsc::Sender<(usize, Bytes)>, usize),
    Ordered(Vec<mpsc::Sender<Bytes>>),
}

struct Worker {
    input: mpsc::Receiver<(usize, Bytes)>,
    streams: Vec<Expected>,
}

impl Worker {
    // Both queued layouts transfer the same owned WebSocket bytes. Only
    // the number of streams checked by each verifier changes. The global
    // sender permits bound total payload across all of the queues.
    fn new(streams: Vec<Expected>, readers: &mut Vec<Destination>, capacity: usize) -> Self {
        let (tx, input) = mpsc::channel(capacity);
        readers.extend((0..streams.len()).map(|i| Destination::Worker(tx.clone(), i)));
        Self { input, streams }
    }

    async fn run(mut self, count: usize, credit: Arc<Semaphore>) -> Result<()> {
        while let Some((i, encoded)) = self.input.recv().await {
            self.streams
                .get_mut(i)
                .ok_or("unknown stream")?
                .check(&encoded, &credit)?;
        }
        if self
            .streams
            .iter()
            .any(|s| s.frame.sequence != count as u64 + 1)
        {
            return Err("incomplete stream".into());
        }
        Ok(())
    }
}

// Divide a single socket's messages by **arrival position**, independent
// of any metadata in the message. Each verifier owns a fixed subsequence
// and checks the complete frame against its own expected sequence.
struct OrderedWorker {
    input: mpsc::Receiver<Bytes>,
    expected: Expected,
    complete: mpsc::Sender<u64>,
}

impl OrderedWorker {
    async fn run(mut self, stride: usize) -> Result<()> {
        while let Some(encoded) = self.input.recv().await {
            self.expected.verify(&encoded)?;
            let sequence = self.expected.frame.sequence;
            self.complete
                .send(sequence)
                .await
                .map_err(|_| "collector closed")?;
            self.expected.frame.sequence += stride as u64;
        }
        Ok(())
    }
}

// Each channel is FIFO. Only accept the next physical position and only
// then release the global sender permit. A slow or failed verifier cannot
// be skipped by a later one. No payload is copied into the result queues.
async fn collect_ordered(
    mut results: Vec<mpsc::Receiver<u64>>,
    count: usize,
    credit: Arc<Semaphore>,
) -> Result<()> {
    let width = results.len();
    for i in 0..count {
        if results[i % width].recv().await != Some(i as u64 + 1) {
            return Err("missing or incorrect verification result".into());
        }
        credit.add_permits(1);
    }
    Ok(())
}

struct Ordered {
    workers: Vec<OrderedWorker>,
    results: Vec<mpsc::Receiver<u64>>,
}

impl Ordered {
    fn prepare(stream: Expected, width: usize, capacity: usize) -> (Destination, Self) {
        let mut readers = Vec::with_capacity(width);
        let mut workers = Vec::with_capacity(width);
        let mut results = Vec::with_capacity(width);
        let per_worker = capacity.div_ceil(width);
        for i in 0..width {
            let (sender, input) = mpsc::channel(per_worker);
            let (complete, receiver) = mpsc::channel(per_worker);
            let mut frame = stream.frame.clone();
            frame.sequence = i as u64 + 1;
            let expected = Expected {
                frame,
                digest: stream.digest,
            };
            readers.push(sender);
            workers.push(OrderedWorker {
                input,
                expected,
                complete,
            });
            results.push(receiver);
        }
        (Destination::Ordered(readers), Self { workers, results })
    }

    fn start(self, tasks: &mut JoinSet<Result<()>>, count: usize, credit: Arc<Semaphore>) {
        let width = self.workers.len();
        for worker in self.workers {
            tasks.spawn(worker.run(width));
        }
        tasks.spawn(collect_ordered(self.results, count, credit));
    }
}

struct VerificationTasks {
    readers: Vec<Destination>,
    workers: Vec<Worker>,
    ordered: Option<Ordered>,
}

fn verification_tasks(
    streams: Vec<Expected>,
    mode: Verification,
    capacity: usize,
) -> Result<VerificationTasks> {
    let mut ordered = None;
    let mut readers = Vec::with_capacity(streams.len());
    let workers = match mode {
        Verification::Ordered1 | Verification::Ordered2 | Verification::Ordered4 => {
            let width = mode.ordered_workers().ok_or("expected ordered workers")?;
            let [stream] = <[_; 1]>::try_from(streams).map_err(|_| "expected one socket")?;
            let (reader, pool) = Ordered::prepare(stream, width, capacity);
            readers.push(reader);
            ordered = Some(pool);
            Vec::new()
        }
        Verification::Inline => {
            readers.extend(streams.into_iter().map(Destination::Inline));
            Vec::new()
        }
        Verification::Shared => vec![Worker::new(streams, &mut readers, capacity)],
        Verification::PerSocket => streams
            .into_iter()
            .map(|stream| Worker::new(vec![stream], &mut readers, capacity))
            .collect(),
    };
    Ok(VerificationTasks {
        readers,
        workers,
        ordered,
    })
}

async fn receive_frames(
    mut receiver: Socket,
    mut destination: Destination,
    count: usize,
    credit: Arc<Semaphore>,
) -> Result<()> {
    for position in 0..count {
        let Some(Message::Binary(encoded)) = receiver.next().await.transpose()? else {
            return Err("expected a binary frame".into());
        };
        match &mut destination {
            Destination::Ordered(lanes) => lanes[position % lanes.len()]
                .send(encoded)
                .await
                .map_err(|_| "verification task closed")?,
            Destination::Inline(expected) => expected.check(&encoded, &credit)?,
            Destination::Worker(tx, index) => tx
                .send((*index, encoded))
                .await
                .map_err(|_| "verification task closed")?,
        }
    }
    Ok(())
}

async fn measure(
    tls: &(TlsAcceptor, TlsConnector),
    sockets: usize,
    download: bool,
    options: Options,
) -> Result<Duration> {
    let mut pairs = Vec::with_capacity(sockets);
    let mut streams = Vec::with_capacity(sockets);
    for i in 0..sockets {
        let (server, client) = socket_pair(tls, options.read_buffer_size).await?;
        // The exit opens the WebSocket. Its frames towards the relay
        // (HTTP response bodies) are masked. Requests go the other way.
        let (sender, receiver) = if download {
            (client, server)
        } else {
            (server, client)
        };
        let frame = fixture(i);
        streams.push(Expected::new(frame.clone(), options.fingerprint));
        pairs.push((sender, receiver, frame));
    }
    let VerificationTasks {
        readers,
        workers,
        ordered,
    } = verification_tasks(streams, options.verification, options.in_flight_frames)?;
    let mut tasks = JoinSet::new();
    let count = TOTAL_FRAMES / sockets;
    // All senders spend from one allowance. Only a receiver that has
    // checked the complete frame returns a permit.
    let credit = Arc::new(Semaphore::new(options.in_flight_frames));
    let start = Instant::now();
    if let Some(pool) = ordered {
        pool.start(&mut tasks, count, credit.clone());
    }
    for worker in workers {
        tasks.spawn(worker.run(count, credit.clone()));
    }
    for ((sender, receiver, frame), destination) in pairs.into_iter().zip(readers) {
        tasks.spawn(receive_frames(receiver, destination, count, credit.clone()));
        tasks.spawn(send_frames(sender, frame, count, credit.clone()));
    }
    while let Some(result) = tasks.join_next().await {
        if let Err(error) = result.map_err(Into::into).and_then(|value| value) {
            tasks.shutdown().await;
            return Err(error);
        }
    }
    let elapsed = start.elapsed();
    if credit.available_permits() != options.in_flight_frames {
        return Err("unconsumed frame".into());
    }
    Ok(elapsed)
}

#[tokio::main]
async fn main() -> Result<()> {
    let options = match parse_args(env::args().skip(1)) {
        Ok(options) => options,
        Err(ParseError::Help) => {
            println!("{USAGE}");
            return Ok(());
        }
        Err(ParseError::Usage) => return Err(USAGE.into()),
    };
    let tls = tls_configs()?;
    println!(
        "loopback_only=true mtls=ml-dsa-65+hybrid13 frame_bytes={} in_flight_bytes={} fingerprint={} read_buffer_bytes={} verification={}",
        MAX_PAYLOAD_LEN,
        options.in_flight_frames * MAX_PAYLOAD_LEN,
        options.fingerprint,
        options.read_buffer_size,
        options.verification.label(),
    );
    for download in [false, true] {
        let direction = if download { "download" } else { "upload" };
        for &sockets in options.socket_counts() {
            let elapsed = timeout(
                Duration::from_secs(60),
                measure(&tls, sockets, download, options),
            )
            .await??;
            let rate = PAYLOAD_BYTES as f64 / elapsed.as_secs_f64() / 1048576.;
            println!(
                "direction={direction} sockets={sockets} payload_bytes={PAYLOAD_BYTES} frames={TOTAL_FRAMES} elapsed_ms={} payload_mib_per_s={rate:.2} fingerprint={}",
                elapsed.as_millis(),
                options.fingerprint
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_defaults_keep_existing_workload() {
        assert_eq!(
            parse_args(std::iter::empty::<&str>()),
            Ok(Options {
                fingerprint: false,
                read_buffer_size: MAX_FRAME_LEN,
                sockets: None,
                in_flight_frames: 4,
                verification: Verification::Inline,
            })
        );
        let defaults = parse_args(std::iter::empty::<&str>()).unwrap();
        assert_eq!(defaults.socket_counts(), &[1, 2, 4]);
    }

    #[test]
    fn parse_composable_options_and_reject_duplicates() {
        assert_eq!(
            parse_args([
                "--fingerprint",
                "--read-kib",
                "64",
                "--sockets",
                "8",
                "--in-flight-frames",
                "16",
                "--verification",
                "shared",
            ]),
            Ok(Options {
                fingerprint: true,
                read_buffer_size: 64 * 1024,
                sockets: Some(8),
                in_flight_frames: 16,
                verification: Verification::Shared,
            })
        );
        for mode in [
            Verification::Inline,
            Verification::Shared,
            Verification::PerSocket,
        ] {
            assert_eq!(
                parse_args(["--verification", mode.label()])
                    .unwrap()
                    .verification,
                mode
            );
        }
        for args in [
            &["--sockets", "2", "--sockets", "4"][..],
            &["--read-kib", "8", "--read-kib", "16"],
            &["--fingerprint", "--fingerprint"],
            &["--help", "--help"],
            &["--read-kib", "3"],
            &["--read-kib"],
            &["--sockets", "3"],
            &["--sockets", "16"],
            &["--in-flight-frames", "0"],
            &["--in-flight-frames", "64"],
            &["--in-flight-frames", "16", "--in-flight-frames", "8"],
            &["--in-flight-frames"],
            &["--in-flight-frames", "1", "--help"],
            &["--verification"],
            &["--verification", "none"],
            &["--verification", "shared", "--help"],
            &["--verification", "shared", "--verification", "inline"],
            &["--unknown"],
        ] {
            assert_eq!(parse_args(args), Err(ParseError::Usage), "{args:?}");
        }
    }

    #[test]
    fn help_is_supported() {
        assert_eq!(parse_args(["--help"]), Err(ParseError::Help));
    }

    #[test]
    fn equal_total_work_and_unique_streams() {
        for sockets in SOCKET_COUNTS {
            assert_eq!(TOTAL_FRAMES % sockets, 0);
            assert_eq!(
                TOTAL_FRAMES / sockets * sockets * fixture(0).payload.len(),
                PAYLOAD_BYTES
            );
        }
        assert_ne!(fixture(0).stream_id, fixture(1).stream_id);
        assert_ne!(fixture(0).payload, fixture(1).payload);
    }

    #[tokio::test]
    async fn queueing_does_not_release_credit_or_merge_stream_cursors() {
        for (mode, tasks) in [(Verification::Shared, 1), (Verification::PerSocket, 2)] {
            let streams = (0..2).map(|i| Expected::new(fixture(i), true)).collect();
            let VerificationTasks {
                readers: destinations,
                workers,
                ordered,
            } = verification_tasks(streams, mode, 4).unwrap();
            assert!(ordered.is_none());
            assert_eq!(workers.len(), tasks);
            assert_eq!(destinations.len(), 2);
            let credit = Arc::new(Semaphore::new(0));
            for seq in 1..=2 {
                for (i, destination) in destinations.iter().enumerate().rev() {
                    let Destination::Worker(tx, index) = destination else {
                        panic!("expected a worker");
                    };
                    let mut frame = fixture(i);
                    frame.sequence = seq;
                    tx.try_send((*index, frame.encode().unwrap().into()))
                        .unwrap();
                }
            }
            drop(destinations);
            assert_eq!(credit.available_permits(), 0);
            for worker in workers {
                worker.run(2, credit.clone()).await.unwrap();
            }
            assert_eq!(credit.available_permits(), 4);
        }
    }

    #[tokio::test]
    async fn a_missing_stream_or_wrong_frame_never_passes_verification() {
        let mut readers = Vec::new();
        let worker = Worker::new(vec![Expected::new(fixture(0), true)], &mut readers, 1);
        drop(readers);
        let credit = Arc::new(Semaphore::new(0));
        assert!(worker.run(1, credit.clone()).await.is_err());
        let mut expected = Expected::new(fixture(0), true);
        let mut got = fixture(0);
        got.sequence = 2;
        assert!(expected.check(&got.encode().unwrap(), &credit).is_err());
        got.sequence = 1;
        got.payload[4] ^= 1;
        assert!(expected.check(&got.encode().unwrap(), &credit).is_err());
        expected.digest = Some([0; 32]);
        assert!(
            expected
                .check(&fixture(0).encode().unwrap(), &credit)
                .is_err()
        );
        assert_eq!(credit.available_permits(), 0);
    }
    #[test]
    fn ordered_modes_require_an_explicit_single_socket() {
        for (label, mode) in [
            ("ordered-1", Verification::Ordered1),
            ("ordered-2", Verification::Ordered2),
            ("ordered-4", Verification::Ordered4),
        ] {
            assert_eq!(
                parse_args(["--sockets", "1", "--verification", label]),
                Ok(Options {
                    fingerprint: false,
                    read_buffer_size: MAX_FRAME_LEN,
                    sockets: Some(1),
                    in_flight_frames: DEFAULT_IN_FLIGHT_FRAMES,
                    verification: mode,
                })
            );
        }
        for args in [
            &["--verification", "ordered-1"][..],
            &["--sockets", "2", "--verification", "ordered-2"],
            &["--sockets", "4", "--verification", "ordered-4"],
            &["--sockets", "1", "--verification", "ordered-3"],
        ] {
            assert_eq!(parse_args(args), Err(ParseError::Usage), "{args:?}");
        }
    }

    #[tokio::test]
    async fn ordered_credit_waits_for_earlier_results_and_rejects_gaps() {
        let credit = Arc::new(Semaphore::new(0));
        let (odd, first) = mpsc::channel(2);
        let (even, second) = mpsc::channel(2);
        even.send(2).await.unwrap();
        let task = collect_ordered(vec![first, second], 4, credit.clone());
        tokio::pin!(task);
        assert!(futures_util::poll!(&mut task).is_pending());
        assert_eq!(credit.available_permits(), 0);
        odd.send(1).await.unwrap();
        assert!(futures_util::poll!(&mut task).is_pending());
        assert_eq!(credit.available_permits(), 2);
        even.send(4).await.unwrap();
        odd.send(5).await.unwrap();
        assert!(task.await.is_err());
        assert_eq!(credit.available_permits(), 2);
    }
    #[tokio::test]
    async fn ordered_workers_reject_incomplete_and_invalid_input() {
        for bad in ["missing", "sequence", "payload", "hash", "none"] {
            let credit = Arc::new(Semaphore::new(0));
            let mut tasks = JoinSet::new();
            let mut expected = Expected::new(fixture(0), true);
            if bad == "hash" {
                expected.digest = Some([0; 32]);
            }
            let (reader, pool) = Ordered::prepare(expected, 2, 4);
            let Destination::Ordered(lanes) = reader else {
                panic!("expected ordered workers")
            };
            for i in 0..4 {
                if i == 0 && bad == "missing" {
                    break;
                }
                let mut frame = fixture(0);
                frame.sequence = i as u64 + 1;
                if i == 0 && bad == "sequence" {
                    frame.sequence += 2;
                }
                if i == 0 && bad == "payload" {
                    frame.payload[0] ^= 1;
                }
                lanes[i % 2]
                    .send(frame.encode().unwrap().into())
                    .await
                    .unwrap();
            }
            drop(lanes);
            pool.start(&mut tasks, 4, credit.clone());
            let mut failed = false;
            while let Some(work) = tasks.join_next().await {
                failed |= work.unwrap().is_err();
            }
            assert_eq!(failed, bad != "none");
            assert_eq!(credit.available_permits(), if failed { 0 } else { 4 });
        }
    }
}
