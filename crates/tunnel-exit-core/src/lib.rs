//! Core M2 device session runtime, carrier transport, and bounded exporter
//! interfaces.
//!
//! A session has one mutually authenticated control socket and one mutually
//! authenticated data socket, with ordered data-carrier rotation and bounded
//! retained replay that preserve logical stream identity across physical
//! connections. Application operations are never resubmitted after an
//! ambiguous transport outcome.
//!
//! This crate intentionally owns no concrete built-in exporter (`mcp`, `acp`,
//! `fs`, `cua`, `http_proxy`, `sealed`), CLI, supervisor loop, IPC, or
//! credential-file storage. Custom devices and `tunnel-exit-node` plug into
//! [`http_forward::ServiceRegistry`], [`http_forward::StreamExporter`], and
//! [`http_forward::StatusProjection`].

#![forbid(unsafe_code)]

pub mod config;
pub mod device_liveness;
pub mod device_transport;
#[cfg(feature = "fleet-loopback")]
pub mod fleet_loopback;
pub mod gateway_credential;
pub mod http_forward;
mod m2_runtime;
mod stream_cursors;
pub use stream_cursors::{
    STREAM_CURSOR_ENTRIES_REPORTED, StreamCursorEntry, StreamCursorReport, StreamDirectionProgress,
};
mod reach;
mod rotation_hooks;
pub mod stream_body;

use futures_util::{SinkExt, StreamExt};
use std::{
    error::Error,
    fmt,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};
#[cfg(feature = "masque")]
use std::{
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream,
    tungstenite::{
        Message,
        client::IntoClientRequest,
        http::{HeaderMap, HeaderValue},
        protocol::frame::{CloseFrame, coding::CloseCode},
    },
};
use tokio_util::sync::CancellationToken;
use tunnel_protocol::open_refusal::{self, OpenRefusal};
use tunnel_protocol::{
    CONTROL_IDENTITY_REJECTED_CLOSE_CODE, CONTROL_IDENTITY_REJECTED_CLOSE_REASON,
    CONTROL_OWNER_BUSY_CLOSE_CODE, CONTROL_OWNER_BUSY_CLOSE_REASON,
    CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_CODE, CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_REASON,
    CONTROL_SUBPROTOCOL, ControlMessage, DATA_SUBPROTOCOL, DataReady, Pong, ServiceAdvertisement,
    WRITE_BATCH_BYTES, Welcome, decode_control, encode_control,
};
use tunnel_tcp_start::StartStream;
use url::Url;
use uuid::Uuid;

pub use config::{
    ConnectionConfig, ConnectionTransport, DEFAULT_GRANT_TIMEOUT_MS, DEFAULT_MAX_STREAMS,
    DEFAULT_QUEUE_BYTES, DEFAULT_QUEUE_FRAMES, DeviceAuth, ExportKind,
    HTTP_OPEN_SMALL_256_OPEN_ENTRIES, HTTP_OPEN_SMALL_256_QUEUE_FRAMES,
    HTTP_OPEN_SMALL_256_STREAMS, HttpOpenEligibility, HttpOpenProfile, LimitsConfig,
    LocalServiceDescriptor, MAX_DEVICE_ID_LEN, MAX_EXPORT_NAME_LEN, MAX_GRANT_TIMEOUT_MS,
    SessionConfig, SessionConfigError, TcpStartState,
};
pub use device_liveness::DEVICE_SOCKET_RECEIVE_TIMEOUT;
pub use device_transport::{
    DeviceTransport, GatewayCredentialCallback, GatewayHandshakeRole, KeyProofMaterial,
    ViewerTlsIdentity,
};
pub use gateway_credential::{
    GATEWAY_CREDENTIAL_DENIAL_HEADER, GATEWAY_CREDENTIAL_DENIAL_VALUE, GATEWAY_CREDENTIAL_HEADER,
    GatewayCredential, GatewayCredentialError, GatewayCredentialFuture, GatewayCredentialProvider,
    GatewayHandshakeRequest, GatewaySocketRole,
};
pub use http_forward::{
    DefaultStatusProjection, DeviceHttpDiagnostics, DeviceHttpExchangeRecord, HttpBody,
    HttpExchangeSummary, HttpExport, HttpHandler, HttpHandlerError, HttpHandlerFuture,
    HttpObservation, HttpObserver, MAX_DEVICE_HTTP_RECORDS, NoopStatusProjection,
    PreparedStreamExchange, ServiceHandlers, ServiceRegistry, StatusProjection,
    StreamAuthorityHandle, StreamBodyZstd, StreamExchangeReport, StreamExchangeRunner,
    StreamExchangeStats, StreamExportCounters, StreamExporter,
};
pub use m2_runtime::HttpPoolScope;
pub use tokio_util::sync::CancellationToken as ConnectCancellation;
pub use tunnel_protocol::HttpWindow;

/// Crate-internal alias so moved M2 runtime code keeps its existing naming.
pub(crate) type ClientError = CoreError;

/// The most data sockets the connector dials for one rotation or recovery
/// attempt whose dial budget is `attempt_budget` (task row E1-34): for a
/// recovery attempt what its `ROTATE_PREPARE` leaves, for a rotation attempt
/// the sooner of that and the candidate handshake window.
#[must_use]
pub fn max_candidate_dials(attempt_budget: Duration) -> u32 {
    m2_runtime::max_candidate_dials(attempt_budget)
}

/// What one connect call does once its session has ended for good.
pub const TRANSPORT_FAILURE_POLICY: &str = "when the session ends, close control and data and require a fresh session; nothing is replayed after the end, and there is no automatic reconnect";

pub const PROTOCOL_MAJOR: u16 = 1;
const PROTOCOL_MINOR: u16 = 0;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const WRITER_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const WRITER_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(test)]
pub(crate) mod test_hooks {
    use std::sync::atomic::AtomicBool;
    use tokio::sync::Notify;

    pub(crate) struct ControlWriterGate {
        pub(crate) block_once: AtomicBool,
        pub(crate) entered: Notify,
        pub(crate) release: Notify,
        pub(crate) forget_tick: std::sync::OnceLock<ForgetTickHook>,
        pub(crate) read_gate_events: tokio::sync::mpsc::UnboundedSender<(bool, std::time::Instant)>,
    }

    impl ControlWriterGate {
        pub(crate) fn new(
            block_once: bool,
            forget_tick: Option<ForgetTickHook>,
        ) -> (std::sync::Arc<Self>, ReadGateLog) {
            let (read_gate_events, receiver) = tokio::sync::mpsc::unbounded_channel();
            let hook = std::sync::OnceLock::new();
            if let Some(forget_tick) = forget_tick {
                let _ = hook.set(forget_tick);
            }
            (
                std::sync::Arc::new(Self {
                    block_once: AtomicBool::new(block_once),
                    entered: Notify::new(),
                    release: Notify::new(),
                    forget_tick: hook,
                    read_gate_events,
                }),
                ReadGateLog {
                    receiver,
                    seen: Vec::new(),
                },
            )
        }
    }

    pub(crate) struct ReadGateLog {
        receiver: tokio::sync::mpsc::UnboundedReceiver<(bool, std::time::Instant)>,
        seen: Vec<(bool, std::time::Instant)>,
    }

    impl ReadGateLog {
        pub(crate) fn first(&mut self, stopped: bool) -> Option<std::time::Instant> {
            while let Ok(event) = self.receiver.try_recv() {
                self.seen.push(event);
            }
            self.seen
                .iter()
                .find(|(event, _)| *event == stopped)
                .map(|(_, at)| *at)
        }
    }

    pub(crate) type ForgetTickSeed = Box<dyn Fn(&mut dyn std::any::Any) + Send + Sync>;

    pub(crate) struct ForgetTickHook {
        pub(crate) seed: ForgetTickSeed,
        pub(crate) entered: std::sync::Arc<Notify>,
        pub(crate) release: std::sync::Arc<Notify>,
    }
}

#[cfg(test)]
pub(crate) type WriterTestGate = std::sync::Arc<test_hooks::ControlWriterGate>;
#[cfg(not(test))]
pub(crate) type WriterTestGate = ();

#[cfg(not(feature = "masque"))]
type ClientWebSocket = WebSocketStream<MaybeTlsStream<StartStream>>;

/// One logical device carrier. The protocol/session actor deliberately sees
/// the existing tungstenite `Message` shape for both transports; the MASQUE
/// adapter below translates at this boundary, so all queue, cancellation,
/// rotation and frame handling remain shared.
#[cfg(feature = "masque")]
enum ClientWebSocket {
    WebSocket(Box<WebSocketStream<MaybeTlsStream<StartStream>>>),
    Masque(tunnel_masque::Socket),
}

#[cfg(feature = "masque")]
impl Unpin for ClientWebSocket {}

#[cfg(feature = "masque")]
impl fmt::Debug for ClientWebSocket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::WebSocket(_) => "ClientWebSocket::WebSocket",
            Self::Masque(_) => "ClientWebSocket::Masque",
        })
    }
}

#[cfg(feature = "masque")]
impl From<WebSocketStream<MaybeTlsStream<StartStream>>> for ClientWebSocket {
    fn from(socket: WebSocketStream<MaybeTlsStream<StartStream>>) -> Self {
        Self::WebSocket(Box::new(socket))
    }
}

#[cfg(feature = "masque")]
#[derive(Clone, Copy, Debug)]
enum ClientSocketError {
    WebSocket,
    Masque,
    UnsupportedMessage,
}

#[cfg(feature = "masque")]
impl fmt::Display for ClientSocketError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::WebSocket => "WebSocket transport failure",
            Self::Masque => "MASQUE transport failure",
            Self::UnsupportedMessage => "message is not representable by MASQUE",
        })
    }
}

#[cfg(feature = "masque")]
impl Error for ClientSocketError {}

#[cfg(feature = "masque")]
fn masque_message_to_websocket(message: tunnel_masque::Message) -> Message {
    match message {
        tunnel_masque::Message::Text(text) => Message::Text(text.into()),
        tunnel_masque::Message::Binary(bytes) => Message::Binary(bytes),
        tunnel_masque::Message::Ping(bytes) => Message::Ping(bytes),
        tunnel_masque::Message::Pong(bytes) => Message::Pong(bytes),
        tunnel_masque::Message::Close(close) => {
            Message::Close(close.map(|(code, reason)| CloseFrame {
                code: CloseCode::from(code),
                reason: reason.into(),
            }))
        }
    }
}

#[cfg(feature = "masque")]
fn websocket_message_to_masque(
    message: Message,
) -> Result<tunnel_masque::Message, ClientSocketError> {
    Ok(match message {
        Message::Text(text) => tunnel_masque::Message::Text(text.to_string()),
        Message::Binary(bytes) => tunnel_masque::Message::Binary(bytes),
        Message::Ping(bytes) => tunnel_masque::Message::Ping(bytes),
        Message::Pong(bytes) => tunnel_masque::Message::Pong(bytes),
        Message::Close(close) => tunnel_masque::Message::Close(
            close.map(|frame| (u16::from(frame.code), frame.reason.to_string())),
        ),
        Message::Frame(_) => return Err(ClientSocketError::UnsupportedMessage),
    })
}

#[cfg(feature = "masque")]
impl futures_util::Stream for ClientWebSocket {
    type Item = Result<Message, ClientSocketError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.get_mut() {
            Self::WebSocket(socket) => Pin::new(socket)
                .poll_next(cx)
                .map(|item| item.map(|result| result.map_err(|_| ClientSocketError::WebSocket))),
            Self::Masque(socket) => Pin::new(socket).poll_next(cx).map(|item| {
                item.map(|result| {
                    result
                        .map(masque_message_to_websocket)
                        .map_err(|_| ClientSocketError::Masque)
                })
            }),
        }
    }
}

#[cfg(feature = "masque")]
impl futures_util::Sink<Message> for ClientWebSocket {
    type Error = ClientSocketError;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        match self.get_mut() {
            Self::WebSocket(socket) => Pin::new(socket)
                .poll_ready(cx)
                .map_err(|_| ClientSocketError::WebSocket),
            Self::Masque(socket) => Pin::new(socket)
                .poll_ready(cx)
                .map_err(|_| ClientSocketError::Masque),
        }
    }

    fn start_send(self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
        match self.get_mut() {
            Self::WebSocket(socket) => Pin::new(socket)
                .start_send(item)
                .map_err(|_| ClientSocketError::WebSocket),
            Self::Masque(socket) => {
                let item = websocket_message_to_masque(item)?;
                Pin::new(socket)
                    .start_send(item)
                    .map_err(|_| ClientSocketError::Masque)
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        match self.get_mut() {
            Self::WebSocket(socket) => Pin::new(socket)
                .poll_flush(cx)
                .map_err(|_| ClientSocketError::WebSocket),
            Self::Masque(socket) => Pin::new(socket)
                .poll_flush(cx)
                .map_err(|_| ClientSocketError::Masque),
        }
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        match self.get_mut() {
            Self::WebSocket(socket) => Pin::new(socket)
                .poll_close(cx)
                .map_err(|_| ClientSocketError::WebSocket),
            Self::Masque(socket) => Pin::new(socket)
                .poll_close(cx)
                .map_err(|_| ClientSocketError::Masque),
        }
    }
}

type ClientStream = futures_util::stream::SplitStream<ClientWebSocket>;
type ClientSink = futures_util::stream::SplitSink<ClientWebSocket, Message>;
type SupervisorJoin = JoinHandle<Result<(), CoreError>>;

fn split_device_socket(socket: ClientWebSocket) -> (ClientSink, ClientStream) {
    limit_unsent(&socket);
    #[cfg(feature = "masque")]
    let socket = {
        let mut socket = socket;
        if let ClientWebSocket::Masque(inner) = &mut socket {
            inner.enable_auto_pong();
        }
        socket
    };
    socket.split()
}

fn limit_unsent(socket: &ClientWebSocket) {
    #[cfg(any(target_os = "android", target_os = "linux"))]
    {
        const UNSENT_BYTES: u32 = 128 * 1024;
        #[cfg(feature = "masque")]
        let ClientWebSocket::WebSocket(socket) = socket else {
            return;
        };
        let tcp = match socket.get_ref() {
            MaybeTlsStream::Plain(stream) => stream,
            MaybeTlsStream::Rustls(stream) => stream.get_ref().0,
            _ => return,
        };
        let _ = socket2::SockRef::from(tcp.get_ref()).set_tcp_notsent_lowat(UNSENT_BYTES);
    }
    #[cfg(not(any(target_os = "android", target_os = "linux")))]
    let _ = socket;
}

fn socket_local_addr(socket: &ClientWebSocket) -> Option<SocketAddr> {
    #[cfg(feature = "masque")]
    if let ClientWebSocket::Masque(socket) = socket {
        return Some(socket.local_addr());
    }
    #[cfg(feature = "masque")]
    let ClientWebSocket::WebSocket(socket) = socket else {
        unreachable!("MASQUE socket handled above")
    };
    socket.get_ref().get_ref().local_addr().ok()
}

const SUPERVISOR_STOP_QUEUE: usize = 8;

type SupervisorStopReply = oneshot::Sender<Result<(), CoreError>>;

struct ConnectionLifecycle {
    cancellation: CancellationToken,
    stops: mpsc::Sender<SupervisorStopReply>,
    #[cfg(test)]
    stops_received: Arc<std::sync::atomic::AtomicU64>,
}

impl Drop for ConnectionLifecycle {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

impl ConnectionLifecycle {
    fn spawn(cancellation: CancellationToken, join: SupervisorJoin) -> Arc<Self> {
        let (stops, mut requests) = mpsc::channel::<SupervisorStopReply>(SUPERVISOR_STOP_QUEUE);
        #[cfg(test)]
        let stops_received = Arc::new(std::sync::atomic::AtomicU64::new(0));
        #[cfg(test)]
        let received = stops_received.clone();
        tokio::spawn(async move {
            let mut join = Some(join);
            let mut undelivered: Option<Result<(), CoreError>> = None;
            while let Some(reply) = requests.recv().await {
                #[cfg(test)]
                received.fetch_add(1, Ordering::Release);
                if let Some(handle) = join.take() {
                    undelivered = Some(match handle.await {
                        Ok(result) => result,
                        Err(_) => Err(CoreError::SupervisorPanicked),
                    });
                }
                if let Err(unsent) = reply.send(undelivered.take().unwrap_or(Ok(()))) {
                    undelivered = Some(unsent);
                }
            }
        });
        Arc::new(Self {
            cancellation,
            stops,
            #[cfg(test)]
            stops_received,
        })
    }
}

/// Options for establishing one core M2 connector session.
#[derive(Clone, Debug)]
pub struct SessionConnectOptions {
    /// Validated core session configuration.
    pub config: SessionConfig,
    /// Prepared device transport (TLS configuration, optional key-proof
    /// signer, proxy, congestion, and carrier mode).
    pub transport: DeviceTransport,
    /// Cancellation owned by the caller.
    pub cancellation: CancellationToken,
}

impl SessionConnectOptions {
    #[must_use]
    pub fn new(config: SessionConfig, transport: DeviceTransport) -> Self {
        Self {
            config,
            transport,
            cancellation: CancellationToken::new(),
        }
    }
}

/// How many retained OPEN journal stream IDs a status snapshot reports.
pub const OPEN_JOURNAL_STREAM_IDS_REPORTED: usize = 8;

/// A bounded, payload-free status snapshot owned by the connector actor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConnectionStatus {
    pub phase: String,
    pub session_id: Option<String>,
    /// Validated WELCOME owner identifier. This carries no ownership token.
    pub owner_id: Option<Arc<str>>,
    pub epoch: Option<u64>,
    pub active_generation: Option<u64>,
    pub active_connection_id: Option<String>,
    pub candidate_generation: Option<u64>,
    pub candidate_connection_id: Option<String>,
    pub rotation_id: Option<String>,
    pub streams: usize,
    pub open_journal_entries: usize,
    pub open_journal_stream_ids: Vec<u64>,
    pub open_streams_retired: u64,
    pub open_retired_ranges_coalesced: u64,
    pub emitted_sequences: u64,
    pub received_sequences: u64,
    pub drain_fences: usize,
    pub drain_acks: usize,
    pub drain_wait_unknown_streams: usize,
    pub drain_wait_unknown_nonzero_streams: usize,
    pub drain_wait_below_fence_streams: usize,
    /// At most [`STREAM_CURSOR_ENTRIES_REPORTED`] ordered per-stream cursor
    /// and drain-fence entries; `omitted` accounts for all remaining IDs.
    pub stream_cursors: StreamCursorReport,
    pub replay_frames: usize,
    pub replay_bytes: usize,
    pub queue_frames: usize,
    pub queue_bytes: usize,
    pub rotations_completed: u64,
    pub recoveries_completed: u64,
    pub socket_receive_timeouts: u64,
    pub late_candidate_readiness_ignored: u64,
    pub unneeded_resets: u64,
    pub candidate_warm: CandidateWarmCounts,
    pub control_queue: ControlQueueCounts,
    pub http_body_zstd: HttpBodyZstdCounts,
    pub tcp_start: Option<TcpStartCounts>,
    pub recovery_attempt: Option<u64>,
    pub recovery_attempt_started_at_ms: Option<u64>,
    pub recovery_attempt_deadline_ms: Option<u64>,
    pub recovery_episode_deadline_ms: Option<u64>,
    pub recovery_closed_connection_ids: Vec<String>,
    pub recovery_reset_reason: Option<&'static str>,
    pub recovery_old_generation: Option<u64>,
    pub recovery_old_connection_id: Option<String>,
    pub recovery_successor_generation: Option<u64>,
    pub recovery_successor_connection_id: Option<String>,
    pub control_local_addr: Option<SocketAddr>,
    pub active_local_addr: Option<SocketAddr>,
    pub candidate_local_addr: Option<SocketAddr>,
    /// Bounded stream exporter counter projection (filesystem mutation ledger
    /// totals when serving filesystem exports).
    pub fs: StreamExportCounters,
    pub stream_auth: StreamAuthCounters,
    pub open_refusals_sent: OpenRefusalCounts,
}

/// The bounds of one session's control writer queue, and how often it was
/// full.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct ControlQueueCounts {
    pub frames: usize,
    pub bytes: usize,
    pub renewals_deferred: u64,
    pub replies_deferred: u64,
}

/// Filler this session exchanged on rotation candidates.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct CandidateWarmCounts {
    pub ramps_started: u64,
    pub ramps_finished: u64,
    pub ramps_slow: u64,
    pub largest_round: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

/// Compression of HTTP bodies inside the tunnel (`http-body-zstd-v2`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct HttpBodyZstdCounts {
    pub offered: bool,
    pub selected: bool,
    pub streams_on: u64,
    pub streams_off: u64,
    pub markers_not_selected: u64,
    pub markers_unknown: u64,
    pub welcomes_not_offered: u64,
    pub welcomes_duplicate: u64,
    pub expanded_records: u64,
    pub expanded_raw_bytes: u64,
    pub expanded_wire_bytes: u64,
    pub compressed_records: u64,
    pub compressed_raw_bytes: u64,
    pub compressed_wire_bytes: u64,
    pub misses_little_saving: u64,
    pub misses_over_ratio: u64,
    pub misses_compressor_failed: u64,
    pub misses_unexpected_frame: u64,
    pub untried_short_bodies: u64,
    pub untried_compressed_types: u64,
    pub untried_short_chunks: u64,
    pub untried_private_bodies: u64,
    pub corrupt_records: u64,
    pub local_failures: u64,
    pub bad_headers: u64,
    pub not_negotiated_records: u64,
}

impl HttpBodyZstdCounts {
    /// Which problems have happened at least once. A change prints one
    /// `connect-status` event, so a misbehaving peer cannot flood the log.
    #[must_use]
    pub fn problems(&self) -> [bool; 7] {
        [
            self.markers_not_selected,
            self.markers_unknown,
            self.misses_compressor_failed,
            self.corrupt_records,
            self.local_failures,
            self.bad_headers,
            self.not_negotiated_records,
        ]
        .map(|count| count > 0)
    }
}

/// What `connection.tcp_slow_start = "until-loss"` did to the TCP sockets of
/// this exit.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct TcpStartCounts {
    pub active: u64,
    pub reno: u64,
    pub short_rtt: u64,
    pub not_cubic: u64,
    pub finite_ssthresh: u64,
    pub no_rtt: u64,
    pub unsupported: u64,
    pub lookup_failed: u64,
    pub set_failed: u64,
    pub handover_loss: u64,
    pub handover_loss_slow: u64,
    pub handover_sample_failed: u64,
    pub handover_stale: u64,
    pub undos: u64,
    pub lookups_failed: u64,
    pub sets_failed: u64,
}

impl From<tunnel_tcp_start::Snapshot> for TcpStartCounts {
    fn from(snapshot: tunnel_tcp_start::Snapshot) -> Self {
        let [
            reno,
            short_rtt,
            not_cubic,
            finite_ssthresh,
            no_rtt,
            unsupported,
            lookup_failed,
            set_failed,
        ] = snapshot.results.map(|(_, count)| count);
        let [
            handover_loss,
            handover_loss_slow,
            handover_sample_failed,
            handover_stale,
        ] = snapshot.handovers.map(|(_, count)| count);
        Self {
            active: snapshot.active,
            reno,
            short_rtt,
            not_cubic,
            finite_ssthresh,
            no_rtt,
            unsupported,
            lookup_failed,
            set_failed,
            handover_loss,
            handover_loss_slow,
            handover_sample_failed,
            handover_stale,
            undos: snapshot.undos,
            lookups_failed: snapshot.lookups_failed,
            sets_failed: snapshot.sets_failed,
        }
    }
}

/// How many `REJECTED` refusals of an OPEN this session has sent, per code
/// (task row M7-C167).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OpenRefusalCounts {
    counts: [u64; open_refusal::CODES.len()],
}

impl OpenRefusalCounts {
    pub fn record(&mut self, refusal: OpenRefusal) {
        if let Some(index) = open_refusal::code_index(refusal) {
            self.counts[index] = self.counts[index].saturating_add(1);
        }
    }

    #[must_use]
    pub fn get(&self, code: &str) -> Option<u64> {
        open_refusal::CODES
            .iter()
            .position(|known| *known == code)
            .map(|index| self.counts[index])
    }

    pub fn set(&mut self, code: &str, count: u64) -> bool {
        match open_refusal::CODES.iter().position(|known| *known == code) {
            Some(index) => {
                self.counts[index] = count;
                true
            }
            None => false,
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = (&'static str, u64)> + '_ {
        open_refusal::CODES
            .iter()
            .copied()
            .zip(self.counts.iter().copied())
    }
}

/// The connector's view of stream operation authorization.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StreamAuthCounters {
    pub unconfirmed_streams: usize,
    pub refreshes_in_flight: usize,
    pub buffered_inputs: usize,
    pub expired_streams: u64,
}

impl Default for ConnectionStatus {
    fn default() -> Self {
        Self {
            phase: "connecting".to_owned(),
            session_id: None,
            owner_id: None,
            epoch: None,
            active_generation: None,
            active_connection_id: None,
            candidate_generation: None,
            candidate_connection_id: None,
            rotation_id: None,
            streams: 0,
            open_journal_entries: 0,
            open_journal_stream_ids: Vec::new(),
            open_streams_retired: 0,
            open_retired_ranges_coalesced: 0,
            emitted_sequences: 0,
            received_sequences: 0,
            drain_fences: 0,
            drain_acks: 0,
            drain_wait_unknown_streams: 0,
            drain_wait_unknown_nonzero_streams: 0,
            drain_wait_below_fence_streams: 0,
            stream_cursors: StreamCursorReport::default(),
            replay_frames: 0,
            replay_bytes: 0,
            queue_frames: 0,
            queue_bytes: 0,
            rotations_completed: 0,
            recoveries_completed: 0,
            socket_receive_timeouts: 0,
            late_candidate_readiness_ignored: 0,
            unneeded_resets: 0,
            candidate_warm: CandidateWarmCounts::default(),
            control_queue: ControlQueueCounts::default(),
            http_body_zstd: HttpBodyZstdCounts::default(),
            tcp_start: None,
            recovery_attempt: None,
            recovery_attempt_started_at_ms: None,
            recovery_attempt_deadline_ms: None,
            recovery_episode_deadline_ms: None,
            recovery_closed_connection_ids: Vec::new(),
            recovery_reset_reason: None,
            recovery_old_generation: None,
            recovery_old_connection_id: None,
            recovery_successor_generation: None,
            recovery_successor_connection_id: None,
            control_local_addr: None,
            active_local_addr: None,
            candidate_local_addr: None,
            fs: StreamExportCounters::default(),
            stream_auth: StreamAuthCounters::default(),
            open_refusals_sent: OpenRefusalCounts::default(),
        }
    }
}

/// Stable identifiers and negotiated values visible after DataReady.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionInfo {
    pub session_id: String,
    pub epoch: u64,
    pub generation: u64,
}

/// Observable connector lifecycle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Readiness {
    Connecting,
    ControlOpen,
    DataOpening,
    Ready(SessionInfo),
    Stopping,
    Closed { reason: String },
}

impl Readiness {
    #[must_use]
    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Ready(_))
    }
}

/// Handle for observing and stopping the foreground connector session actor.
#[derive(Clone)]
pub struct ConnectionHandle {
    transport: ConnectionTransport,
    readiness: watch::Receiver<Readiness>,
    status: watch::Receiver<ConnectionStatus>,
    lifecycle: Arc<ConnectionLifecycle>,
}

impl fmt::Debug for ConnectionHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectionHandle")
            .field("readiness", &*self.readiness.borrow())
            .field("status", &*self.status.borrow())
            .finish_non_exhaustive()
    }
}

impl ConnectionHandle {
    #[must_use]
    pub fn transport(&self) -> ConnectionTransport {
        self.transport
    }

    #[must_use]
    pub fn readiness(&self) -> watch::Receiver<Readiness> {
        self.readiness.clone()
    }

    #[must_use]
    pub fn status(&self) -> watch::Receiver<ConnectionStatus> {
        self.status.clone()
    }

    #[must_use]
    pub fn status_snapshot(&self) -> ConnectionStatus {
        self.status.borrow().clone()
    }

    pub async fn wait_ready(&mut self) -> Result<SessionInfo, CoreError> {
        loop {
            let state = self.readiness.borrow().clone();
            match state {
                Readiness::Ready(info) => return Ok(info),
                Readiness::Closed { reason } => {
                    return Err(CoreError::Transport {
                        scope: "session",
                        detail: reason,
                    });
                }
                _ => {
                    self.readiness
                        .changed()
                        .await
                        .map_err(|_| CoreError::Cancelled)?;
                }
            }
        }
    }

    pub async fn stop(&self) -> Result<(), CoreError> {
        self.lifecycle.cancellation.cancel();
        let (reply, result) = oneshot::channel();
        self.lifecycle
            .stops
            .send(reply)
            .await
            .map_err(|_| CoreError::Cancelled)?;
        result.await.map_err(|_| CoreError::Cancelled)?
    }

    pub async fn shutdown(&self) -> Result<(), CoreError> {
        self.stop().await
    }
}

/// Establish one M2 device session using validated local service descriptors,
/// a bounded [`ServiceRegistry`], and a bounded [`StatusProjection`].
pub async fn connect_session(
    options: SessionConnectOptions,
    handlers: Box<dyn ServiceRegistry>,
    status_projection: Box<dyn StatusProjection>,
) -> Result<ConnectionHandle, CoreError> {
    connect_session_noting_hello(
        options,
        handlers,
        status_projection,
        &AtomicBool::new(false),
    )
    .await
}

/// [`connect_session`], setting `hello_sent` immediately before HELLO is
/// written: from then on the relay may register this attempt, however it ends.
pub async fn connect_session_noting_hello(
    options: SessionConnectOptions,
    handlers: Box<dyn ServiceRegistry>,
    status_projection: Box<dyn StatusProjection>,
    hello_sent: &AtomicBool,
) -> Result<ConnectionHandle, CoreError> {
    m2_runtime::connect_m2(options, handlers, status_projection, hello_sent).await
}

fn configured_services(config: &SessionConfig) -> Vec<ServiceAdvertisement> {
    config
        .services
        .iter()
        .map(|(name, service)| {
            ServiceAdvertisement::new(
                name.clone(),
                match service.kind {
                    ExportKind::Echo => "echo",
                    ExportKind::HttpForward => "http-forward",
                    ExportKind::Fs => "fs",
                },
                "1",
                ["echo", "data", "fin", "ack"],
            )
        })
        .collect()
}

async fn open_socket(
    url: &Url,
    transport: impl Into<DeviceTransport>,
    ticket: Option<&str>,
    base_subprotocol: &'static str,
    max_message_size: usize,
    cancellation: &CancellationToken,
) -> Result<ClientWebSocket, CoreError> {
    open_socket_noting_refusal(
        url,
        transport,
        ticket,
        base_subprotocol,
        max_message_size,
        cancellation,
        &mut reach::Dial::default(),
    )
    .await
}

#[cfg(feature = "masque")]
async fn try_open_masque_socket(
    url: &Url,
    transport: &DeviceTransport,
    ticket: Option<&str>,
    base_subprotocol: &'static str,
    max_message_size: usize,
    dial: &mut reach::Dial,
) -> Result<Option<ClientWebSocket>, CoreError> {
    use ConnectionTransport::{Auto, Masque, MasqueH2};
    let role = match (base_subprotocol, ticket) {
        (CONTROL_SUBPROTOCOL, None) => tunnel_masque::Role::Control,
        (DATA_SUBPROTOCOL, Some(_)) => tunnel_masque::Role::Data,
        _ => return Err(CoreError::Invalid("invalid MASQUE device role or ticket")),
    };
    let host = url
        .host_str()
        .ok_or(CoreError::Invalid("relay_url has no host"))?;
    let port = url
        .port_or_known_default()
        .ok_or(CoreError::Invalid("relay_url has no port"))?;
    let modes: &[ConnectionTransport] = match transport.transport() {
        Auto if role == tunnel_masque::Role::Control => &[Masque, MasqueH2],
        Masque => &[Masque],
        MasqueH2 => &[MasqueH2],
        _ => {
            return Err(CoreError::Invalid("device transport has not been selected"));
        }
    };
    for &mode in modes {
        let result = if mode == MasqueH2 {
            tunnel_masque::connect_h2_with_profile(
                host,
                port,
                transport.tls(),
                role,
                ticket,
                max_message_size,
                tunnel_masque::H2Profile {
                    windows: transport.masque_windows,
                    congestion: transport.tcp_congestion,
                    tcp_start: transport.tcp_start.clone(),
                },
            )
            .await
        } else {
            tunnel_masque::connect_with_profile(
                host,
                port,
                transport.tls(),
                role,
                ticket,
                max_message_size,
                tunnel_masque::QuicProfile {
                    windows: transport.masque_windows,
                    congestion: transport.masque_congestion,
                    follow_network: transport.follow_network,
                },
            )
            .await
        };
        match result {
            Ok(socket) => {
                transport.pin_auto_transport(mode);
                return Ok(Some(ClientWebSocket::Masque(socket)));
            }
            Err(tunnel_masque::Error::Unavailable) if transport.transport() == Auto => continue,
            Err(error) => {
                if let tunnel_masque::Error::Refused {
                    status: status @ (429 | 503),
                    retry_after_ms,
                } = &error
                {
                    dial.not_opened = Some(
                        m2_runtime::UpgradeRefusal {
                            status: *status,
                            retry_after_ms: retry_after_ms
                                .map(|hint| hint.min(MAX_HONOURED_RETRY_AFTER_MS)),
                        }
                        .into(),
                    );
                } else if matches!(
                    error,
                    tunnel_masque::Error::Unavailable | tunnel_masque::Error::BrokenOff
                ) {
                    dial.not_opened = Some(m2_runtime::NotOpened::Unreached);
                }
                return Err(map_masque_error(error));
            }
        }
    }
    Ok(None)
}

#[cfg(feature = "masque")]
fn map_masque_error(error: tunnel_masque::Error) -> CoreError {
    match error {
        tunnel_masque::Error::Tls(error) => match classify_rustls_refusal(&error) {
            Some(TlsFailure::Refused(reason)) => CoreError::TlsRefused(reason),
            Some(TlsFailure::RelayUntrusted(reason)) => CoreError::RelayUntrusted(reason),
            Some(TlsFailure::NoCommonVersion) => CoreError::Transport {
                scope: "masque TLS handshake",
                detail: "the relay and client have no compatible TLS version".to_owned(),
            },
            Some(TlsFailure::NotCurrent { scope, detail }) => CoreError::Transport {
                scope,
                detail: detail.to_owned(),
            },
            None => CoreError::Transport {
                scope: "masque TLS handshake",
                detail: "transport failure".to_owned(),
            },
        },
        tunnel_masque::Error::Refused {
            status,
            retry_after_ms: Some(retry_after_ms),
        } if matches!(status, 429 | 503) => CoreError::RetryAfter {
            status,
            retry_after_ms: retry_after_ms.min(MAX_HONOURED_RETRY_AFTER_MS),
        },
        tunnel_masque::Error::Refused { .. } => CoreError::Transport {
            scope: "masque admission",
            detail: "the relay refused the MASQUE connection".to_owned(),
        },
        _ => CoreError::Transport {
            scope: "masque transport",
            detail: "transport failure".to_owned(),
        },
    }
}

async fn handshake_credentials(
    headers: &mut http::HeaderMap,
    transport: &DeviceTransport,
    url: &Url,
    ticket: Option<&str>,
    base_subprotocol: &str,
    deadline: tokio::time::Instant,
    cancellation: &CancellationToken,
) -> Result<bool, CoreError> {
    if let Some(ticket) = ticket {
        let value = format!("Bearer {ticket}");
        let mut header = HeaderValue::from_str(&value).map_err(|_| {
            CoreError::Protocol("attachment ticket is not a valid header value".to_owned())
        })?;
        header.set_sensitive(true);
        headers.insert(transport.attachment_ticket_header().clone(), header);
    }
    let Some(credential) = transport
        .gateway_credential(url, base_subprotocol, deadline, cancellation)
        .await?
    else {
        return Ok(false);
    };
    if credential.name == *transport.attachment_ticket_header() {
        return Err(CoreError::Invalid(
            "gateway credential header conflicts with another handshake credential",
        ));
    }
    insert_gateway_credential(headers, &credential.name, credential.value)?;
    Ok(true)
}

async fn open_socket_noting_refusal(
    url: &Url,
    transport: impl Into<DeviceTransport>,
    ticket: Option<&str>,
    base_subprotocol: &'static str,
    max_message_size: usize,
    cancellation: &CancellationToken,
    dial: &mut reach::Dial,
) -> Result<ClientWebSocket, CoreError> {
    let transport = transport.into();
    let auto_deadline = (transport.transport() == ConnectionTransport::Auto)
        .then(|| tokio::time::Instant::now() + HANDSHAKE_TIMEOUT);
    let handshake_deadline =
        auto_deadline.unwrap_or_else(|| tokio::time::Instant::now() + HANDSHAKE_TIMEOUT);
    if !matches!(transport.transport(), ConnectionTransport::WebSocket) {
        #[cfg(feature = "masque")]
        {
            let deadline = handshake_deadline;
            let attempt = try_open_masque_socket(
                url,
                &transport,
                ticket,
                base_subprotocol,
                max_message_size,
                dial,
            );
            let socket = tokio::select! {
                biased;
                ()=cancellation.cancelled()=>return Err(CoreError::Cancelled),
                result=tokio::time::timeout_at(deadline,attempt)=>result.map_err(|_| CoreError::HandshakeTimeout)??,
            };
            if let Some(socket) = socket {
                return Ok(socket);
            }
        }
        #[cfg(not(feature = "masque"))]
        {
            return Err(CoreError::Config(SessionConfigError::Invalid(
                "connection.transport requires the non-default masque feature",
            )));
        }
    }
    let subprotocol = transport.subprotocol(base_subprotocol);
    let key_proof = subprotocol != base_subprotocol;
    let mut request = url
        .as_str()
        .into_client_request()
        .map_err(|error| CoreError::Transport {
            scope: "websocket request",
            detail: sanitize_error(&error.to_string()),
        })?;
    let gateway_credential_sent = handshake_credentials(
        request.headers_mut(),
        &transport,
        url,
        ticket,
        base_subprotocol,
        handshake_deadline,
        cancellation,
    )
    .await?;
    let subprotocol_header = HeaderValue::from_static(subprotocol);
    request
        .headers_mut()
        .insert("sec-websocket-protocol", subprotocol_header);
    let mut config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default();
    config.read_buffer_size = 4 * 1024;
    config.write_buffer_size = WRITE_BATCH_BYTES;
    config.max_write_buffer_size = max_message_size.saturating_mul(2).max(64 * 1024);
    config.max_message_size = Some(max_message_size);
    config.max_frame_size = Some(max_message_size + 16);
    config.accept_unmasked_frames = false;
    let handshake = tokio::time::timeout_at(handshake_deadline, async {
        let stream = match reach::reach(url, &transport, dial).await? {
            Ok(stream) => stream,
            Err(error) => return Ok::<_, CoreError>(Err(error)),
        };
        Ok(tokio_tungstenite::client_async_with_config(request, stream, Some(config)).await)
    });
    let outcome = tokio::select! {
        _ = cancellation.cancelled() => return Err(CoreError::Cancelled),
        result = handshake => result.map_err(|_| CoreError::HandshakeTimeout)??,
    };
    if let Err(error) = &outcome {
        dial.not_opened = dial
            .not_opened
            .or_else(|| upgrade_refusal(error).map(Into::into));
    }
    let (socket, response) = outcome.map_err(|error| match tls_refusal(&error) {
        None if gateway_credential_sent && gateway_credential_denied(&error) => {
            CoreError::GatewayCredentialDenied
        }
        None if connection_limit_retry_after_ms(&error).is_some() => CoreError::ConnectionLimit {
            retry_after_ms: connection_limit_retry_after_ms(&error)
                .unwrap_or(DEFAULT_CONNECTION_LIMIT_RETRY_AFTER_MS),
        },
        None if upgrade_retry_after_ms(&error).is_some() => {
            let (status, retry_after_ms) = upgrade_retry_after_ms(&error).unwrap_or_default();
            CoreError::RetryAfter {
                status,
                retry_after_ms,
            }
        }
        None if matches!(error, tokio_tungstenite::tungstenite::Error::Http(_)) => {
            CoreError::Transport {
                scope: "websocket handshake",
                detail: "HTTP upgrade rejected".to_owned(),
            }
        }
        Some(TlsFailure::Refused(reason)) => CoreError::TlsRefused(reason),
        Some(TlsFailure::RelayUntrusted(reason)) => CoreError::RelayUntrusted(reason),
        Some(TlsFailure::NoCommonVersion) if key_proof => CoreError::TlsVersionUnsupported,
        Some(TlsFailure::NotCurrent { scope, detail }) => CoreError::Transport {
            scope,
            detail: detail.to_owned(),
        },
        None | Some(TlsFailure::NoCommonVersion) => CoreError::Transport {
            scope: "websocket handshake",
            detail: sanitize_error(&error.to_string()),
        },
    })?;
    #[cfg(feature = "masque")]
    let mut socket = ClientWebSocket::from(socket);
    #[cfg(not(feature = "masque"))]
    let mut socket = socket;
    let selected_protocol = response
        .headers()
        .get("sec-websocket-protocol")
        .and_then(|value| value.to_str().ok());
    if selected_protocol != Some(subprotocol) {
        return Err(CoreError::Protocol(format!(
            "relay did not select required WebSocket subprotocol {subprotocol}"
        )));
    }
    transport
        .prove(&mut socket, base_subprotocol, ticket, cancellation)
        .await?;
    #[cfg(feature = "masque")]
    transport.pin_auto_transport(ConnectionTransport::WebSocket);
    Ok(socket)
}

fn insert_gateway_credential(
    headers: &mut HeaderMap,
    name: &http::HeaderName,
    value: HeaderValue,
) -> Result<(), CoreError> {
    if headers.contains_key(name) {
        return Err(CoreError::Invalid(
            "gateway credential would replace a reserved handshake header",
        ));
    }
    headers.insert(name.clone(), value);
    Ok(())
}

fn gateway_credential_denied(error: &tokio_tungstenite::tungstenite::Error) -> bool {
    matches!(
        error,
        tokio_tungstenite::tungstenite::Error::Http(response)
            if matches!(
                response.status(),
                http::StatusCode::UNAUTHORIZED | http::StatusCode::FORBIDDEN
            ) && response.headers().get(GATEWAY_CREDENTIAL_DENIAL_HEADER)
                .is_some_and(|value| value.as_bytes() == GATEWAY_CREDENTIAL_DENIAL_VALUE.as_bytes())
    )
}

type TcpPath = (std::net::SocketAddr, std::net::IpAddr);

fn tcp_path(socket: &ClientWebSocket) -> Option<TcpPath> {
    #[cfg(feature = "masque")]
    let socket = match socket {
        ClientWebSocket::WebSocket(socket) => socket,
        ClientWebSocket::Masque(socket) => return socket.tcp_path(),
    };
    let tcp = match socket.get_ref() {
        MaybeTlsStream::Plain(stream) => stream,
        MaybeTlsStream::Rustls(stream) => stream.get_ref().0,
        _ => return None,
    };
    Some((tcp.peer_addr().ok()?, tcp.local_addr().ok()?.ip()))
}

#[cfg(target_os = "linux")]
fn choose_tcp_congestion(
    tcp: &tokio::net::TcpStream,
    choice: tunnel_protocol::congestion::TcpCongestion,
) {
    if let Some(name) = choice.kernel_name() {
        let _ = socket2::SockRef::from(tcp).set_tcp_congestion(name.as_bytes());
    }
}

#[cfg(not(target_os = "linux"))]
fn choose_tcp_congestion(_: &tokio::net::TcpStream, _: tunnel_protocol::congestion::TcpCongestion) {
}

async fn ask_for_a_sign_of_life(
    socket: &mut ClientWebSocket,
    cancellation: &CancellationToken,
) -> Result<(), CoreError> {
    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let ping = send_message(socket, Message::Ping(Default::default()), "control ping");
    while_connecting(ping, deadline, cancellation).await
}

async fn send_message(
    socket: &mut ClientWebSocket,
    message: Message,
    scope: &'static str,
) -> Result<(), CoreError> {
    socket
        .send(message)
        .await
        .map_err(|error| CoreError::Transport {
            scope,
            detail: sanitize_error(&error.to_string()),
        })
}

async fn while_connecting(
    write: impl Future<Output = Result<(), CoreError>>,
    deadline: tokio::time::Instant,
    cancellation: &CancellationToken,
) -> Result<(), CoreError> {
    tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(CoreError::Cancelled),
        written = write => written,
        () = tokio::time::sleep_until(deadline) => Err(CoreError::HandshakeTimeout),
    }
}

async fn send_control_direct(
    socket: &mut ClientWebSocket,
    message: &ControlMessage,
) -> Result<(), CoreError> {
    let bytes = encode_control(message).map_err(|error| CoreError::Protocol(error.to_string()))?;
    let text = String::from_utf8(bytes)
        .map_err(|_| CoreError::Protocol("control codec produced non-UTF-8 JSON".to_owned()))?;
    send_message(socket, Message::Text(text.into()), "control write").await
}

/// Test helper for verifying `WELCOME` protocol-major handling on a raw
/// WebSocket stream from sibling workspace crates.
#[doc(hidden)]
pub async fn receive_welcome_stream(
    socket: WebSocketStream<MaybeTlsStream<StartStream>>,
    hello_message_id: &str,
    cancellation: &CancellationToken,
) -> Result<Welcome, CoreError> {
    let mut socket = ClientWebSocket::from(socket);
    receive_welcome(&mut socket, hello_message_id, cancellation).await
}

async fn receive_welcome(
    socket: &mut ClientWebSocket,
    hello_message_id: &str,
    cancellation: &CancellationToken,
) -> Result<Welcome, CoreError> {
    let deadline = tokio::time::sleep(HANDSHAKE_TIMEOUT);
    tokio::pin!(deadline);
    loop {
        let next = tokio::select! {
            _ = &mut deadline => return Err(CoreError::HandshakeTimeout),
            _ = cancellation.cancelled() => return Err(CoreError::Cancelled),
            item = socket.next() => item,
        };
        match next {
            Some(Ok(Message::Text(text))) => {
                let message = decode_control(text.as_bytes())
                    .map_err(|error| CoreError::Protocol(error.to_string()))?;
                match message {
                    ControlMessage::Welcome(welcome) => {
                        if welcome.reply_to != hello_message_id {
                            return Err(CoreError::Protocol(
                                "WELCOME reply_to does not match HELLO".to_owned(),
                            ));
                        }
                        if welcome.protocol_major != PROTOCOL_MAJOR {
                            return Err(CoreError::ProtocolUnsupported(format!(
                                "relay selected unsupported protocol major {}",
                                welcome.protocol_major
                            )));
                        }
                        return Ok(welcome);
                    }
                    ControlMessage::Ping(ping) => {
                        let pong = ControlMessage::Pong(Pong::new(
                            message_id(),
                            ping.message_id,
                            ping.session_id,
                            ping.epoch,
                            ping.nonce,
                        ));
                        let pong = send_control_direct(socket, &pong);
                        while_connecting(pong, deadline.deadline(), cancellation).await?;
                    }
                    other => {
                        return Err(CoreError::Protocol(format!(
                            "expected WELCOME, received {}",
                            other.kind_name()
                        )));
                    }
                }
            }
            Some(Ok(Message::Ping(payload))) => {
                let pong = send_message(socket, Message::Pong(payload), "control pong");
                while_connecting(pong, deadline.deadline(), cancellation).await?;
            }
            Some(Ok(Message::Close(Some(frame)))) => {
                if let Some(error) = classify_initial_control_close(&frame) {
                    return Err(error);
                }
                return Err(CoreError::Transport {
                    scope: "control handshake",
                    detail: "relay closed the control socket".to_owned(),
                });
            }
            Some(Ok(Message::Close(_))) | None => {
                return Err(CoreError::Transport {
                    scope: "control handshake",
                    detail: "relay closed the control socket".to_owned(),
                });
            }
            Some(Ok(Message::Binary(_))) => {
                return Err(CoreError::Protocol(
                    "binary message on control socket".to_owned(),
                ));
            }
            Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => {}
            Some(Err(error)) => {
                return Err(CoreError::Transport {
                    scope: "control read",
                    detail: sanitize_error(&error.to_string()),
                });
            }
        }
    }
}

fn classify_initial_control_close(frame: &CloseFrame) -> Option<CoreError> {
    if frame.code == CloseCode::from(CONTROL_OWNER_BUSY_CLOSE_CODE)
        && &*frame.reason == CONTROL_OWNER_BUSY_CLOSE_REASON
    {
        return Some(CoreError::OwnerBusy);
    }
    if frame.code == CloseCode::from(CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_CODE)
        && &*frame.reason == CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_REASON
    {
        return Some(CoreError::ProtocolUnsupported(format!(
            "the relay refused this client's protocol major {PROTOCOL_MAJOR} \
             ({CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_REASON}); upgrade tunnel-exit-node or the \
             relay so they share a protocol major; retrying will not help"
        )));
    }
    (frame.code == CloseCode::from(CONTROL_IDENTITY_REJECTED_CLOSE_CODE)
        && &*frame.reason == CONTROL_IDENTITY_REJECTED_CLOSE_REASON)
        .then_some(CoreError::RelayRefusedIdentity)
}

async fn receive_data_ready(
    socket: &mut ClientWebSocket,
    cancellation: &CancellationToken,
) -> Result<DataReady, CoreError> {
    let deadline = tokio::time::sleep(HANDSHAKE_TIMEOUT);
    tokio::pin!(deadline);
    loop {
        let next = tokio::select! {
            _ = &mut deadline => return Err(CoreError::HandshakeTimeout),
            _ = cancellation.cancelled() => return Err(CoreError::Cancelled),
            item = socket.next() => item,
        };
        match next {
            Some(Ok(Message::Text(text))) => {
                let message = decode_control(text.as_bytes())
                    .map_err(|error| CoreError::Protocol(error.to_string()))?;
                match message {
                    ControlMessage::DataReady(ready) => return Ok(ready),
                    ControlMessage::Ping(ping) => {
                        let pong = ControlMessage::Pong(Pong::new(
                            message_id(),
                            ping.message_id,
                            ping.session_id,
                            ping.epoch,
                            ping.nonce,
                        ));
                        let pong = send_control_direct(socket, &pong);
                        while_connecting(pong, deadline.deadline(), cancellation).await?;
                    }
                    ControlMessage::Rejected(_) => {
                        return Err(CoreError::Transport {
                            scope: "data attachment",
                            detail: "relay ended the session before DATA_READY".to_owned(),
                        });
                    }
                    other => {
                        return Err(CoreError::Protocol(format!(
                            "expected DATA_READY, received {}",
                            other.kind_name()
                        )));
                    }
                }
            }
            Some(Ok(Message::Ping(payload))) => {
                let pong = send_message(socket, Message::Pong(payload), "control pong");
                while_connecting(pong, deadline.deadline(), cancellation).await?;
            }
            Some(Ok(Message::Close(_))) | None => {
                return Err(CoreError::Transport {
                    scope: "data attachment",
                    detail: "relay closed the control socket before DATA_READY".to_owned(),
                });
            }
            Some(Ok(Message::Binary(_))) => {
                return Err(CoreError::Protocol(
                    "binary message on control socket".to_owned(),
                ));
            }
            Some(Ok(Message::Pong(_))) | Some(Ok(Message::Frame(_))) => {}
            Some(Err(error)) => {
                return Err(CoreError::Transport {
                    scope: "control read",
                    detail: sanitize_error(&error.to_string()),
                });
            }
        }
    }
}

pub(crate) fn data_url_for(control: &Url) -> Url {
    let mut url = control.clone();
    let path = control.path();
    let replacement = if let Some(prefix) = path.strip_suffix("/control") {
        format!("{prefix}/data")
    } else if path.ends_with('/') {
        format!("{path}data")
    } else {
        format!("{path}/data")
    };
    url.set_path(&replacement);
    url.set_query(None);
    url.set_fragment(None);
    url
}

struct QueueBudget {
    bytes: AtomicUsize,
    maximum: usize,
    carrier_drained: tokio::sync::Notify,
}

impl QueueBudget {
    fn new(maximum: usize) -> Self {
        Self {
            bytes: AtomicUsize::new(0),
            maximum,
            carrier_drained: tokio::sync::Notify::new(),
        }
    }

    fn current(&self) -> usize {
        self.bytes.load(Ordering::Acquire)
    }

    fn reserve(self: &Arc<Self>, bytes: usize) -> Result<(), CoreError> {
        if bytes > self.maximum {
            return Err(CoreError::QueueLimit);
        }
        let mut current = self.bytes.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(bytes) else {
                return Err(CoreError::QueueLimit);
            };
            if next > self.maximum {
                return Err(CoreError::QueueLimit);
            }
            match self.bytes.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(observed) => current = observed,
            }
        }
    }

    fn release(&self, bytes: usize) {
        self.bytes.fetch_sub(bytes, Ordering::AcqRel);
    }
}

struct QueuedMessage {
    message: Message,
    bytes: usize,
    budget: Arc<QueueBudget>,
    deadline: Option<DualDeadline>,
    droppable: bool,
}

impl Drop for QueuedMessage {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}

#[derive(Clone)]
struct OutboundQueue {
    sender: mpsc::Sender<QueuedMessage>,
    budget: Arc<QueueBudget>,
}

impl OutboundQueue {
    fn new(max_frames: usize, maximum_bytes: usize) -> (Self, mpsc::Receiver<QueuedMessage>) {
        let (sender, receiver) = mpsc::channel(max_frames.max(1));
        (
            Self {
                sender,
                budget: Arc::new(QueueBudget::new(maximum_bytes)),
            },
            receiver,
        )
    }

    #[cfg(test)]
    fn try_send(&self, message: Message) -> Result<(), CoreError> {
        self.try_send_with_deadline(message, None)
    }

    fn try_send_with_deadline(
        &self,
        message: Message,
        deadline: Option<DualDeadline>,
    ) -> Result<(), CoreError> {
        self.try_queue(message, deadline, false)
    }

    fn try_send_unless_late(
        &self,
        message: Message,
        deadline: DualDeadline,
    ) -> Result<(), CoreError> {
        self.try_queue(message, Some(deadline), true)
    }

    fn try_queue(
        &self,
        message: Message,
        deadline: Option<DualDeadline>,
        droppable: bool,
    ) -> Result<(), CoreError> {
        let bytes = message_size(&message);
        self.budget.reserve(bytes)?;
        let item = QueuedMessage {
            message,
            bytes,
            budget: self.budget.clone(),
            deadline,
            droppable,
        };
        self.sender.try_send(item).map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => CoreError::QueueLimit,
            mpsc::error::TrySendError::Closed(_) => CoreError::Transport {
                scope: "writer",
                detail: "writer stopped".to_owned(),
            },
        })
    }

    fn try_send_pair(
        &self,
        first: Message,
        first_deadline: Option<DualDeadline>,
        second: Message,
        second_deadline: Option<DualDeadline>,
    ) -> Result<(), CoreError> {
        let first_bytes = message_size(&first);
        let second_bytes = message_size(&second);
        let total_bytes = first_bytes
            .checked_add(second_bytes)
            .ok_or(CoreError::QueueLimit)?;
        self.budget.reserve(total_bytes)?;
        let mut permits = match self.sender.try_reserve_many(2) {
            Ok(permits) => permits,
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.budget.release(total_bytes);
                return Err(CoreError::QueueLimit);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.budget.release(total_bytes);
                return Err(CoreError::Transport {
                    scope: "writer",
                    detail: "writer stopped".to_owned(),
                });
            }
        };
        let first_permit = permits.next().ok_or_else(|| {
            self.budget.release(total_bytes);
            CoreError::QueueLimit
        })?;
        let second_permit = permits.next().ok_or_else(|| {
            self.budget.release(total_bytes);
            CoreError::QueueLimit
        })?;
        first_permit.send(QueuedMessage {
            message: first,
            bytes: first_bytes,
            budget: self.budget.clone(),
            deadline: first_deadline,
            droppable: false,
        });
        second_permit.send(QueuedMessage {
            message: second,
            bytes: second_bytes,
            budget: self.budget.clone(),
            deadline: second_deadline,
            droppable: false,
        });
        Ok(())
    }
}

struct WriterFailure;

async fn writer_loop(
    mut sink: ClientSink,
    mut receiver: mpsc::Receiver<QueuedMessage>,
    failure: mpsc::Sender<WriterFailure>,
    cancellation: CancellationToken,
    _test_gate: Option<WriterTestGate>,
) -> Result<(), CoreError> {
    loop {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => {
                close_writer_sink(sink).await;
                return Ok(());
            }
            item = receiver.recv() => {
                let Some(item) = item else {
                    close_writer_sink(sink).await;
                    return Ok(());
                };
                #[cfg(test)]
                if let Some(gate) = _test_gate.as_ref()
                    && gate
                        .block_once
                        .swap(false, std::sync::atomic::Ordering::AcqRel)
                {
                    gate.entered.notify_one();
                    let cancelled = tokio::select! {
                        biased;
                        _ = gate.release.notified() => false,
                        _ = cancellation.cancelled() => true,
                    };
                    if cancelled {
                        return Ok(());
                    }
                }
                if item.deadline.is_some_and(DualDeadline::expired) {
                    if item.droppable {
                        continue;
                    }
                    let _ = failure.send(WriterFailure).await;
                    return Err(CoreError::AuthorizationExpired);
                }
                if let Err(error) = send_writer_message(&mut sink, item.message.clone(), &cancellation).await {
                    if !matches!(&error, &CoreError::Cancelled) {
                        let _ = failure.send(WriterFailure).await;
                    }
                    return Err(error);
                }
            }
        }
    }
}

async fn send_writer_message(
    sink: &mut ClientSink,
    message: Message,
    cancellation: &CancellationToken,
) -> Result<(), CoreError> {
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => Err(CoreError::Cancelled),
        result = tokio::time::timeout(WRITER_WRITE_TIMEOUT, sink.send(message)) => {
            match result {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => Err(CoreError::Transport {
                    scope: "writer",
                    detail: sanitize_error(&error.to_string()),
                }),
                Err(_) => Err(CoreError::Transport {
                    scope: "writer",
                    detail: "writer send deadline exceeded".to_owned(),
                }),
            }
        }
    }
}

async fn close_writer_sink(mut sink: ClientSink) {
    let _ = tokio::time::timeout(WRITER_CLOSE_TIMEOUT, sink.close()).await;
}

/// A fail-closed deadline held against both clocks available to a desktop
/// process.
#[derive(Clone, Copy, Debug)]
struct DualDeadline {
    started: Instant,
    started_wall: SystemTime,
    monotonic: Instant,
    wall: SystemTime,
}

impl DualDeadline {
    fn new(started: Instant, started_wall: SystemTime, duration: Duration) -> Option<Self> {
        Some(Self {
            started,
            started_wall,
            monotonic: started.checked_add(duration)?,
            wall: started_wall.checked_add(duration)?,
        })
    }

    fn shorten(self, duration: Duration) -> Option<Self> {
        Some(Self {
            started: self.started,
            started_wall: self.started_wall,
            monotonic: self.monotonic.min(self.started.checked_add(duration)?),
            wall: self.wall.min(self.started_wall.checked_add(duration)?),
        })
    }

    fn min(self, other: Self) -> Self {
        Self {
            started: self.started,
            started_wall: self.started_wall,
            monotonic: self.monotonic.min(other.monotonic),
            wall: self.wall.min(other.wall),
        }
    }

    fn expired_at(self, monotonic_now: Instant, wall_now: SystemTime) -> bool {
        monotonic_now >= self.monotonic
            || wall_now.duration_since(self.started_wall).is_err()
            || wall_now >= self.wall
    }

    fn expired(self) -> bool {
        self.expired_at(Instant::now(), SystemTime::now())
    }

    fn remaining(self, monotonic_now: Instant) -> Duration {
        self.monotonic.saturating_duration_since(monotonic_now)
    }
}

#[derive(Clone, Debug)]
struct AuthContext {
    challenge_id: String,
    nonce: String,
    permission_digest: String,
    grant_revision: u64,
    deadline: DualDeadline,
    operation_deadline: DualDeadline,
    state: AuthLifecycle,
}

impl AuthContext {
    fn transition(&mut self, event: AuthEvent) -> Result<(), IllegalAuthTransition> {
        self.state.transition(event)
    }

    fn awaiting_first_grant(&self) -> bool {
        self.state == AuthLifecycle::unconfirmed()
    }

    fn confirmed(&self) -> bool {
        self.state.confirmed()
    }

    fn refresh_in_flight(&self) -> bool {
        self.state.refresh_in_flight()
    }

    fn refreshing(&self) -> bool {
        self.state.refreshing()
    }

    fn invalidated(&self) -> bool {
        self.state.invalidated()
    }

    fn is_current(&self) -> bool {
        self.state.is_current()
    }
}

mod auth_lifecycle {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum AuthState {
        Unconfirmed,
        Confirmed,
        Refreshing,
        Invalidated { was_confirmed: bool },
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum AuthEvent {
        Confirm,
        Refresh,
        Invalidate,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) struct IllegalAuthTransition {
        pub(crate) from: AuthState,
        pub(crate) event: AuthEvent,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) struct AuthLifecycle(AuthState);

    impl AuthLifecycle {
        pub(crate) fn unconfirmed() -> Self {
            Self(AuthState::Unconfirmed)
        }

        #[cfg(test)]
        pub(crate) fn state(self) -> AuthState {
            self.0
        }

        pub(crate) fn transition(&mut self, event: AuthEvent) -> Result<(), IllegalAuthTransition> {
            self.0 = match (self.0, event) {
                (AuthState::Unconfirmed | AuthState::Refreshing, AuthEvent::Confirm) => {
                    AuthState::Confirmed
                }
                (AuthState::Confirmed, AuthEvent::Refresh) => AuthState::Refreshing,
                (AuthState::Confirmed, AuthEvent::Invalidate) => AuthState::Invalidated {
                    was_confirmed: true,
                },
                (AuthState::Unconfirmed | AuthState::Refreshing, AuthEvent::Invalidate) => {
                    AuthState::Invalidated {
                        was_confirmed: false,
                    }
                }
                (from, event) => return Err(IllegalAuthTransition { from, event }),
            };
            Ok(())
        }

        pub(crate) fn confirmed(self) -> bool {
            matches!(
                self.0,
                AuthState::Confirmed
                    | AuthState::Invalidated {
                        was_confirmed: true
                    }
            )
        }

        pub(crate) fn refresh_in_flight(self) -> bool {
            matches!(
                self.0,
                AuthState::Unconfirmed
                    | AuthState::Refreshing
                    | AuthState::Invalidated {
                        was_confirmed: false
                    }
            )
        }

        pub(crate) fn refreshing(self) -> bool {
            self.0 == AuthState::Refreshing
        }

        pub(crate) fn invalidated(self) -> bool {
            matches!(self.0, AuthState::Invalidated { .. })
        }

        pub(crate) fn is_current(self) -> bool {
            self.0 == AuthState::Confirmed
        }
    }
}
use auth_lifecycle::{AuthEvent, AuthLifecycle, IllegalAuthTransition};

#[derive(Debug)]
enum BufferedInput {
    Data(Vec<u8>),
    EchoSuffix(Box<m2_runtime::DeferredOutput>),
    Fin,
}

fn session_failure_result(cancellation_requested: bool, error: CoreError) -> Result<(), CoreError> {
    if cancellation_requested {
        Ok(())
    } else {
        Err(error)
    }
}

fn message_size(message: &Message) -> usize {
    match message {
        Message::Text(text) => text.len(),
        Message::Binary(bytes) => bytes.len(),
        Message::Ping(bytes) | Message::Pong(bytes) => bytes.len(),
        Message::Close(Some(frame)) => frame.reason.len() + 2,
        Message::Close(None) | Message::Frame(_) => 0,
    }
}

fn message_id() -> String {
    Uuid::new_v4().to_string()
}

pub(crate) fn jitter_random() -> u64 {
    Uuid::new_v4().as_u64_pair().0
}

pub const DEVICE_CERTIFICATE_NOT_CURRENT_SCOPE: &str = "device certificate validity";
pub const DEVICE_KEY_PROOF_UNEXPECTED_SCOPE: &str = "device key proof exchange";
pub const DEVICE_SOCKET_SILENT_SCOPE: &str = "device socket receive deadline";
pub const NETWORK_CHANGED: &str = "this host changed network";
pub const HOST_SLEPT: &str = "this host slept";
pub const RELAY_STOPPING_SCOPE: &str = "the relay is stopping; control read";
pub const RELAY_LET_GO_SCOPE: &str = "the relay let this device go; control read";
pub const LET_GO_SPREAD: Duration = Duration::from_millis(200);
pub const STREAM_FORGET_PROOF_SCOPE: &str = "stream forget proof";
pub const STREAM_FORGET_PROOF_EXPIRED: &str =
    "STREAM_FORGET terminal proof did not converge before its deadline";
pub const RELAY_CERTIFICATE_NOT_CURRENT_SCOPE: &str = "relay certificate validity";
pub const AUTHORIZATION_EXPIRED_MESSAGE: &str = "a stream's authorization window lapsed before \
its frame was written, so the session was restarted; this is usually a stalled or congested \
data path";

enum TlsFailure {
    Refused(&'static str),
    RelayUntrusted(&'static str),
    NotCurrent {
        scope: &'static str,
        detail: &'static str,
    },
    NoCommonVersion,
}

const KEY_PROOF_REQUIRES_TLS_1_3: &str =
    "the relay's TLS endpoint does not support TLS 1.3, which the key-proof profile requires";

pub const DEFAULT_CONNECTION_LIMIT_RETRY_AFTER_MS: u64 = 1_000;
pub const MAX_HONOURED_RETRY_AFTER_MS: u64 = 300_000;

fn connection_limit_retry_after_ms(error: &tokio_tungstenite::tungstenite::Error) -> Option<u64> {
    let tokio_tungstenite::tungstenite::Error::Http(response) = error else {
        return None;
    };
    if response.status() != http::StatusCode::SERVICE_UNAVAILABLE {
        return None;
    }
    let body = response
        .body()
        .as_deref()
        .and_then(|body| serde_json::from_slice::<serde_json::Value>(body).ok());
    let header_ms = response
        .headers()
        .get(http::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse::<u64>().ok())
        .map(|seconds| seconds.saturating_mul(1_000));
    let named = body.as_ref().and_then(|body| {
        body.get("code")
            .or_else(|| body.get("error").and_then(|error| error.get("code")))
            .and_then(|code| code.as_str())
    });
    match named {
        Some("CONNECTION_LIMIT") => {}
        Some(_) => return None,
        None if header_ms.is_some() => {}
        None => return None,
    }
    let hinted = body
        .as_ref()
        .and_then(|body| body.get("retry_after_ms"))
        .and_then(serde_json::Value::as_u64)
        .or(header_ms)
        .unwrap_or(DEFAULT_CONNECTION_LIMIT_RETRY_AFTER_MS);
    Some(hinted.min(MAX_HONOURED_RETRY_AFTER_MS))
}

fn upgrade_refusal(
    error: &tokio_tungstenite::tungstenite::Error,
) -> Option<m2_runtime::UpgradeRefusal> {
    let tokio_tungstenite::tungstenite::Error::Http(response) = error else {
        return None;
    };
    let status = response.status();
    (status == http::StatusCode::TOO_MANY_REQUESTS
        || status == http::StatusCode::SERVICE_UNAVAILABLE)
        .then(|| m2_runtime::UpgradeRefusal {
            status: status.as_u16(),
            retry_after_ms: connection_limit_retry_after_ms(error)
                .or_else(|| upgrade_retry_after_ms(error).map(|(_, delay)| delay)),
        })
}

fn upgrade_retry_after_ms(error: &tokio_tungstenite::tungstenite::Error) -> Option<(u16, u64)> {
    let tokio_tungstenite::tungstenite::Error::Http(response) = error else {
        return None;
    };
    let status = response.status();
    if status != http::StatusCode::TOO_MANY_REQUESTS
        && status != http::StatusCode::SERVICE_UNAVAILABLE
    {
        return None;
    }
    let seconds = response
        .headers()
        .get(http::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .map(|value| value.parse::<u64>().unwrap_or(u64::MAX))?;
    Some((
        status.as_u16(),
        seconds
            .saturating_mul(1_000)
            .min(MAX_HONOURED_RETRY_AFTER_MS),
    ))
}

fn tls_refusal(error: &tokio_tungstenite::tungstenite::Error) -> Option<TlsFailure> {
    use tokio_tungstenite::tungstenite::{Error as WsError, error::TlsError};
    let rustls_error: &rustls::Error = match error {
        WsError::Tls(TlsError::Rustls(error)) => error,
        WsError::Io(error) => error.get_ref()?.downcast_ref::<rustls::Error>()?,
        _ => return None,
    };
    classify_rustls_refusal(rustls_error)
}

fn classify_rustls_refusal(error: &rustls::Error) -> Option<TlsFailure> {
    use rustls::{AlertDescription as Alert, CertificateError as Cert};
    let refused = |reason| Some(TlsFailure::Refused(reason));
    let untrusted = |reason| Some(TlsFailure::RelayUntrusted(reason));
    let relay_not_current = |detail| {
        Some(TlsFailure::NotCurrent {
            scope: RELAY_CERTIFICATE_NOT_CURRENT_SCOPE,
            detail,
        })
    };
    match error {
        rustls::Error::InvalidCertificate(reason) => match reason {
            Cert::UnknownIssuer => untrusted(
                "the relay's certificate was refused: unknown issuer (check credentials.server_ca)",
            ),
            Cert::BadSignature => untrusted("the relay's certificate was refused: bad signature"),
            Cert::Revoked => untrusted("the relay's certificate was refused: revoked"),
            Cert::NotValidForName | Cert::NotValidForNameContext { .. } => {
                untrusted("the relay's certificate was refused: not valid for the relay_url host")
            }
            Cert::InvalidPurpose | Cert::InvalidPurposeContext { .. } => untrusted(
                "the relay's certificate was refused: not valid for server authentication",
            ),
            Cert::Expired | Cert::ExpiredContext { .. } => relay_not_current(
                "the relay's certificate is expired on this host's clock: the relay's certificate needs renewing, or this host's clock is ahead; retrying",
            ),
            Cert::NotValidYet | Cert::NotValidYetContext { .. } => relay_not_current(
                "the relay's certificate is not yet valid on this host's clock: this host's clock is likely behind; retrying",
            ),
            _ => None,
        },
        rustls::Error::AlertReceived(alert) => match alert {
            Alert::UnknownCA => refused(
                "the relay refused this device's certificate: unknown CA (the relay does not trust its issuer)",
            ),
            Alert::BadCertificate => {
                refused("the relay refused this device's certificate: bad certificate")
            }
            Alert::UnsupportedCertificate => {
                refused("the relay refused this device's certificate: unsupported certificate")
            }
            Alert::CertificateRevoked => {
                refused("the relay refused this device's certificate: revoked")
            }
            Alert::CertificateUnknown => {
                refused("the relay refused this device's certificate: certificate unknown")
            }
            Alert::CertificateRequired => {
                refused("the relay refused the connection: a device certificate is required")
            }
            Alert::CertificateExpired => Some(TlsFailure::NotCurrent {
                scope: DEVICE_CERTIFICATE_NOT_CURRENT_SCOPE,
                detail: "the relay refused this device's certificate as expired or not yet valid on the relay's clock",
            }),
            Alert::ProtocolVersion => Some(TlsFailure::NoCommonVersion),
            _ => None,
        },
        rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig
            | rustls::PeerIncompatible::ServerDoesNotSupportTls12Or13,
        ) => Some(TlsFailure::NoCommonVersion),
        _ => None,
    }
}

fn sanitize_error(error: &str) -> String {
    let _ = error;
    "transport failure".to_owned()
}

pub const MAX_PROTOCOL_MESSAGE_CHARS: usize = 256;

#[must_use]
pub fn bounded_peer_text(text: &str) -> String {
    let mut bounded = String::with_capacity(text.len().min(MAX_PROTOCOL_MESSAGE_CHARS));
    let mut characters = text.chars();
    for character in characters.by_ref().take(MAX_PROTOCOL_MESSAGE_CHARS - 3) {
        bounded.push(if matches!(character, ' '..='~') {
            character
        } else {
            '?'
        });
    }
    let rest: Vec<char> = characters.take(4).collect();
    if rest.len() > 3 {
        bounded.push_str("...");
    } else {
        bounded.extend(rest.into_iter().map(|character| {
            if matches!(character, ' '..='~') {
                character
            } else {
                '?'
            }
        }));
    }
    bounded
}

#[must_use]
pub fn safe_barrier_detail(detail: &str) -> &'static str {
    match detail {
        "carrier disappeared before barrier completion" => {
            "carrier disappeared before barrier completion"
        }
        "data writer stopped before barrier completion" => {
            "data writer stopped before barrier completion"
        }
        _ => "bounded barrier state failure",
    }
}

#[must_use]
pub fn safe_rotation_detail(detail: &str) -> String {
    let (base, metadata) = detail
        .split_once("; recovery_trigger=")
        .map_or((detail, None), |(base, metadata)| (base, Some(metadata)));
    let (base, bare_attempt) = match (metadata, base.split_once("; recovery_attempt=")) {
        (None, Some((base, attempt))) => (base, Some(attempt)),
        _ => (base, None),
    };
    let safe_base = match base {
        "candidate abort owner decision not received before overlap deadline" => {
            "owner abort decision deadline expired".to_owned()
        }
        "rotation deadline requires retained recovery" => "retained recovery required".to_owned(),
        "rotation state closed" => "rotation reached terminal state".to_owned(),
        "recovery episode deadline expired" => "recovery episode deadline expired".to_owned(),
        "recovery candidate phase deadline expired" => {
            "recovery candidate phase deadline expired".to_owned()
        }
        "control socket closed during retained recovery" => {
            "control socket closed during retained recovery".to_owned()
        }
        _ => "bounded rotation state failure".to_owned(),
    };
    let Some(metadata) = metadata else {
        return match bare_attempt.map(str::parse::<u64>) {
            Some(Ok(attempt)) if (1..=3).contains(&attempt) => {
                format!("{safe_base}; recovery_attempt={attempt}")
            }
            _ => safe_base,
        };
    };
    let Some((trigger, metadata)) = metadata.split_once("; recovery_role=") else {
        return safe_base;
    };
    let Some((role, generation)) = metadata.split_once("; recovery_generation=") else {
        return safe_base;
    };
    let (generation, attempt) = generation
        .split_once("; recovery_attempt=")
        .map_or((generation, None), |(generation, attempt)| {
            (generation, Some(attempt))
        });
    let attempt = match attempt {
        None => None,
        Some(attempt) => match attempt.parse::<u64>() {
            Ok(attempt) if (1..=3).contains(&attempt) => Some(attempt),
            _ => return safe_base,
        },
    };
    let trigger = match trigger {
        "data_writer_failed"
        | "data_reader_closed"
        | "data_writer_closed"
        | "owner_recovery_begin" => trigger,
        _ => return safe_base,
    };
    let role = match role {
        "active"
        | "candidate"
        | "retiring"
        | "pending_candidate"
        | "pending_candidate_close"
        | "recovery_closed"
        | "unknown" => role,
        _ => return safe_base,
    };
    let Ok(generation) = generation.parse::<u64>() else {
        return safe_base;
    };
    let mut message = format!(
        "{safe_base}; recovery_trigger={trigger}; recovery_role={role}; recovery_generation={generation}"
    );
    if let Some(attempt) = attempt {
        message.push_str(&format!("; recovery_attempt={attempt}"));
    }
    message
}

/// Errors returned by the core M2 session runtime. Display text is safe for
/// diagnostics; it never includes credentials, payloads, or query strings.
#[derive(Debug)]
pub enum CoreError {
    Config(SessionConfigError),
    RelayRefusedIdentity,
    RelayRefusedKeyProof,
    KeyProofSigning(String),
    Invalid(&'static str),
    Protocol(String),
    ProtocolUnsupported(String),
    Transport {
        scope: &'static str,
        detail: String,
    },
    OwnerBusy,
    TlsRefused(&'static str),
    RelayUntrusted(&'static str),
    TlsVersionUnsupported,
    /// A configured gateway explicitly rejected its credential with 401/403.
    GatewayCredentialDenied,
    ConnectionLimit {
        retry_after_ms: u64,
    },
    RetryAfter {
        status: u16,
        retry_after_ms: u64,
    },
    HandshakeTimeout,
    AuthorizationExpired,
    QueueLimit,
    OpenRetentionFull,
    Cancelled,
    SupervisorPanicked,
}

impl CoreError {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Config(_) => "INVALID_CONFIG",
            Self::RelayRefusedIdentity
            | Self::RelayRefusedKeyProof
            | Self::KeyProofSigning(_)
            | Self::TlsRefused(_)
            | Self::GatewayCredentialDenied => "CREDENTIAL_ERROR",
            Self::Invalid(_) => "INVALID_INVOCATION",
            Self::Protocol(_) | Self::ProtocolUnsupported(_) => "PROTOCOL_ERROR",
            Self::Transport { .. } | Self::ConnectionLimit { .. } | Self::RetryAfter { .. } => {
                "TRANSPORT_ERROR"
            }
            Self::OwnerBusy => "OWNER_BUSY",
            Self::RelayUntrusted(_) => "RELAY_UNTRUSTED",
            Self::TlsVersionUnsupported => "TLS_VERSION_UNSUPPORTED",
            Self::HandshakeTimeout => "DEADLINE_EXCEEDED",
            Self::AuthorizationExpired => "AUTHORIZATION_STALE",
            Self::QueueLimit | Self::OpenRetentionFull => "RESOURCE_EXHAUSTED",
            Self::Cancelled => "CANCELLED",
            Self::SupervisorPanicked => "SUPERVISOR_FAILED",
        }
    }

    #[must_use]
    pub fn retryable(&self) -> bool {
        matches!(
            self,
            Self::Transport { .. }
                | Self::ConnectionLimit { .. }
                | Self::RetryAfter { .. }
                | Self::RelayUntrusted(_)
                | Self::TlsVersionUnsupported
                | Self::HandshakeTimeout
                | Self::OpenRetentionFull
        )
    }

    #[must_use]
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::ConnectionLimit { retry_after_ms } | Self::RetryAfter { retry_after_ms, .. } => {
                Some(Duration::from_millis(*retry_after_ms))
            }
            _ => None,
        }
    }

    fn safe_message(&self) -> String {
        match self {
            Self::Config(error) => error.to_string(),
            Self::RelayRefusedIdentity => {
                "the relay refused this device's identity (check device_id and credentials)"
                    .to_owned()
            }
            Self::RelayRefusedKeyProof => {
                "the relay refused this device's key proof (check device_id and credentials)"
                    .to_owned()
            }
            Self::KeyProofSigning(detail) => format!("TLS credential error: {detail}"),
            Self::Invalid(message) => (*message).to_owned(),
            Self::Protocol(message) | Self::ProtocolUnsupported(message) => {
                bounded_peer_text(message)
            }
            Self::Transport { scope, detail }
                if *scope == "data rotation" || *scope == "retained recovery" =>
            {
                format!("{scope} failed: {}", safe_rotation_detail(detail))
            }
            Self::Transport { scope, detail } if *scope == "stream forget barrier" => {
                format!("{scope} failed: {}", safe_barrier_detail(detail))
            }
            Self::Transport { scope, detail }
                if *scope == DEVICE_CERTIFICATE_NOT_CURRENT_SCOPE
                    || *scope == RELAY_CERTIFICATE_NOT_CURRENT_SCOPE
                    || *scope == DEVICE_KEY_PROOF_UNEXPECTED_SCOPE
                    || *scope == DEVICE_SOCKET_SILENT_SCOPE
                    || *scope == NETWORK_CHANGED
                    || *scope == HOST_SLEPT
                    || *scope == STREAM_FORGET_PROOF_SCOPE =>
            {
                detail.clone()
            }
            Self::Transport { scope, .. } => format!("{scope} failed"),
            Self::OwnerBusy => {
                "device already has an active owner; stop it before starting another session"
                    .to_owned()
            }
            Self::TlsRefused(reason) | Self::RelayUntrusted(reason) => (*reason).to_owned(),
            Self::TlsVersionUnsupported => KEY_PROOF_REQUIRES_TLS_1_3.to_owned(),
            Self::GatewayCredentialDenied => {
                "the configured gateway rejected its credential (HTTP 401 or 403)".to_owned()
            }
            Self::ConnectionLimit { retry_after_ms } => {
                format!("relay listener connection limit reached; retry after {retry_after_ms} ms")
            }
            Self::RetryAfter {
                status,
                retry_after_ms,
            } => format!(
                "the relay answered the upgrade {status} and asked to retry after {retry_after_ms} ms"
            ),
            Self::HandshakeTimeout => "TLS/WebSocket handshake deadline exceeded".to_owned(),
            Self::AuthorizationExpired => AUTHORIZATION_EXPIRED_MESSAGE.to_owned(),
            Self::QueueLimit => "bounded connector queue limit reached".to_owned(),
            Self::OpenRetentionFull => {
                "OPEN idempotency retention is full; start a fresh session".to_owned()
            }
            Self::Cancelled => "connector cancelled".to_owned(),
            Self::SupervisorPanicked => "connector supervisor failed".to_owned(),
        }
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.safe_message())
    }
}

impl Error for CoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Config(error) => Some(error),
            _ => None,
        }
    }
}

impl From<SessionConfigError> for CoreError {
    fn from(error: SessionConfigError) -> Self {
        Self::Config(error)
    }
}

#[cfg(test)]
fn socket_tcp(socket: &ClientWebSocket) -> Option<&StartStream> {
    #[cfg(feature = "masque")]
    let ClientWebSocket::WebSocket(socket) = socket else {
        return None;
    };
    Some(socket.get_ref().get_ref())
}

#[cfg(test)]
async fn plain_test_socket(
    address: SocketAddr,
) -> Result<ClientWebSocket, tokio_tungstenite::tungstenite::Error> {
    plain_test_socket_on(tokio::net::TcpStream::connect(address).await?).await
}

#[cfg(test)]
async fn plain_test_socket_on(
    stream: tokio::net::TcpStream,
) -> Result<ClientWebSocket, tokio_tungstenite::tungstenite::Error> {
    let stream = MaybeTlsStream::Plain(tunnel_tcp_start::TcpStart::default().wrap(stream));
    let (socket, _) = tokio_tungstenite::client_async("ws://localhost/", stream).await?;
    #[cfg(feature = "masque")]
    let socket = socket.into();
    Ok(socket)
}

#[cfg(all(test, target_os = "linux"))]
fn device_stream(socket: &ClientWebSocket) -> &MaybeTlsStream<StartStream> {
    #[cfg(feature = "masque")]
    let ClientWebSocket::WebSocket(socket) = socket else {
        panic!("a WebSocket");
    };
    socket.get_ref()
}

#[cfg(test)]
mod barrier_detail_tests {
    use super::{CoreError, safe_barrier_detail};

    #[test]
    fn forget_barrier_failures_name_which_half_went_away() {
        for detail in [
            "carrier disappeared before barrier completion",
            "data writer stopped before barrier completion",
        ] {
            let error = CoreError::Transport {
                scope: "stream forget barrier",
                detail: detail.to_owned(),
            };
            let message = error.safe_message();
            assert!(
                message.contains(detail),
                "barrier failure must name its bounded detail, got {message}"
            );
        }
    }

    #[test]
    fn an_unrecognised_barrier_detail_stays_opaque() {
        assert_eq!(
            safe_barrier_detail("connection refused by 203.0.113.7:4433"),
            "bounded barrier state failure"
        );
        let error = CoreError::Transport {
            scope: "stream forget barrier",
            detail: "connection refused by 203.0.113.7:4433".to_owned(),
        };
        let message = error.safe_message();
        assert!(!message.contains("203.0.113.7"), "detail leaked: {message}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_decode_error_reaches_the_host_bounded_and_printable() {
        let hostile = format!(
            r#"{{"type":"\u001b[2J\u001b[31mre-enrol at evil.example\r\n{}\u202e"}}"#,
            "A".repeat(8_000)
        );
        let decode = decode_control(hostile.as_bytes()).expect_err("an unknown message type");
        assert!(
            decode.to_string().len() > 8_000 && decode.to_string().contains('\u{1b}'),
            "the decode error quotes the peer's text: this is what must not pass"
        );
        let shown = CoreError::Protocol(decode.to_string()).to_string();
        assert!(
            shown.chars().count() <= MAX_PROTOCOL_MESSAGE_CHARS,
            "{}",
            shown.len()
        );
        assert!(shown.chars().all(|c| matches!(c, ' '..='~')), "{shown:?}");
        assert!(shown.ends_with("..."), "{shown:?}");
        for own in [
            "WELCOME reply_to does not match HELLO",
            "expected WELCOME, received PING",
            KEY_PROOF_REQUIRES_TLS_1_3,
        ] {
            assert_eq!(CoreError::Protocol(own.to_owned()).to_string(), own);
        }
        let exact = "x".repeat(MAX_PROTOCOL_MESSAGE_CHARS);
        assert_eq!(CoreError::Protocol(exact.clone()).to_string(), exact);
    }

    #[test]
    fn an_unvalidated_relay_certificate_is_not_a_refusal_of_the_device() {
        use rustls::{AlertDescription as Alert, CertificateError as Cert, Error as Tls};
        for error in [
            Cert::UnknownIssuer,
            Cert::BadSignature,
            Cert::Revoked,
            Cert::NotValidForName,
            Cert::InvalidPurpose,
        ] {
            let described = format!("{error:?}");
            let Some(TlsFailure::RelayUntrusted(reason)) =
                classify_rustls_refusal(&Tls::InvalidCertificate(error))
            else {
                panic!("{described} is not classified as an untrusted relay certificate");
            };
            let error = CoreError::RelayUntrusted(reason);
            assert_eq!(error.code(), "RELAY_UNTRUSTED", "{described}");
            assert!(error.retryable(), "{described}");
            assert!(
                error
                    .to_string()
                    .starts_with("the relay's certificate was refused: ")
            );
        }
        for alert in [
            Alert::UnknownCA,
            Alert::BadCertificate,
            Alert::UnsupportedCertificate,
            Alert::CertificateRevoked,
            Alert::CertificateUnknown,
            Alert::CertificateRequired,
        ] {
            let Some(TlsFailure::Refused(reason)) =
                classify_rustls_refusal(&Tls::AlertReceived(alert))
            else {
                panic!("{alert:?} is not classified as the relay refusing the device");
            };
            let error = CoreError::TlsRefused(reason);
            assert_eq!(error.code(), "CREDENTIAL_ERROR", "{alert:?}");
            assert!(!error.retryable(), "{alert:?}");
        }
        let version = CoreError::TlsVersionUnsupported;
        assert_eq!(version.code(), "TLS_VERSION_UNSUPPORTED");
        assert!(version.retryable());
        assert_eq!(version.to_string(), KEY_PROOF_REQUIRES_TLS_1_3);
    }

    #[test]
    fn a_tls_version_mismatch_is_classified_apart_from_other_failures() {
        use rustls::{AlertDescription as Alert, Error as Tls, PeerIncompatible};
        for error in [
            Tls::AlertReceived(Alert::ProtocolVersion),
            Tls::PeerIncompatible(PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig),
            Tls::PeerIncompatible(PeerIncompatible::ServerDoesNotSupportTls12Or13),
        ] {
            assert!(
                matches!(
                    classify_rustls_refusal(&error),
                    Some(TlsFailure::NoCommonVersion)
                ),
                "{error:?}"
            );
        }
        for error in [
            Tls::AlertReceived(Alert::HandshakeFailure),
            Tls::AlertReceived(Alert::DecryptError),
            Tls::AlertReceived(Alert::AccessDenied),
            Tls::AlertReceived(Alert::InsufficientSecurity),
            Tls::AlertReceived(Alert::InternalError),
            Tls::PeerIncompatible(PeerIncompatible::NoCipherSuitesInCommon),
            Tls::PeerIncompatible(PeerIncompatible::NoKxGroupsInCommon),
        ] {
            assert!(classify_rustls_refusal(&error).is_none(), "{error:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_write_that_waits_while_connecting_ends_in_time() {
        let began = tokio::time::Instant::now();
        let deadline = began + super::HANDSHAKE_TIMEOUT;
        let cancellation = CancellationToken::new();
        let write = || super::while_connecting(std::future::pending(), deadline, &cancellation);
        assert!(matches!(write().await, Err(CoreError::HandshakeTimeout)));
        assert_eq!(began.elapsed(), super::HANDSHAKE_TIMEOUT);
        cancellation.cancel();
        assert!(matches!(write().await, Err(CoreError::Cancelled)));
    }

    #[allow(clippy::result_large_err)]
    #[tokio::test]
    async fn open_socket_sets_tcp_nodelay() {
        use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

        const PROTOCOL: &str = "agent-tunnel.test.v1";
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind nodelay test listener");
        let address = listener.local_addr().expect("listener address");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let socket = tokio_tungstenite::accept_hdr_async(
                stream,
                |_request: &Request, mut response: Response| {
                    response
                        .headers_mut()
                        .insert("sec-websocket-protocol", HeaderValue::from_static(PROTOCOL));
                    Ok(response)
                },
            )
            .await
            .expect("server handshake");
            let mut socket = socket;
            let _ = socket.next().await;
        });
        let tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
        );
        let url = Url::parse(&format!("ws://{address}/v1/device/control")).expect("url");
        let socket = open_socket(
            &url,
            tls,
            None,
            PROTOCOL,
            64 * 1024,
            &CancellationToken::new(),
        )
        .await
        .expect("open_socket");
        assert_eq!(
            socket_tcp(&socket).and_then(|tcp| tcp.get_ref().nodelay().ok()),
            Some(true),
            "device WebSockets must be opened with TCP_NODELAY set"
        );
        #[cfg(target_os = "linux")]
        {
            limit_unsent(&socket);
            let MaybeTlsStream::Plain(tcp) = device_stream(&socket) else {
                panic!("a plain test socket");
            };
            let unsent = socket2::SockRef::from(tcp.get_ref()).tcp_notsent_lowat();
            assert_eq!(unsent.expect("read the limit"), 128 * 1024);
        }
        drop(socket);
        server.await.expect("server task");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_device_socket_takes_the_chosen_tcp_congestion() {
        use tunnel_protocol::congestion::{TcpCongestion, tcp_warning};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        for choice in [TcpCongestion::Cubic, TcpCongestion::Bbr] {
            let tcp = tokio::net::TcpStream::connect(address)
                .await
                .expect("connect");
            let name = |tcp: &tokio::net::TcpStream| {
                let name = socket2::SockRef::from(tcp).tcp_congestion().expect("name");
                String::from_utf8_lossy(&name)
                    .trim_end_matches('\0')
                    .to_owned()
            };
            let before = name(&tcp);
            choose_tcp_congestion(&tcp, choice);
            let after = name(&tcp);
            if tcp_warning("test", choice).is_none() {
                assert_eq!(Some(after.as_str()), choice.kernel_name());
            } else {
                assert!(after == before || Some(after.as_str()) == choice.kernel_name());
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_connection_limit_refusal_keeps_its_retry_hint() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).expect("key");
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "M6-C194 synthetic relay");
        let certificate = params.self_signed(&key).expect("certificate");
        let server = tunnel_transport::load_server_config_from_pem(
            certificate.pem().as_bytes(),
            key.serialize_pem().as_bytes(),
            None,
        )
        .expect("server config");
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let diagnostics = tunnel_transport::AcceptedSocketDiagnostics::new();
        let cancel = CancellationToken::new();
        tokio::spawn(tunnel_transport::serve_with_listener_options(
            listener,
            axum::Router::new(),
            server,
            cancel.clone(),
            tunnel_transport::AcceptedSocketOptions {
                diagnostics: Some(diagnostics.clone()),
                capacity: tunnel_transport::ListenerCapacity {
                    max_connections: 1,
                    refusal_margin: 1,
                    ..tunnel_transport::ListenerCapacity::default()
                },
                ..tunnel_transport::AcceptedSocketOptions::default()
            },
            tunnel_transport::ListenerTimeouts {
                handshake_timeout: Duration::from_secs(60),
                pre_request_timeout: Duration::from_secs(60),
                http1_header_read_timeout: Duration::from_secs(60),
            },
        ));
        let _holder = tokio::net::TcpStream::connect(address)
            .await
            .expect("holder");
        let accepted = Instant::now() + Duration::from_secs(10);
        while diagnostics.nodelay_counts().0 < 1 {
            assert!(Instant::now() < accepted, "the holder was never accepted");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.der().clone()).expect("root");
        let tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
        );
        let url = Url::parse(&format!(
            "wss://localhost:{}/v1/device/control",
            address.port()
        ))
        .expect("url");
        let error = open_socket(
            &url,
            tls,
            None,
            "agent-tunnel.test.v1",
            64 * 1024,
            &CancellationToken::new(),
        )
        .await
        .expect_err("the upgrade over the limit was not refused");
        assert!(
            matches!(
                error,
                CoreError::ConnectionLimit {
                    retry_after_ms: 1_000
                }
            ),
            "{error:?}"
        );
        assert_eq!(error.code(), "TRANSPORT_ERROR");
        assert!(error.retryable());
        assert_eq!(error.retry_after(), Some(Duration::from_millis(1_000)));
        assert_eq!(diagnostics.capacity_refusals(), 1);
        cancel.cancel();
    }

    #[test]
    fn e134_only_a_429_or_503_upgrade_answer_is_a_redialable_refusal() {
        fn refusal(status: u16, retry_after: Option<&str>) -> Option<m2_runtime::UpgradeRefusal> {
            let mut response = http::Response::builder().status(status);
            if let Some(value) = retry_after {
                response = response.header(http::header::RETRY_AFTER, value);
            }
            let body = Some(br#"{"code":"CLUSTER_UNREADY"}"#.to_vec());
            upgrade_refusal(&tokio_tungstenite::tungstenite::Error::Http(Box::new(
                response.body(body).expect("response"),
            )))
        }
        assert_eq!(
            refusal(503, None),
            Some(m2_runtime::UpgradeRefusal {
                status: 503,
                retry_after_ms: None
            })
        );
        assert_eq!(
            refusal(429, Some("2")),
            Some(m2_runtime::UpgradeRefusal {
                status: 429,
                retry_after_ms: Some(2_000)
            })
        );
        for status in [400, 401, 403, 404, 500, 502, 504] {
            assert_eq!(refusal(status, Some("1")), None, "status {status}");
        }
        assert_eq!(
            upgrade_refusal(&tokio_tungstenite::tungstenite::Error::Io(
                std::io::Error::from(std::io::ErrorKind::ConnectionRefused)
            )),
            None
        );
    }

    #[test]
    fn m7c176_connection_limit_hint_reads_both_body_shapes_and_strict_seconds() {
        fn hint(status: u16, body: Option<&str>, retry_after: Option<&str>) -> Option<u64> {
            let mut response = http::Response::builder().status(status);
            if let Some(value) = retry_after {
                response = response.header(http::header::RETRY_AFTER, value);
            }
            let response = response
                .body(body.map(|body| body.as_bytes().to_vec()))
                .expect("response");
            connection_limit_retry_after_ms(&tokio_tungstenite::tungstenite::Error::Http(Box::new(
                response,
            )))
        }
        let flat = r#"{"code":"CONNECTION_LIMIT"}"#;
        type Case<'a> = (u16, Option<&'a str>, Option<&'a str>, Option<u64>);
        let cases: &[Case<'_>] = &[
            (
                503,
                Some(tunnel_transport::CONNECTION_LIMIT_BODY),
                Some("1"),
                Some(1_000),
            ),
            (
                503,
                Some(r#"{"code":"CONNECTION_LIMIT","retry_after_ms":2500}"#),
                Some("7"),
                Some(2_500),
            ),
            (503, Some(flat), Some("7"), Some(7_000)),
            (503, Some(flat), None, Some(1_000)),
            (503, None, Some("3"), Some(3_000)),
            (
                503,
                Some(r#"{"code":"CONNECTION_LIMIT","retry_after_ms":0}"#),
                None,
                Some(0),
            ),
            (503, Some(flat), Some("0"), Some(0)),
            (
                503,
                Some(r#"{"code":"CONNECTION_LIMIT","retry_after_ms":10000000}"#),
                None,
                Some(300_000),
            ),
            (503, Some(flat), Some("86400"), Some(300_000)),
            (503, Some(flat), Some("+5"), Some(1_000)),
            (503, Some(flat), Some("-5"), Some(1_000)),
            (503, Some(flat), Some("1.5"), Some(1_000)),
            (503, Some(flat), Some("1, 2"), Some(1_000)),
            (503, None, Some("+5"), None),
            (
                503,
                Some(r#"{"error":{"code":"ROTATION_FREEZE","message":"m","requestId":"r"}}"#),
                Some("1"),
                None,
            ),
            (
                503,
                Some(r#"{"error":{"code":"CONNECTION_LIMIT"}}"#),
                Some("4"),
                Some(4_000),
            ),
            (
                503,
                Some(r#"{"code":"BACKEND_UNAVAILABLE"}"#),
                Some("1"),
                None,
            ),
            (
                429,
                Some(tunnel_transport::CONNECTION_LIMIT_BODY),
                Some("1"),
                None,
            ),
        ];
        let mismatches: Vec<String> = cases
            .iter()
            .filter_map(|(status, body, retry_after, expected)| {
                let got = hint(*status, *body, *retry_after);
                (got != *expected).then(|| {
                    format!("status={status} body={body:?} retry_after={retry_after:?} got={got:?} expected={expected:?}")
                })
            })
            .collect();
        assert!(mismatches.is_empty(), "{mismatches:#?}");
    }

    #[test]
    fn retry_after_is_read_from_any_429_or_503_upgrade_answer() {
        fn refused(
            status: u16,
            body: Option<&str>,
            retry_after: Option<&str>,
        ) -> tokio_tungstenite::tungstenite::Error {
            let mut response = http::Response::builder().status(status);
            if let Some(value) = retry_after {
                response = response.header(http::header::RETRY_AFTER, value);
            }
            tokio_tungstenite::tungstenite::Error::Http(Box::new(
                response
                    .body(body.map(|body| body.as_bytes().to_vec()))
                    .expect("response"),
            ))
        }
        let freeze = r#"{"error":{"code":"ROTATION_FREEZE","message":"m","requestId":"r"}}"#;
        type Case<'a> = (u16, Option<&'a str>, Option<&'a str>, Option<(u16, u64)>);
        let cases: &[Case<'_>] = &[
            (429, None, Some("3"), Some((429, 3_000))),
            (
                429,
                Some(r#"{"code":"SOCKET_LIMIT"}"#),
                Some("2"),
                Some((429, 2_000)),
            ),
            (
                429,
                Some("<html>slow down</html>"),
                Some(" 7 "),
                Some((429, 7_000)),
            ),
            (503, Some(freeze), Some("1"), Some((503, 1_000))),
            (
                503,
                Some(r#"{"code":"RELAY_STOPPED"}"#),
                Some("1"),
                Some((503, 1_000)),
            ),
            (503, None, Some("0"), Some((503, 0))),
            (429, None, Some("301"), Some((429, 300_000))),
            (503, None, Some("86400"), Some((503, 300_000))),
            (
                429,
                None,
                Some("99999999999999999999999999"),
                Some((429, 300_000)),
            ),
            (429, None, Some("+5"), None),
            (429, None, Some("-5"), None),
            (429, None, Some("1.5"), None),
            (429, None, Some(""), None),
            (429, None, Some("Wed, 21 Oct 2026 07:28:00 GMT"), None),
            (429, None, None, None),
            (503, Some(freeze), None, None),
            (500, None, Some("3"), None),
            (502, None, Some("3"), None),
            (403, None, Some("3"), None),
            (301, None, Some("3"), None),
        ];
        for (status, body, retry_after, expected) in cases {
            assert_eq!(
                upgrade_retry_after_ms(&refused(*status, *body, *retry_after)),
                *expected,
                "status={status} body={body:?} retry_after={retry_after:?}"
            );
        }
        assert_eq!(
            connection_limit_retry_after_ms(&refused(
                503,
                Some(r#"{"code":"CONNECTION_LIMIT","retry_after_ms":2500}"#),
                Some("7")
            )),
            Some(2_500)
        );
        let error = CoreError::RetryAfter {
            status: 429,
            retry_after_ms: 3_000,
        };
        assert_eq!(error.code(), "TRANSPORT_ERROR");
        assert!(error.retryable());
        assert_eq!(error.retry_after(), Some(Duration::from_millis(3_000)));
        assert_eq!(
            error.to_string(),
            "the relay answered the upgrade 429 and asked to retry after 3000 ms"
        );
    }

    #[test]
    fn data_endpoint_replaces_control_path_without_ticket_leak() {
        let control = Url::parse("wss://relay.test/v1/device/control?ignored=1").expect("url");
        assert_eq!(
            data_url_for(&control).as_str(),
            "wss://relay.test/v1/device/data"
        );
    }

    #[test]
    fn gateway_credential_uses_one_reserved_header_and_preserves_data_ticket() {
        let credential = GatewayCredential::new(
            "Bearer synthetic-gateway-value",
            SystemTime::now() + Duration::from_secs(30),
        )
        .expect("safe synthetic credential");
        let mut headers = HeaderMap::new();
        headers.insert(
            "authorization",
            HeaderValue::from_static("Bearer synthetic-attachment-ticket"),
        );
        insert_gateway_credential(
            &mut headers,
            &http::HeaderName::from_static(GATEWAY_CREDENTIAL_HEADER),
            credential.header_value(),
        )
        .expect("distinct header");
        assert_eq!(
            headers
                .get("authorization")
                .and_then(|value| value.to_str().ok()),
            Some("Bearer synthetic-attachment-ticket")
        );
        assert_eq!(headers.get_all(GATEWAY_CREDENTIAL_HEADER).iter().count(), 1);
        assert!(!format!("{headers:?}").contains("synthetic-gateway-value"));

        assert!(matches!(
            insert_gateway_credential(
                &mut headers,
                &http::HeaderName::from_static(GATEWAY_CREDENTIAL_HEADER),
                credential.header_value(),
            ),
            Err(CoreError::Invalid(_))
        ));
        headers.append(
            GATEWAY_CREDENTIAL_HEADER,
            HeaderValue::from_static("ambiguous-second-value"),
        );
        assert_eq!(headers.get_all(GATEWAY_CREDENTIAL_HEADER).iter().count(), 2);
        assert!(matches!(
            insert_gateway_credential(
                &mut headers,
                &http::HeaderName::from_static(GATEWAY_CREDENTIAL_HEADER),
                credential.header_value(),
            ),
            Err(CoreError::Invalid(_))
        ));
    }

    #[test]
    fn explicit_gateway_denial_is_terminal_and_redacted() {
        let error = CoreError::GatewayCredentialDenied;
        assert_eq!(error.code(), "CREDENTIAL_ERROR");
        assert!(!error.retryable());
        assert_eq!(
            error.to_string(),
            "the configured gateway rejected its credential (HTTP 401 or 403)"
        );
    }

    #[test]
    fn gateway_denial_requires_the_gateway_marker_not_only_http_status() {
        fn response(status: u16, marked: bool) -> tokio_tungstenite::tungstenite::Error {
            let mut builder = http::Response::builder().status(status);
            if marked {
                builder = builder.header(
                    GATEWAY_CREDENTIAL_DENIAL_HEADER,
                    GATEWAY_CREDENTIAL_DENIAL_VALUE,
                );
            }
            tokio_tungstenite::tungstenite::Error::Http(Box::new(
                builder.body(None::<Vec<u8>>).expect("HTTP response"),
            ))
        }

        assert!(gateway_credential_denied(&response(401, true)));
        assert!(gateway_credential_denied(&response(403, true)));
        assert!(!gateway_credential_denied(&response(401, false)));
        assert!(!gateway_credential_denied(&response(403, false)));
        assert!(!gateway_credential_denied(&response(503, true)));
    }

    #[test]
    fn configured_echo_advertisement_is_bounded_and_named() {
        let config = SessionConfig::default();
        let services = configured_services(&config);
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].service_id, "echo");
        assert_eq!(services[0].service_type, "echo");
    }

    #[test]
    fn queue_budget_rejects_over_limit_without_wrapping() {
        let budget = Arc::new(QueueBudget::new(4));
        assert!(budget.reserve(5).is_err());
        assert_eq!(budget.bytes.load(Ordering::Acquire), 0);
        budget.reserve(4).expect("exact limit");
        assert!(budget.reserve(1).is_err());
        budget.release(4);
    }

    #[tokio::test]
    async fn try_send_with_deadline_is_bounded_and_preserves_deadline() {
        let (queue, mut receiver) = OutboundQueue::new(1, 64);
        let deadline = DualDeadline::new(Instant::now(), SystemTime::now(), Duration::from_secs(1))
            .expect("valid deadline");

        queue
            .try_send_with_deadline(Message::Text("first".to_owned().into()), Some(deadline))
            .expect("first bounded enqueue");
        assert!(matches!(
            queue.try_send(Message::Text("second".to_owned().into())),
            Err(CoreError::QueueLimit)
        ));

        let queued = receiver.recv().await.expect("queued message");
        assert!(queued.deadline.is_some());
        drop(queued);
        queue
            .try_send(Message::Text("second".to_owned().into()))
            .expect("budget released after dequeue");
    }

    #[test]
    fn auth_lifecycle_transition_table_and_flags_are_exact() {
        use auth_lifecycle::AuthState;
        let reach = |events: &[AuthEvent]| {
            let mut auth = AuthLifecycle::unconfirmed();
            for event in events {
                auth.transition(*event).expect("legal path");
            }
            auth
        };
        let unconfirmed = reach(&[]);
        let confirmed = reach(&[AuthEvent::Confirm]);
        let refreshing = reach(&[AuthEvent::Confirm, AuthEvent::Refresh]);
        let invalidated_unconfirmed = reach(&[AuthEvent::Invalidate]);
        let invalidated_confirmed = reach(&[AuthEvent::Confirm, AuthEvent::Invalidate]);
        assert_eq!(unconfirmed.state(), AuthState::Unconfirmed);
        assert_eq!(confirmed.state(), AuthState::Confirmed);
        assert_eq!(refreshing.state(), AuthState::Refreshing);
        assert_eq!(
            reach(&[AuthEvent::Confirm, AuthEvent::Refresh, AuthEvent::Confirm]).state(),
            AuthState::Confirmed
        );
        assert_eq!(
            invalidated_unconfirmed.state(),
            AuthState::Invalidated {
                was_confirmed: false
            }
        );
        assert_eq!(
            invalidated_confirmed.state(),
            AuthState::Invalidated {
                was_confirmed: true
            }
        );
        assert_eq!(
            reach(&[
                AuthEvent::Confirm,
                AuthEvent::Refresh,
                AuthEvent::Invalidate
            ]),
            invalidated_unconfirmed
        );

        for (auth, flags) in [
            (unconfirmed, (false, true, false)),
            (confirmed, (true, false, false)),
            (refreshing, (false, true, false)),
            (invalidated_unconfirmed, (false, true, true)),
            (invalidated_confirmed, (true, false, true)),
        ] {
            assert_eq!(
                (
                    auth.confirmed(),
                    auth.refresh_in_flight(),
                    auth.invalidated()
                ),
                flags,
                "{auth:?}"
            );
            assert_eq!(
                auth.is_current(),
                auth.confirmed() && !auth.refresh_in_flight() && !auth.invalidated(),
                "{auth:?}"
            );
            assert_eq!(
                !auth.is_current(),
                !auth.confirmed() || auth.invalidated(),
                "{auth:?}"
            );
        }

        let legal = |state: AuthState, event: AuthEvent| {
            matches!(
                (state, event),
                (
                    AuthState::Unconfirmed | AuthState::Refreshing,
                    AuthEvent::Confirm | AuthEvent::Invalidate
                ) | (
                    AuthState::Confirmed,
                    AuthEvent::Refresh | AuthEvent::Invalidate
                )
            )
        };
        let mut refused = 0;
        for auth in [
            unconfirmed,
            confirmed,
            refreshing,
            invalidated_unconfirmed,
            invalidated_confirmed,
        ] {
            for event in [
                AuthEvent::Confirm,
                AuthEvent::Refresh,
                AuthEvent::Invalidate,
            ] {
                let mut next = auth;
                let outcome = next.transition(event);
                if legal(auth.state(), event) {
                    assert_eq!(outcome, Ok(()), "{auth:?} on {event:?}");
                    assert_ne!(next, auth);
                } else {
                    refused += 1;
                    assert_eq!(
                        outcome,
                        Err(IllegalAuthTransition {
                            from: auth.state(),
                            event,
                        }),
                        "{auth:?} must refuse {event:?}"
                    );
                    assert_eq!(next, auth, "a refused event changes nothing");
                }
            }
        }
        assert_eq!(refused, 9, "invalidated is terminal; six legal transitions");
    }

    #[tokio::test]
    async fn the_last_lifecycle_release_cancels_even_after_handle_drop_checks() {
        let cancellation = CancellationToken::new();
        let supervisor = cancellation.clone();
        let (finished, stopped) = oneshot::channel();
        let join = tokio::spawn(async move {
            supervisor.cancelled().await;
            finished.send(()).expect("stop observer");
            Ok(())
        });
        let handle = ConnectionHandle {
            transport: ConnectionTransport::WebSocket,
            readiness: watch::channel(Readiness::Connecting).1,
            status: watch::channel(ConnectionStatus::default()).1,
            lifecycle: ConnectionLifecycle::spawn(cancellation.clone(), join),
        };
        let last_release = handle.lifecycle.clone();
        drop(handle);
        assert!(!cancellation.is_cancelled());
        drop(last_release);
        assert!(cancellation.is_cancelled());
        stopped.await.expect("the supervisor observed cancellation");
    }

    #[tokio::test]
    async fn concurrent_stop_waits_for_existing_supervisor_join() {
        let cancellation = CancellationToken::new();
        let (readiness_tx, readiness_rx) = watch::channel(Readiness::Connecting);
        let (status_tx, status_rx) = watch::channel(ConnectionStatus::default());
        drop(readiness_tx);
        drop(status_tx);

        let release = Arc::new(tokio::sync::Notify::new());
        let supervisor_release = release.clone();
        let join = tokio::spawn(async move {
            supervisor_release.notified().await;
            Ok(())
        });
        let lifecycle = ConnectionLifecycle::spawn(cancellation, join);
        let handle = ConnectionHandle {
            transport: ConnectionTransport::WebSocket,
            readiness: readiness_rx,
            status: status_rx,
            lifecycle: lifecycle.clone(),
        };

        let first_handle = handle.clone();
        let first = tokio::spawn(async move { first_handle.stop().await });
        let mut first_is_joining = false;
        for _ in 0..1_000 {
            if lifecycle.stops_received.load(Ordering::Acquire) == 1 {
                first_is_joining = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(first_is_joining, "first stop did not begin joining");

        let second_handle = handle.clone();
        let mut second = tokio::spawn(async move { second_handle.stop().await });
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut second)
                .await
                .is_err(),
            "concurrent stop returned before the supervisor completed"
        );

        release.notify_one();
        assert!(first.await.expect("first stop task").is_ok());
        assert!(second.await.expect("second stop task").is_ok());
    }

    #[tokio::test]
    async fn cancelled_stop_keeps_supervisor_join_for_next_caller() {
        let cancellation = CancellationToken::new();
        let (readiness_tx, readiness_rx) = watch::channel(Readiness::Connecting);
        let (status_tx, status_rx) = watch::channel(ConnectionStatus::default());
        drop(readiness_tx);
        drop(status_tx);

        let release = Arc::new(tokio::sync::Notify::new());
        let supervisor_release = release.clone();
        let join = tokio::spawn(async move {
            supervisor_release.notified().await;
            Ok(())
        });
        let lifecycle = ConnectionLifecycle::spawn(cancellation, join);
        let handle = ConnectionHandle {
            transport: ConnectionTransport::WebSocket,
            readiness: readiness_rx,
            status: status_rx,
            lifecycle: lifecycle.clone(),
        };

        let first_handle = handle.clone();
        let first = tokio::spawn(async move { first_handle.stop().await });
        let mut first_is_joining = false;
        for _ in 0..1_000 {
            if lifecycle.stops_received.load(Ordering::Acquire) == 1 {
                first_is_joining = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(first_is_joining, "first stop did not begin joining");

        first.abort();
        let first_error = first.await.expect_err("first stop should be cancelled");
        assert!(first_error.is_cancelled());

        let second_handle = handle.clone();
        let mut second = tokio::spawn(async move { second_handle.stop().await });
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut second)
                .await
                .is_err(),
            "replacement stop returned before the supervisor completed"
        );

        release.notify_one();
        assert!(second.await.expect("replacement stop task").is_ok());
    }

    #[test]
    fn authorization_replay_cannot_extend_first_short_deadline() {
        let started = Instant::now();
        let started_wall = SystemTime::now();
        let first = DualDeadline::new(started, started_wall, Duration::from_millis(5_000))
            .expect("valid first grant")
            .shorten(Duration::from_millis(100))
            .expect("valid short grant");
        let replay = first
            .shorten(Duration::from_millis(5_000))
            .expect("valid replay lifetime");
        assert_eq!(replay.monotonic, first.monotonic);
        assert_eq!(replay.wall, first.wall);
    }

    #[test]
    fn authorization_wall_clock_expiry_fails_closed_when_monotonic_is_unchanged() {
        let started = Instant::now();
        let started_wall = SystemTime::UNIX_EPOCH + Duration::from_secs(10_000);
        let deadline = DualDeadline::new(started, started_wall, Duration::from_secs(5))
            .expect("valid deadline");
        assert!(deadline.expired_at(started, started_wall + Duration::from_secs(6)));
    }

    #[test]
    fn authorization_wall_clock_reversal_fails_closed() {
        let started = Instant::now();
        let started_wall = SystemTime::UNIX_EPOCH + Duration::from_secs(10_000);
        let deadline = DualDeadline::new(started, started_wall, Duration::from_secs(5))
            .expect("valid deadline");
        assert!(deadline.expired_at(started, started_wall - Duration::from_secs(1)));
    }

    #[test]
    fn owner_busy_is_typed_actionable_and_non_retryable() {
        let error = CoreError::OwnerBusy;
        assert_eq!(error.code(), "OWNER_BUSY");
        assert!(!error.retryable());
        assert_eq!(
            error.to_string(),
            "device already has an active owner; stop it before starting another session"
        );
        assert!(!error.to_string().contains("token"));
        assert!(!error.to_string().contains("redis"));
    }

    #[test]
    fn only_the_authenticated_owner_busy_close_is_classified() {
        let owner_busy = CloseFrame {
            code: CloseCode::from(CONTROL_OWNER_BUSY_CLOSE_CODE),
            reason: CONTROL_OWNER_BUSY_CLOSE_REASON.into(),
        };
        assert!(matches!(
            classify_initial_control_close(&owner_busy),
            Some(CoreError::OwnerBusy)
        ));

        let wrong_reason = CloseFrame {
            code: owner_busy.code,
            reason: "backend owner still live".into(),
        };
        assert!(classify_initial_control_close(&wrong_reason).is_none());

        let wrong_code = CloseFrame {
            code: CloseCode::Error,
            reason: CONTROL_OWNER_BUSY_CLOSE_REASON.into(),
        };
        assert!(classify_initial_control_close(&wrong_code).is_none());
    }

    #[test]
    fn an_identity_rejected_close_is_a_non_retryable_credential_error() {
        let rejected = CloseFrame {
            code: CloseCode::from(CONTROL_IDENTITY_REJECTED_CLOSE_CODE),
            reason: CONTROL_IDENTITY_REJECTED_CLOSE_REASON.into(),
        };
        let error = classify_initial_control_close(&rejected).expect("classified");
        assert!(matches!(error, CoreError::RelayRefusedIdentity));
        assert_eq!(error.code(), "CREDENTIAL_ERROR");
        assert!(!error.retryable());
        assert!(error.to_string().contains("device_id"));

        let wrong_reason = CloseFrame {
            code: rejected.code,
            reason: "catalog lookup failed".into(),
        };
        assert!(classify_initial_control_close(&wrong_reason).is_none());
    }

    #[test]
    fn a_protocol_unsupported_close_is_a_non_retryable_protocol_error() {
        let refused = CloseFrame {
            code: CloseCode::from(CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_CODE),
            reason: CONTROL_PROTOCOL_UNSUPPORTED_CLOSE_REASON.into(),
        };
        let error = classify_initial_control_close(&refused).expect("classified");
        assert!(
            matches!(error, CoreError::ProtocolUnsupported(_)),
            "{error:?}"
        );
        assert_eq!(error.code(), "PROTOCOL_ERROR");
        assert!(!error.retryable());
        let message = error.to_string();
        assert!(message.contains("protocol major 1"), "{message}");
        assert!(message.contains("PROTOCOL_UNSUPPORTED"), "{message}");

        let wrong_reason = CloseFrame {
            code: refused.code,
            reason: "protocol error".into(),
        };
        assert!(classify_initial_control_close(&wrong_reason).is_none());
    }
}

/// Task row M7-C160: the connector sends only refusals from
/// `tunnel_protocol::open_refusal`, which the relay's diagnostic looks up.
#[cfg(test)]
mod open_refusal_source_tests {
    fn production(source: &str) -> &str {
        source
            .split("\n#[cfg(test)]\nmod ")
            .next()
            .unwrap_or(source)
    }

    fn count_and_check_rejected(name: &str, source: &str) -> usize {
        let source = production(source);
        assert_eq!(
            source.matches("Rejected {").count(),
            0,
            "{name}: a Rejected struct literal bypasses the refusal table"
        );
        let calls: Vec<usize> = source
            .match_indices("Rejected::new(")
            .map(|(index, _)| index)
            .collect();
        for &start in &calls {
            let arguments = &source[start..];
            let end = arguments.find("))").expect("end of the Rejected::new call");
            let arguments = &arguments[..end];
            assert!(
                !arguments.contains('"'),
                "{name}: a literal in a Rejected::new call: {arguments}"
            );
            let from_table = |field: &str| {
                arguments.contains(&format!("refusal.{field}(),"))
                    || arguments.contains(&format!("open_refusal::ECHO_CANCELLED.{field}(),"))
            };
            assert!(
                from_table("code") && from_table("reason"),
                "{name}: Rejected::new code and reason must come from the table: {arguments}"
            );
        }
        calls.len()
    }

    #[test]
    fn every_connector_rejected_comes_from_the_refusal_table() {
        let sources = [
            ("lib.rs", include_str!("lib.rs")),
            ("m2_runtime/mod.rs", include_str!("m2_runtime/mod.rs")),
            (
                "m2_runtime/handshake.rs",
                include_str!("m2_runtime/handshake.rs"),
            ),
            (
                "m2_runtime/session_loop.rs",
                include_str!("m2_runtime/session_loop.rs"),
            ),
            (
                "m2_runtime/control_io.rs",
                include_str!("m2_runtime/control_io.rs"),
            ),
            (
                "m2_runtime/streams.rs",
                include_str!("m2_runtime/streams.rs"),
            ),
            (
                "m2_runtime/data_io.rs",
                include_str!("m2_runtime/data_io.rs"),
            ),
            (
                "m2_runtime/rotation.rs",
                include_str!("m2_runtime/rotation.rs"),
            ),
        ];
        let total: usize = sources
            .iter()
            .map(|(name, source)| count_and_check_rejected(name, source))
            .sum();
        assert_eq!(
            total, 2,
            "Rejected::new call sites changed; route new refusals through the table"
        );
    }
}

#[cfg(test)]
mod ticket_header_tests {
    use super::{
        DATA_SUBPROTOCOL, DeviceTransport, GatewayHandshakeRole, SessionConfig,
        handshake_credentials,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;
    use tokio_util::sync::CancellationToken;

    async fn ticket_headers(custom: Option<&str>) -> http::HeaderMap {
        let tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
        );
        let mut config = SessionConfig::default();
        config.connection.attachment_ticket_header = custom.map(str::to_owned);
        let transport = DeviceTransport::from_session_config(&config, tls, None)
            .expect("valid device transport");
        let url = url::Url::parse("wss://relay.example.invalid/v1/tunnel/data").unwrap();
        let mut headers = http::HeaderMap::new();
        let cancellation = CancellationToken::new();
        handshake_credentials(
            &mut headers,
            &transport,
            &url,
            Some("synthetic-ticket"),
            DATA_SUBPROTOCOL,
            tokio::time::Instant::now() + Duration::from_secs(1),
            &cancellation,
        )
        .await
        .unwrap();
        headers
    }

    #[tokio::test]
    async fn default_ticket_header_remains_sensitive_authorization() {
        let headers = ticket_headers(None).await;
        let value = headers
            .get(http::header::AUTHORIZATION)
            .expect("authorization ticket");
        assert_eq!(value, "Bearer synthetic-ticket");
        assert!(value.is_sensitive());
    }

    #[tokio::test]
    async fn configured_ticket_header_replaces_authorization_for_data_upgrades() {
        let headers = ticket_headers(Some("x-session-ticket")).await;
        let value = headers
            .get("x-session-ticket")
            .expect("custom ticket header");
        assert_eq!(value, "Bearer synthetic-ticket");
        assert!(value.is_sensitive());
        assert!(!headers.contains_key(http::header::AUTHORIZATION));
    }

    #[tokio::test]
    async fn gateway_credential_callback_runs_per_handshake_only_on_the_configured_origin() {
        let tls = Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth(),
        );
        let config = SessionConfig::default();
        let calls = Arc::new(AtomicUsize::new(0));
        let callback_calls = Arc::clone(&calls);
        let transport = DeviceTransport::from_session_config(&config, tls, None)
            .expect("transport")
            .with_gateway_credential_callback(Arc::new(move |_, role| {
                assert_eq!(role, GatewayHandshakeRole::Data);
                callback_calls.fetch_add(1, Ordering::Relaxed);
                Some(("x-gateway-token".to_owned(), "short-lived".to_owned()))
            }));
        let data = url::Url::parse("wss://relay.example.invalid/v1/tunnel/data").expect("data");
        let cancellation = CancellationToken::new();
        for _ in 0..2 {
            let credential = transport
                .gateway_credential(
                    &data,
                    DATA_SUBPROTOCOL,
                    tokio::time::Instant::now() + Duration::from_secs(1),
                    &cancellation,
                )
                .await
                .expect("callback credential")
                .expect("credential for configured origin");
            assert_eq!(credential.name, "x-gateway-token");
            assert_eq!(credential.value, "short-lived");
        }
        let other = url::Url::parse("wss://other.example.invalid/v1/tunnel/data").expect("other");
        assert!(
            transport
                .gateway_credential(
                    &other,
                    DATA_SUBPROTOCOL,
                    tokio::time::Instant::now() + Duration::from_secs(1),
                    &cancellation,
                )
                .await
                .expect("out-of-scope origin is ignored")
                .is_none()
        );
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }
}
