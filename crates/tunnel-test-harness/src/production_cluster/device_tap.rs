//! A device path that can be read and damaged.
//!
//! The exit and the relay talk over mutual TLS, so [`crate::TcpProxy`] can cut
//! or delay their bytes but not see them. This tap ends the exit's TLS with a
//! fixture server certificate and opens its own connection to the relay with
//! the fixture device's certificate. The exit, the relay and every message
//! between them are the real ones; the tap only reads each WebSocket message
//! and, when a fault is armed, damages or cuts one.
//!
//! It records what compressed bodies look like on the wire: the OPEN metadata
//! of each stream, each stream's body records, and whether a DATA frame that
//! was sent again carried the same bytes.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;
use tunnel_http_forward::{
    RECORD_HEADER_LEN, RecordDecoder, RecordEvent, RecordKind, ZSTD_FRAME_PREFIX_LEN,
};
use tunnel_protocol::{ControlMessage, Frame, FrameKind, HEADER_LEN};

use crate::pki::FixturePki;
use crate::{DeviceFixture, HarnessError, Result};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
/// One device holds two connections, three while it rotates.
const MAX_CONNECTIONS: usize = 8;
const COMMAND_QUEUE: usize = 64;
const MAX_HTTP_HEAD: usize = 32 * 1024;
/// More than any control message or data frame of the protocol.
const MAX_MESSAGE: u64 = 256 * 1024;

/// Which way a message travels.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Way {
    /// Relay to exit: request bodies.
    ToExit,
    /// Exit to relay: response bodies.
    ToRelay,
}

/// Where in a BODY_ZSTD record a cut falls.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum CutAt {
    RecordHeader,
    RecordPayload,
}

/// One fault, used up by the first message it fits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Fault {
    /// Damage the compressed content of a BODY_ZSTD record.
    Corrupt(Way),
    /// Send a DATA frame only as far as a point inside a BODY_ZSTD record,
    /// then close that data connection.
    Cut(Way, CutAt),
}

/// One direction of one stream.
#[derive(Clone, Debug, Default)]
pub(super) struct DirectionView {
    pub(super) zstd_records: u64,
    /// Original and wire bytes of the BODY_ZSTD records, headers included in
    /// the second.
    pub(super) zstd_raw_bytes: u64,
    pub(super) zstd_wire_bytes: u64,
    pub(super) plain_records: u64,
    /// Payload bytes of the plain BODY records.
    pub(super) plain_bytes: u64,
    pub(super) framing_errors: u64,
    /// DATA frames sent a second time, and those whose bytes had changed.
    pub(super) replays: u64,
    pub(super) changed_replays: u64,
}

impl DirectionView {
    /// Body bytes on the wire, record headers included.
    pub(super) fn body_wire_bytes(&self) -> u64 {
        self.zstd_wire_bytes + self.plain_bytes + self.plain_records * RECORD_HEADER_LEN as u64
    }

    pub(super) fn body_raw_bytes(&self) -> u64 {
        self.zstd_raw_bytes + self.plain_bytes
    }
}

/// What the tap saw of one HTTP stream.
#[derive(Clone, Debug, Default)]
pub(super) struct StreamView {
    pub(super) epoch: u64,
    pub(super) stream_id: u64,
    pub(super) service_id: String,
    /// The `http_body_zstd` value in OPEN.
    pub(super) marker: Option<String>,
    /// OPEN used an earlier offer, so its body could travel at once.
    pub(super) reserved: bool,
    pub(super) request: DirectionView,
    pub(super) response: DirectionView,
}

/// Everything the tap has seen.
#[derive(Clone, Debug, Default)]
pub(super) struct TapView {
    pub(super) streams: Vec<StreamView>,
    /// Faults that found a message to act on.
    pub(super) faults_used: u64,
    pub(super) data_connections: u64,
}

#[derive(Default)]
struct DirectionLog {
    view: DirectionView,
    decoder: Option<RecordDecoder>,
    /// Payload of every DATA frame, by sequence, to compare replays.
    frames: BTreeMap<u64, Bytes>,
    /// Payload bytes of the current BODY_ZSTD record already seen.
    in_record: usize,
}

/// Points inside the first BODY_ZSTD record of one DATA payload.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct RecordPoints {
    /// The record's first byte, when its header starts in this payload.
    header: Option<usize>,
    /// The first byte after the zstd frame prefix.
    content: Option<usize>,
}

impl DirectionLog {
    fn data(&mut self, sequence: u64, payload: &[u8]) -> RecordPoints {
        if let Some(sent) = self.frames.get(&sequence) {
            self.view.replays += 1;
            self.view.changed_replays += u64::from(sent.as_ref() != payload);
            return RecordPoints::default();
        }
        self.frames
            .insert(sequence, Bytes::copy_from_slice(payload));
        let decoder = self
            .decoder
            .get_or_insert_with(|| RecordDecoder::new().with_body_zstd(true));
        let mut points = RecordPoints::default();
        let mut rest = payload;
        loop {
            match decoder.decode(&mut rest) {
                Ok(None) => return points,
                Ok(Some(event)) => {
                    let end = payload.len() - rest.len();
                    match event {
                        RecordEvent::Header(header) => match header.kind() {
                            RecordKind::BodyZstd => {
                                self.view.zstd_records += 1;
                                self.view.zstd_raw_bytes += u64::from(header.raw_len());
                                self.view.zstd_wire_bytes +=
                                    u64::from(header.payload_len()) + RECORD_HEADER_LEN as u64;
                                self.in_record = 0;
                                points.header =
                                    points.header.or(end.checked_sub(RECORD_HEADER_LEN));
                            }
                            RecordKind::Body => {
                                self.view.plain_records += 1;
                                self.view.plain_bytes += u64::from(header.payload_len());
                            }
                            _ => {}
                        },
                        RecordEvent::BodyZstd { data, .. } => {
                            let start = end - data.len();
                            let seen = self.in_record;
                            self.in_record += data.len();
                            if (seen..self.in_record).contains(&ZSTD_FRAME_PREFIX_LEN) {
                                points.content = points
                                    .content
                                    .or(Some(start + ZSTD_FRAME_PREFIX_LEN - seen));
                            }
                        }
                        RecordEvent::Head(_) | RecordEvent::Body { .. } => {}
                    }
                }
                // Sticky. Count it once and stop reading this direction.
                Err(_) => {
                    self.view.framing_errors = 1;
                    return points;
                }
            }
        }
    }
}

#[derive(Default)]
struct StreamLog {
    view: StreamView,
    request: DirectionLog,
    response: DirectionLog,
}

/// What to do with one message.
#[derive(Debug, Default, Eq, PartialEq)]
struct Verdict {
    /// Flip this byte to 0xff. As the first content byte it names a Huffman
    /// table that an independent frame cannot have, so no decoder accepts it.
    corrupt: Option<usize>,
    /// Send this many bytes of the message, then close.
    cut: Option<usize>,
}

#[derive(Default)]
struct Log {
    /// By session epoch and stream.
    streams: BTreeMap<(u64, u64), StreamLog>,
    fault: Option<Fault>,
    faults_used: u64,
    data_connections: BTreeMap<u64, CancellationToken>,
    data_connections_seen: u64,
}

impl Log {
    fn message(&mut self, way: Way, binary: bool, message: &[u8]) -> Verdict {
        if !binary {
            if let Ok(ControlMessage::Open(open)) = tunnel_protocol::decode_control(message) {
                let stream = self
                    .streams
                    .entry((open.epoch, open.stream_id))
                    .or_default();
                stream.view.epoch = open.epoch;
                stream.view.stream_id = open.stream_id;
                stream.view.service_id = open.service_id;
                stream.view.marker = open
                    .metadata
                    .get(tunnel_protocol::HTTP_BODY_ZSTD_KEY)
                    .cloned();
                stream.view.reserved = open
                    .metadata
                    .contains_key(tunnel_protocol::http_open::RESERVATION);
            }
            return Verdict::default();
        }
        let Ok(frame) = Frame::decode(message) else {
            return Verdict::default();
        };
        if frame.kind != FrameKind::Data {
            return Verdict::default();
        }
        let stream = self
            .streams
            .entry((frame.epoch, frame.stream_id))
            .or_default();
        let log = match way {
            Way::ToExit => &mut stream.request,
            Way::ToRelay => &mut stream.response,
        };
        let points = log.data(frame.sequence, &frame.payload);
        let verdict = verdict(self.fault, way, points);
        if verdict != Verdict::default() {
            self.fault = None;
            self.faults_used += 1;
        }
        verdict
    }

    fn view(&self) -> TapView {
        TapView {
            streams: self
                .streams
                .values()
                .map(|log| StreamView {
                    request: log.request.view.clone(),
                    response: log.response.view.clone(),
                    ..log.view.clone()
                })
                .collect(),
            faults_used: self.faults_used,
            data_connections: self.data_connections_seen,
        }
    }
}

fn verdict(fault: Option<Fault>, way: Way, points: RecordPoints) -> Verdict {
    let none = Verdict::default();
    match fault {
        Some(Fault::Corrupt(wanted)) if wanted == way => Verdict {
            corrupt: points.content.map(|at| HEADER_LEN + at),
            ..none
        },
        Some(Fault::Cut(wanted, CutAt::RecordHeader)) if wanted == way => Verdict {
            cut: points.header.map(|at| HEADER_LEN + at + 3),
            ..none
        },
        Some(Fault::Cut(wanted, CutAt::RecordPayload)) if wanted == way => Verdict {
            cut: points.content.map(|at| HEADER_LEN + at),
            ..none
        },
        _ => none,
    }
}

enum Command {
    Message {
        way: Way,
        binary: bool,
        message: Vec<u8>,
        reply: oneshot::Sender<(Vec<u8>, Verdict)>,
    },
    DataOpened(u64, CancellationToken),
    Closed(u64),
    Arm(Fault, oneshot::Sender<()>),
    CloseData(oneshot::Sender<usize>),
    View(oneshot::Sender<TapView>),
}

/// The task that owns the log and the armed fault.
async fn own(mut commands: mpsc::Receiver<Command>) {
    let mut log = Log::default();
    while let Some(command) = commands.recv().await {
        match command {
            Command::Message {
                way,
                binary,
                message,
                reply,
            } => {
                let verdict = log.message(way, binary, &message);
                let _ = reply.send((message, verdict));
            }
            Command::DataOpened(id, cancel) => {
                log.data_connections_seen += 1;
                log.data_connections.insert(id, cancel);
            }
            Command::Closed(id) => {
                log.data_connections.remove(&id);
            }
            Command::Arm(fault, reply) => {
                log.fault = Some(fault);
                let _ = reply.send(());
            }
            Command::CloseData(reply) => {
                for cancel in log.data_connections.values() {
                    cancel.cancel();
                }
                let _ = reply.send(log.data_connections.len());
            }
            Command::View(reply) => {
                let _ = reply.send(log.view());
            }
        }
    }
}

/// The device listeners the exit's two kinds of socket go to.
#[derive(Clone, Copy, Debug)]
pub(super) struct Relays {
    pub(super) control: SocketAddr,
    pub(super) data: SocketAddr,
}

pub(super) struct DeviceTap {
    address: SocketAddr,
    commands: mpsc::Sender<Command>,
    cancel: CancellationToken,
    accepting: JoinHandle<()>,
}

impl DeviceTap {
    /// Listen for `device` and forward to these device listeners. A data
    /// socket that reaches another relay than the owner is forwarded by it.
    pub(super) async fn start(
        pki: &FixturePki,
        device: &DeviceFixture,
        relays: Relays,
    ) -> Result<Self> {
        let server = pki.issue_server("device-tap")?;
        let pki_error = |error| HarnessError::Pki(format!("device tap TLS configuration: {error}"));
        let acceptor = TlsAcceptor::from(
            tunnel_transport::load_server_config_from_pem(
                server.certificate_pem.as_bytes(),
                server.private_key_pem.as_bytes(),
                Some(pki.device_ca.certificate_pem.as_bytes()),
            )
            .map_err(pki_error)?,
        );
        let connector = TlsConnector::from(
            tunnel_transport::load_client_config_from_pem(
                device.certificate.certificate_pem.as_bytes(),
                device.certificate.private_key_pem.as_bytes(),
                pki.server_ca.certificate_pem.as_bytes(),
            )
            .map_err(pki_error)?,
        );
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(HarnessError::Io)?;
        let address = listener.local_addr().map_err(HarnessError::Io)?;
        let (commands, queue) = mpsc::channel(COMMAND_QUEUE);
        tokio::spawn(own(queue));
        let cancel = CancellationToken::new();
        let accepting = tokio::spawn(accept(
            listener,
            acceptor,
            connector,
            relays,
            commands.clone(),
            cancel.clone(),
        ));
        Ok(Self {
            address,
            commands,
            cancel,
            accepting,
        })
    }

    pub(super) const fn address(&self) -> SocketAddr {
        self.address
    }

    async fn ask<T>(&self, command: impl FnOnce(oneshot::Sender<T>) -> Command) -> Result<T> {
        let (reply, answer) = oneshot::channel();
        let asked = async {
            self.commands.send(command(reply)).await.ok()?;
            answer.await.ok()
        };
        timeout(COMMAND_TIMEOUT, asked)
            .await
            .ok()
            .flatten()
            .ok_or_else(|| HarnessError::Process("the device tap did not answer".into()))
    }

    /// Damage or cut the next message this fault fits.
    pub(super) async fn arm(&self, fault: Fault) -> Result<()> {
        self.ask(|reply| Command::Arm(fault, reply)).await
    }

    /// Close every data connection, and return how many there were.
    pub(super) async fn close_data(&self) -> Result<usize> {
        self.ask(Command::CloseData).await
    }

    pub(super) async fn view(&self) -> Result<TapView> {
        self.ask(Command::View).await
    }

    pub(super) async fn shutdown(self) -> Result<()> {
        self.cancel.cancel();
        timeout(COMMAND_TIMEOUT, self.accepting)
            .await
            .map_err(|_| HarnessError::Timeout("device tap did not stop".into()))?
            .map_err(|error| HarnessError::Process(format!("device tap: {error}")))
    }
}

async fn accept(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    connector: TlsConnector,
    relays: Relays,
    commands: mpsc::Sender<Command>,
    cancel: CancellationToken,
) {
    let mut connections = JoinSet::new();
    let mut next_id = 0_u64;
    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                let Ok((stream, _)) = accepted else { break };
                next_id += 1;
                let connection = Connection {
                    id: next_id,
                    commands: commands.clone(),
                    cancel: cancel.child_token(),
                };
                connections.spawn(connection.serve(
                    stream,
                    acceptor.clone(),
                    connector.clone(),
                    relays,
                ));
            }
        }
    }
    cancel.cancel();
    while connections.join_next().await.is_some() {}
}

struct Connection {
    id: u64,
    commands: mpsc::Sender<Command>,
    cancel: CancellationToken,
}

impl Connection {
    /// Any error ends the connection, as a network failure would.
    async fn serve(
        self,
        exit: TcpStream,
        acceptor: TlsAcceptor,
        connector: TlsConnector,
        relays: Relays,
    ) {
        let opened = timeout(HANDSHAKE_TIMEOUT, async {
            exit.set_nodelay(true).ok()?;
            let (exit_read, mut exit_write) = tokio::io::split(acceptor.accept(exit).await.ok()?);
            let mut exit_read = BufReader::new(exit_read);
            let request = read_http_head(&mut exit_read).await?;
            let data = request.starts_with(b"GET /v1/tunnel/data");
            let relay = if data { relays.data } else { relays.control };
            let relay = TcpStream::connect(relay).await.ok()?;
            relay.set_nodelay(true).ok()?;
            let name = rustls::pki_types::ServerName::try_from("localhost").ok()?;
            let relay = connector.connect(name, relay).await.ok()?;
            let (relay_read, mut relay_write) = tokio::io::split(relay);
            let mut relay_read = BufReader::new(relay_read);
            write_all(&mut relay_write, &request).await?;
            let response = read_http_head(&mut relay_read).await?;
            write_all(&mut exit_write, &response).await?;
            Some((data, exit_read, exit_write, relay_read, relay_write))
        })
        .await;
        let Ok(Some((data, exit_read, exit_write, relay_read, relay_write))) = opened else {
            return;
        };
        if data {
            let opened = Command::DataOpened(self.id, self.cancel.clone());
            let _ = self.commands.send(opened).await;
        }
        tokio::select! {
            () = self.cancel.cancelled() => {}
            _ = self.pump(Way::ToRelay, exit_read, relay_write) => {}
            _ = self.pump(Way::ToExit, relay_read, exit_write) => {}
        }
        let _ = self.commands.send(Command::Closed(self.id)).await;
    }

    async fn pump(
        &self,
        way: Way,
        mut from: impl AsyncReadExt + Unpin,
        mut to: impl AsyncWriteExt + Unpin,
    ) -> Option<()> {
        loop {
            let (header, message) = read_message(&mut from).await?;
            let (mut message, verdict) = match header.opcode() {
                // Text and binary. Neither peer splits a message.
                opcode @ (1 | 2) => {
                    let (reply, answer) = oneshot::channel();
                    let command = Command::Message {
                        way,
                        binary: opcode == 2,
                        message,
                        reply,
                    };
                    self.commands.send(command).await.ok()?;
                    answer.await.ok()?
                }
                _ => (message, Verdict::default()),
            };
            if let Some(byte) = verdict.corrupt.and_then(|at| message.get_mut(at)) {
                *byte = 0xff;
            }
            header.apply_mask(&mut message);
            to.write_all(&header.bytes).await.ok()?;
            let end = verdict.cut.unwrap_or(message.len()).min(message.len());
            to.write_all(&message[..end]).await.ok()?;
            to.flush().await.ok()?;
            if verdict.cut.is_some() {
                return None;
            }
        }
    }
}

async fn read_http_head(from: &mut (impl AsyncBufReadExt + Unpin)) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let read = from.read_until(b'\n', &mut head).await.ok()?;
        if read == 0 || head.len() > MAX_HTTP_HEAD {
            return None;
        }
    }
    Some(head)
}

async fn write_all(to: &mut (impl AsyncWriteExt + Unpin), bytes: &[u8]) -> Option<()> {
    to.write_all(bytes).await.ok()?;
    to.flush().await.ok()
}

/// A WebSocket frame header as it arrived (RFC 6455, section 5.2).
struct MessageHeader {
    bytes: Vec<u8>,
    mask: Option<[u8; 4]>,
}

impl MessageHeader {
    fn opcode(&self) -> u8 {
        self.bytes[0] & 0x0f
    }

    /// Masks a plain message, or unmasks a masked one.
    fn apply_mask(&self, message: &mut [u8]) {
        if let Some(mask) = self.mask {
            for (byte, key) in message.iter_mut().zip(mask.iter().cycle()) {
                *byte ^= key;
            }
        }
    }
}

/// Read one frame and return its message unmasked.
async fn read_message(from: &mut (impl AsyncReadExt + Unpin)) -> Option<(MessageHeader, Vec<u8>)> {
    let mut bytes = vec![0; 2];
    from.read_exact(&mut bytes).await.ok()?;
    let short = bytes[1] & 0x7f;
    let extended = match short {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    let masked = bytes[1] & 0x80 != 0;
    let fixed = bytes.len();
    bytes.resize(fixed + extended + if masked { 4 } else { 0 }, 0);
    from.read_exact(&mut bytes[fixed..]).await.ok()?;
    let len = if extended == 0 {
        u64::from(short)
    } else {
        bytes[fixed..fixed + extended]
            .iter()
            .fold(0, |len, byte| (len << 8) | u64::from(*byte))
    };
    if len > MAX_MESSAGE {
        return None;
    }
    let mask = if masked {
        bytes[fixed + extended..].try_into().ok()
    } else {
        None
    };
    let mut message = vec![0; usize::try_from(len).ok()?];
    from.read_exact(&mut message).await.ok()?;
    let header = MessageHeader { bytes, mask };
    header.apply_mask(&mut message);
    Some((header, message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_http_forward::{RecordHeader, encode_body, zstd_frame_prefix};

    /// A BODY_ZSTD record with valid framing; the content is never expanded.
    fn zstd_record(raw_len: u16, payload_len: u32) -> Vec<u8> {
        let header = RecordHeader::new_body_zstd(raw_len.into(), payload_len as usize).unwrap();
        let mut record = header.encode().to_vec();
        record.extend(zstd_frame_prefix(raw_len, payload_len));
        record.resize(RECORD_HEADER_LEN + payload_len as usize, 7);
        record
    }

    fn data(sequence: u64, payload: &[u8]) -> Vec<u8> {
        Frame::data(1, 1, 9, sequence, 0, payload.to_vec())
            .encode()
            .unwrap()
    }

    #[test]
    fn the_log_counts_records_and_compares_replays() {
        let mut body = Vec::new();
        encode_body(&[1; 100], &mut body);
        body.extend(zstd_record(4096, 200));
        let mut log = Log::default();
        // Split inside the compressed record's header.
        let (first, second) = body.split_at(108 + 3);
        for (sequence, payload) in [(1, first), (2, second), (2, second), (1, second)] {
            log.message(Way::ToExit, true, &data(sequence, payload));
        }
        let view = log.view();
        let request = &view.streams[0].request;
        assert_eq!((request.plain_records, request.plain_bytes), (1, 100));
        assert_eq!((request.zstd_records, request.zstd_raw_bytes), (1, 4096));
        assert_eq!(request.zstd_wire_bytes, 208);
        assert_eq!((request.replays, request.changed_replays), (2, 1));
        assert_eq!(request.framing_errors, 0);
        assert_eq!(view.streams[0].response.body_raw_bytes(), 0);
    }

    #[test]
    fn a_fault_waits_for_a_record_it_fits_and_is_used_once() {
        let mut plain = Vec::new();
        encode_body(&[1; 100], &mut plain);
        let mut mixed = plain.clone();
        mixed.extend(zstd_record(4096, 200));
        let record = HEADER_LEN + plain.len();
        for (fault, corrupt, cut) in [
            (Fault::Corrupt(Way::ToRelay), Some(record + 18), None),
            (
                Fault::Cut(Way::ToRelay, CutAt::RecordHeader),
                None,
                Some(record + 3),
            ),
            (
                Fault::Cut(Way::ToRelay, CutAt::RecordPayload),
                None,
                Some(record + 18),
            ),
        ] {
            let mut log = Log {
                fault: Some(fault),
                ..Log::default()
            };
            let none = Verdict::default();
            assert_eq!(log.message(Way::ToRelay, true, &data(1, &plain)), none);
            assert_eq!(log.message(Way::ToExit, true, &data(1, &mixed)), none);
            let expected = Verdict { corrupt, cut };
            assert_eq!(log.message(Way::ToRelay, true, &data(2, &mixed)), expected);
            assert_eq!(log.message(Way::ToRelay, true, &data(3, &mixed)), none);
            assert_eq!(log.view().faults_used, 1);
        }
    }

    #[tokio::test]
    async fn frames_of_every_length_form_and_mask_round_trip() {
        for len in [0_usize, 5, 125, 126, 70_000] {
            for mask in [None, Some([1, 2, 3, 4])] {
                let bit = if mask.is_some() { 0x80 } else { 0 };
                let mut bytes = vec![0x82];
                match len {
                    0..126 => bytes.push(bit | len as u8),
                    126..65_536 => {
                        bytes.push(bit | 126);
                        bytes.extend((len as u16).to_be_bytes());
                    }
                    _ => {
                        bytes.push(bit | 127);
                        bytes.extend((len as u64).to_be_bytes());
                    }
                }
                bytes.extend(mask.iter().flatten());
                let message: Vec<u8> = (0..len).map(|index| index as u8).collect();
                let header = MessageHeader { bytes, mask };
                let mut wire = message.clone();
                header.apply_mask(&mut wire);
                let input = [header.bytes.as_slice(), &wire].concat();
                let (read, body) = read_message(&mut input.as_slice()).await.unwrap();
                assert_eq!(read.opcode(), 2);
                assert_eq!((read.bytes, read.mask, body), (header.bytes, mask, message));
            }
        }
        // A length over the bound ends the connection.
        let mut huge: &[u8] = &[0x82, 127, 0, 0, 0, 0, 0, 0x10, 0, 0];
        assert!(read_message(&mut huge).await.is_none());
    }
}
