//! One-shot Redis replication over a verified, exclusive connection.
//!
//! The transport recognizes only the SYNC/PSYNC handshake and snapshot
//! framing. It leaves RDB and subsequent replication bytes opaque. Shared and
//! leased lanes continue to refuse these commands.

mod ack;
mod limits;

#[cfg(test)]
mod tests;

pub use limits::ReplicationLimits;

use std::fmt;

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    time::Instant,
};

use crate::{
    connect::Verified,
    error::{Error, ErrorLine, Kind, Sent, Stage, Violation, broken},
    pipeline::encode_command,
};

const EOF_MARKER_BYTES: usize = 40;
const READ_BUFFER_BYTES: usize = 8 * 1024;
const COMMAND_BYTES: usize = 256;
const MAX_KEEPALIVE_BYTES: usize = 1024;

/// A 40-character hexadecimal Redis replication ID.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReplicationId([u8; 40]);

impl ReplicationId {
    /// Parse the 40-character hexadecimal ID returned by Redis.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 40 || !bytes.iter().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let mut id = [0; 40];
        id.copy_from_slice(bytes);
        Some(Self(id))
    }

    /// The exact bytes to use in a later PSYNC cursor.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 40] {
        &self.0
    }
}

impl fmt::Debug for ReplicationId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ReplicationId")
    }
}

/// The history and offset supplied to PSYNC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PsyncCursor {
    /// Request a full synchronization with `PSYNC ? -1`.
    Fresh,
    /// Ask Redis to continue this replication history at the first requested byte, `offset`.
    Resume {
        /// History identifier accepted by the caller.
        replication_id: ReplicationId,
        /// First byte requested from the backlog, one past the last applied offset.
        offset: u64,
    },
}

/// The supported replication command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplicationRequest {
    /// Legacy full synchronization. No REPLCONF capability negotiation is sent.
    Sync,
    /// PSYNC with an explicit fresh or resumable cursor.
    Psync(PsyncCursor),
}

/// Snapshot frame announced after a full synchronization response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotFraming {
    /// `$<length>\r\n` followed by exactly this many opaque bytes.
    FixedLength { bytes: u64 },
    /// `$EOF:<40-byte marker>\r\n` followed by opaque bytes and that marker.
    DisklessEof,
}

/// Result of an explicit `REPLCONF ACK` write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplicationAck {
    /// The command was written and flushed locally. Redis sends no reply, so
    /// this does not confirm that it processed the offset.
    SentUnconfirmed { offset: u64 },
}

/// The fully parsed control response to SYNC or PSYNC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplicationResponse {
    /// Redis requires an RDB snapshot before the command stream.
    Full {
        /// Replication history identifier supplied by PSYNC, if used.
        replication_id: Option<ReplicationId>,
        /// Replication offset supplied by PSYNC, if used.
        offset: Option<u64>,
        /// The accepted opaque RDB boundary.
        snapshot: SnapshotFraming,
    },
    /// Redis accepted the PSYNC cursor and will continue without an RDB file.
    Partial {
        /// New history identifier supplied by PSYNC2, if present.
        replication_id: Option<ReplicationId>,
    },
}

/// Whether one returned chunk belongs to the RDB or the ongoing stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplicationChunkKind {
    Snapshot,
    Stream,
}

/// Opaque replication bytes. `snapshot_complete` marks the chunk that ends a
/// full-sync RDB transfer; the next pull begins at the command stream.
#[derive(Clone, PartialEq, Eq)]
pub struct ReplicationChunk {
    /// Whether these bytes belong to the RDB or subsequent replication stream.
    pub kind: ReplicationChunkKind,
    /// Opaque bytes, bounded by the session's `chunk_bytes` limit.
    pub bytes: Vec<u8>,
    /// True only for the final chunk of a full-sync snapshot.
    pub snapshot_complete: bool,
}

impl fmt::Debug for ReplicationChunk {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReplicationChunk")
            .field("kind", &self.kind)
            .field("bytes_len", &self.bytes.len())
            .field("snapshot_complete", &self.snapshot_complete)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransferState {
    Fixed { remaining: u64 },
    Diskless { marker: [u8; EOF_MARKER_BYTES] },
    Stream,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransferEvent {
    FixedBytes(u64),
    DisklessBytes,
    DisklessComplete,
    StreamBytes,
}

#[derive(Clone, Copy)]
struct AckProgress {
    base_offset: u64,
    delivered_bytes: u64,
    last_sent_offset: Option<u64>,
}

impl AckProgress {
    const fn new(base_offset: u64) -> Self {
        Self {
            base_offset,
            delivered_bytes: 0,
            last_sent_offset: None,
        }
    }
}

fn transition(state: TransferState, event: TransferEvent) -> Option<TransferState> {
    match (state, event) {
        (TransferState::Fixed { remaining }, TransferEvent::FixedBytes(bytes))
            if bytes <= remaining =>
        {
            if bytes == remaining {
                Some(TransferState::Stream)
            } else {
                Some(TransferState::Fixed {
                    remaining: remaining - bytes,
                })
            }
        }
        (TransferState::Diskless { marker }, TransferEvent::DisklessBytes) => {
            Some(TransferState::Diskless { marker })
        }
        (TransferState::Diskless { .. }, TransferEvent::DisklessComplete)
        | (TransferState::Stream, TransferEvent::StreamBytes) => Some(TransferState::Stream),
        _ => None,
    }
}

/// An exclusive live replication session.
///
/// Each call to [`Self::pull`] uses one absolute deadline and returns at most
/// `limits.chunk_bytes`. Cancelling or failing a pull drops the socket, since
/// a partially consumed replication frame cannot safely be resumed here.
pub struct ReplicationSession<S, I> {
    stream: Option<S>,
    identity: I,
    response: ReplicationResponse,
    state: TransferState,
    ack: Option<AckProgress>,
    snapshot_seen: u64,
    input: Vec<u8>,
    input_at: usize,
    limits: ReplicationLimits,
}

impl<S, I> ReplicationSession<S, I> {
    /// The identity returned by the factory's verification on this socket.
    #[must_use]
    pub fn identity(&self) -> &I {
        &self.identity
    }

    /// Full or partial synchronization response metadata.
    #[must_use]
    pub fn response(&self) -> &ReplicationResponse {
        &self.response
    }
}

impl<S, I> fmt::Debug for ReplicationSession<S, I> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let phase = match self.state {
            TransferState::Fixed { .. } => "fixed snapshot",
            TransferState::Diskless { .. } => "diskless snapshot",
            TransferState::Stream => "stream",
        };
        formatter
            .debug_struct("ReplicationSession")
            .field("phase", &phase)
            .field("open", &self.stream.is_some())
            .field("response", &self.response)
            .finish_non_exhaustive()
    }
}

impl<S, I> ReplicationSession<S, I>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Pull one bounded, opaque snapshot or replication-stream chunk.
    ///
    /// `deadline` is absolute. A timed-out, failed, or cancelled call closes
    /// the connection and cannot be replayed on this session.
    pub async fn pull(&mut self, deadline: Instant) -> Result<ReplicationChunk, Error> {
        let stage = if self.state == TransferState::Stream {
            Stage::ReplicationStream
        } else {
            Stage::ReplicationSnapshot
        };
        let Some(mut stream) = self.stream.take() else {
            return Err(Error::unanswered(Kind::Closed).at(stage));
        };
        if deadline <= Instant::now() {
            return Err(Error::unsent(Kind::TimedOut, stage));
        }

        let result =
            crate::line::timeout_after_pending(deadline, self.pull_from(&mut stream, stage)).await;
        match result {
            Ok(Ok(chunk)) => {
                self.stream = Some(stream);
                Ok(chunk)
            }
            Ok(Err(error)) => Err(error),
            Err(_) => Err(Error::new(Kind::TimedOut, stage, Sent::Answered)),
        }
    }

    /// Tell Redis that the caller has applied through `offset` on this PSYNC
    /// history. ACK has no response, so success means only that the command
    /// was written and flushed locally. No ACK is sent automatically, and an
    /// ambiguous or cancelled write retires the connection.
    ///
    /// The session must be in its stream phase. `offset` must be at least the
    /// full-sync or resume base, no greater than that base plus stream bytes
    /// already returned by [`Self::pull`], and no lower than the last ACK this
    /// session sent. The range is limited to signed 64-bit Redis offsets.
    pub async fn acknowledge_applied(
        &mut self,
        offset: u64,
        deadline: Instant,
    ) -> Result<ReplicationAck, Error> {
        let stage = Stage::ReplicationStream;
        if self.state != TransferState::Stream {
            return Err(Error::unsent(
                Kind::Refused("snapshot must be complete before ACK"),
                Stage::ReplicationSnapshot,
            ));
        }
        let Some(progress) = self.ack else {
            return Err(Error::unsent(
                Kind::Refused("ACK requires a PSYNC response with a known offset base"),
                stage,
            ));
        };
        if !ack::offset_allowed(
            progress.base_offset,
            progress.delivered_bytes,
            progress.last_sent_offset,
            offset,
        ) {
            return Err(Error::unsent(
                Kind::Refused("ACK offset is outside the applied stream range"),
                stage,
            ));
        }
        if deadline <= Instant::now() {
            return Err(Error::unsent(Kind::TimedOut, stage));
        }
        let Some(mut stream) = self.stream.take() else {
            return Err(Error::unanswered(Kind::Closed).at(stage));
        };
        let offset_text = offset.to_string();
        let mut sent = Sent::No;
        let result = crate::line::timeout_after_pending(
            deadline,
            write_command(
                &mut stream,
                &[b"REPLCONF", b"ACK", offset_text.as_bytes()],
                stage,
                &mut sent,
            ),
        )
        .await;
        match result {
            Ok(Ok(())) => {
                if let Some(progress) = &mut self.ack {
                    progress.last_sent_offset = Some(offset);
                }
                self.stream = Some(stream);
                Ok(ReplicationAck::SentUnconfirmed { offset })
            }
            Ok(Err(error)) => Err(error),
            Err(_) => Err(Error::new(Kind::TimedOut, stage, sent)),
        }
    }

    async fn pull_from(&mut self, stream: &mut S, stage: Stage) -> Result<ReplicationChunk, Error> {
        match self.state {
            TransferState::Fixed { remaining } => self.pull_fixed(stream, remaining, stage).await,
            TransferState::Diskless { marker } => self.pull_diskless(stream, marker, stage).await,
            TransferState::Stream => self.pull_stream(stream, stage).await,
        }
    }

    async fn pull_fixed(
        &mut self,
        stream: &mut S,
        remaining: u64,
        stage: Stage,
    ) -> Result<ReplicationChunk, Error> {
        if remaining == 0 {
            self.state = transition(self.state, TransferEvent::FixedBytes(0))
                .ok_or_else(|| replication_error(Kind::Protocol(Violation::Syntax), stage))?;
            return Ok(snapshot_chunk(Vec::new(), true));
        }
        let wanted = limits::fixed_chunk_len(remaining, self.limits.chunk_bytes);
        let mut bytes = vec![0; wanted];
        let read = stream
            .read(&mut bytes)
            .await
            .map_err(|error| replication_error(broken(&error), stage))?;
        if read == 0 {
            return Err(replication_error(Kind::Closed, stage));
        }
        bytes.truncate(read);
        let next = remaining - read as u64;
        self.snapshot_seen = limits::snapshot_progress(
            self.snapshot_seen,
            read as u64,
            self.limits.max_snapshot_bytes,
        )
        .ok_or_else(|| replication_error(Kind::Protocol(Violation::Limit), stage))?;
        self.state = transition(self.state, TransferEvent::FixedBytes(read as u64))
            .ok_or_else(|| replication_error(Kind::Protocol(Violation::Syntax), stage))?;
        let complete = next == 0;
        Ok(snapshot_chunk(bytes, complete))
    }

    async fn pull_diskless(
        &mut self,
        stream: &mut S,
        marker: [u8; EOF_MARKER_BYTES],
        stage: Stage,
    ) -> Result<ReplicationChunk, Error> {
        loop {
            let (marker_at, safe_bytes) = {
                let available = &self.input[self.input_at..];
                (
                    find_marker(available, &marker),
                    available.len().saturating_sub(EOF_MARKER_BYTES - 1),
                )
            };
            if let Some(marker_at) = marker_at {
                if limits::snapshot_progress(
                    self.snapshot_seen,
                    marker_at as u64,
                    self.limits.max_snapshot_bytes,
                )
                .is_none()
                {
                    return Err(replication_error(Kind::Protocol(Violation::Limit), stage));
                }
                if marker_at == 0 {
                    self.consume_input(EOF_MARKER_BYTES);
                    self.state = transition(self.state, TransferEvent::DisklessComplete)
                        .ok_or_else(|| {
                            replication_error(Kind::Protocol(Violation::Syntax), stage)
                        })?;
                    return Ok(snapshot_chunk(Vec::new(), true));
                }
                let amount = marker_at.min(self.limits.chunk_bytes);
                let complete = amount == marker_at;
                let bytes = self.take_input(amount);
                self.snapshot_seen = limits::snapshot_progress(
                    self.snapshot_seen,
                    amount as u64,
                    self.limits.max_snapshot_bytes,
                )
                .ok_or_else(|| replication_error(Kind::Protocol(Violation::Limit), stage))?;
                if complete {
                    self.consume_input(EOF_MARKER_BYTES);
                    self.state = transition(self.state, TransferEvent::DisklessComplete)
                        .ok_or_else(|| {
                            replication_error(Kind::Protocol(Violation::Syntax), stage)
                        })?;
                } else {
                    self.state =
                        transition(self.state, TransferEvent::DisklessBytes).ok_or_else(|| {
                            replication_error(Kind::Protocol(Violation::Syntax), stage)
                        })?;
                }
                return Ok(snapshot_chunk(bytes, complete));
            }

            if safe_bytes > 0 {
                if limits::snapshot_progress(
                    self.snapshot_seen,
                    safe_bytes as u64,
                    self.limits.max_snapshot_bytes,
                )
                .is_none()
                {
                    return Err(replication_error(Kind::Protocol(Violation::Limit), stage));
                }
                let amount = safe_bytes.min(self.limits.chunk_bytes);
                let bytes = self.take_input(amount);
                self.snapshot_seen = limits::snapshot_progress(
                    self.snapshot_seen,
                    amount as u64,
                    self.limits.max_snapshot_bytes,
                )
                .ok_or_else(|| replication_error(Kind::Protocol(Violation::Limit), stage))?;
                self.state = transition(self.state, TransferEvent::DisklessBytes)
                    .ok_or_else(|| replication_error(Kind::Protocol(Violation::Syntax), stage))?;
                return Ok(snapshot_chunk(bytes, false));
            }

            self.fill_input(stream, stage).await?;
        }
    }

    async fn pull_stream(
        &mut self,
        stream: &mut S,
        stage: Stage,
    ) -> Result<ReplicationChunk, Error> {
        let available = self.input.len() - self.input_at;
        if available > 0 {
            let amount = available.min(self.limits.chunk_bytes);
            self.state = transition(self.state, TransferEvent::StreamBytes)
                .ok_or_else(|| replication_error(Kind::Protocol(Violation::Syntax), stage))?;
            self.record_stream_bytes(amount, stage)?;
            return Ok(ReplicationChunk {
                kind: ReplicationChunkKind::Stream,
                bytes: self.take_input(amount),
                snapshot_complete: false,
            });
        }

        let mut bytes = vec![0; self.limits.chunk_bytes];
        let read = stream
            .read(&mut bytes)
            .await
            .map_err(|error| replication_error(broken(&error), stage))?;
        if read == 0 {
            return Err(replication_error(Kind::Closed, stage));
        }
        bytes.truncate(read);
        self.state = transition(self.state, TransferEvent::StreamBytes)
            .ok_or_else(|| replication_error(Kind::Protocol(Violation::Syntax), stage))?;
        self.record_stream_bytes(read, stage)?;
        Ok(ReplicationChunk {
            kind: ReplicationChunkKind::Stream,
            bytes,
            snapshot_complete: false,
        })
    }

    fn record_stream_bytes(&mut self, amount: usize, stage: Stage) -> Result<(), Error> {
        if let Some(progress) = &mut self.ack {
            progress.delivered_bytes = ack::delivered_after(
                progress.base_offset,
                progress.delivered_bytes,
                amount as u64,
            )
            .ok_or_else(|| replication_error(Kind::Protocol(Violation::Limit), stage))?;
        }
        Ok(())
    }

    async fn fill_input(&mut self, stream: &mut S, stage: Stage) -> Result<(), Error> {
        self.compact_input();
        let mut incoming = [0; READ_BUFFER_BYTES];
        let read = stream
            .read(&mut incoming)
            .await
            .map_err(|error| replication_error(broken(&error), stage))?;
        if read == 0 {
            return Err(replication_error(Kind::Closed, stage));
        }
        self.input.extend_from_slice(&incoming[..read]);
        Ok(())
    }

    fn take_input(&mut self, amount: usize) -> Vec<u8> {
        let start = self.input_at;
        let end = start + amount;
        let bytes = self.input[start..end].to_vec();
        self.consume_input(amount);
        bytes
    }

    fn consume_input(&mut self, amount: usize) {
        self.input_at += amount;
        if self.input_at == self.input.len() {
            self.input.clear();
            self.input_at = 0;
        }
    }

    fn compact_input(&mut self) {
        if self.input_at > 0 {
            self.input.drain(..self.input_at);
            self.input_at = 0;
        }
    }
}

fn snapshot_chunk(bytes: Vec<u8>, complete: bool) -> ReplicationChunk {
    ReplicationChunk {
        kind: ReplicationChunkKind::Snapshot,
        bytes,
        snapshot_complete: complete,
    }
}

fn replication_error(kind: Kind, stage: Stage) -> Error {
    Error::new(kind, stage, Sent::Answered)
}

/// Consume the already verified connection. This future owns the socket until
/// the complete control response and (for full sync) snapshot preamble arrive.
pub(crate) async fn start<S, I>(
    verified: Verified<S, I>,
    request: ReplicationRequest,
    limits: ReplicationLimits,
    deadline: Instant,
) -> Result<ReplicationSession<S, I>, Error>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    I: Send + Sync + 'static,
{
    if !limits.valid() {
        return Err(Error::unsent(
            Kind::Refused("replication limits are outside the supported bounds"),
            Stage::Check,
        ));
    }
    if let ReplicationRequest::Psync(PsyncCursor::Resume { offset, .. }) = request
        && offset > ack::MAX_REPLICATION_OFFSET
    {
        return Err(Error::unsent(
            Kind::Refused("PSYNC offset exceeds Redis's signed offset range"),
            Stage::Check,
        ));
    }
    if deadline <= Instant::now() {
        return Err(Error::unsent(Kind::TimedOut, Stage::Check));
    }

    let identity = verified.identity;
    let mut stream = verified.line.into_stream();
    let mut stage = Stage::ReplicationHandshake;
    let mut sent = Sent::No;
    let result = crate::line::timeout_after_pending(deadline, async {
        let (response, state, ack) = match request {
            ReplicationRequest::Sync => {
                let line = send_command_line(
                    &mut stream,
                    &[b"SYNC"],
                    limits,
                    Stage::ReplicationSnapshot,
                    true,
                    &mut stage,
                    &mut sent,
                )
                .await?;
                if let Some(error) = server_error(&line, stage) {
                    return Err(error);
                }
                let (framing, snapshot) =
                    parse_snapshot_header(&line, limits.max_snapshot_bytes)
                        .map_err(|violation| Error::new(Kind::Protocol(violation), stage, sent))?;
                if matches!(framing, SnapshotFraming::DisklessEof) {
                    return Err(Error::new(
                        Kind::Refused("diskless framing is unsupported for legacy SYNC"),
                        stage,
                        sent,
                    ));
                }
                (
                    ReplicationResponse::Full {
                        replication_id: None,
                        offset: None,
                        snapshot: framing,
                    },
                    snapshot,
                    None,
                )
            }
            ReplicationRequest::Psync(cursor) => {
                let ack_base = match cursor {
                    PsyncCursor::Fresh => None,
                    // Redis starts the partial transfer at the requested byte.
                    // The caller can only have applied through its predecessor.
                    PsyncCursor::Resume { offset, .. } => offset.checked_sub(1),
                };
                let line = send_command_line(
                    &mut stream,
                    &[b"REPLCONF", b"capa", b"eof", b"capa", b"psync2"],
                    limits,
                    Stage::ReplicationHandshake,
                    false,
                    &mut stage,
                    &mut sent,
                )
                .await?;
                expect_ok(&line, stage)?;

                let (id, offset) = match cursor {
                    PsyncCursor::Fresh => (b"?".to_vec(), String::from("-1")),
                    PsyncCursor::Resume {
                        replication_id,
                        offset,
                    } => (replication_id.as_bytes().to_vec(), offset.to_string()),
                };
                let line = send_command_line(
                    &mut stream,
                    &[b"PSYNC".as_slice(), id.as_slice(), offset.as_bytes()],
                    limits,
                    Stage::ReplicationHandshake,
                    false,
                    &mut stage,
                    &mut sent,
                )
                .await?;
                let response = parse_psync_response(&line, stage)?;
                match response {
                    ParsedPsync::Partial { replication_id } => (
                        ReplicationResponse::Partial { replication_id },
                        TransferState::Stream,
                        ack_base.map(AckProgress::new),
                    ),
                    ParsedPsync::Full {
                        replication_id,
                        offset,
                    } => {
                        stage = Stage::ReplicationSnapshot;
                        let header =
                            read_line(&mut stream, limits.line_bytes, true, stage, sent).await?;
                        let (framing, snapshot) =
                            parse_snapshot_header(&header, limits.max_snapshot_bytes).map_err(
                                |violation| Error::new(Kind::Protocol(violation), stage, sent),
                            )?;
                        (
                            ReplicationResponse::Full {
                                replication_id: Some(replication_id),
                                offset: Some(offset),
                                snapshot: framing,
                            },
                            snapshot,
                            Some(AckProgress::new(offset)),
                        )
                    }
                }
            }
        };
        Ok((response, state, ack))
    })
    .await;

    let (response, state, ack) = match result {
        Ok(Ok(started)) => started,
        Ok(Err(error)) => return Err(error),
        Err(_) => return Err(Error::new(Kind::TimedOut, stage, sent)),
    };
    Ok(ReplicationSession {
        stream: Some(stream),
        identity,
        response,
        state,
        ack,
        snapshot_seen: 0,
        input: Vec::new(),
        input_at: 0,
        limits,
    })
}

async fn send_command_line<S>(
    stream: &mut S,
    fields: &[&[u8]],
    limits: ReplicationLimits,
    command_stage: Stage,
    skip_keepalives: bool,
    stage: &mut Stage,
    sent: &mut Sent,
) -> Result<Vec<u8>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    *stage = command_stage;
    write_command(stream, fields, *stage, sent).await?;
    let line = read_line(stream, limits.line_bytes, skip_keepalives, *stage, *sent).await?;
    *sent = Sent::Answered;
    Ok(line)
}

async fn write_command<S>(
    stream: &mut S,
    fields: &[&[u8]],
    stage: Stage,
    sent: &mut Sent,
) -> Result<(), Error>
where
    S: AsyncWrite + Unpin,
{
    *sent = Sent::No;
    let command = encode_command(fields, COMMAND_BYTES).map_err(|error| error.at(stage))?;
    let mut at = 0;
    while at < command.len() {
        let written = stream
            .write(&command[at..])
            .await
            .map_err(|error| Error::new(broken(&error), stage, *sent))?;
        if written == 0 {
            return Err(Error::new(
                Kind::Io(std::io::ErrorKind::WriteZero),
                stage,
                *sent,
            ));
        }
        at += written;
        *sent = Sent::Unknown;
    }
    stream
        .flush()
        .await
        .map_err(|error| Error::new(broken(&error), stage, *sent))?;
    Ok(())
}

async fn read_line<S>(
    stream: &mut S,
    maximum: usize,
    skip_keepalives: bool,
    stage: Stage,
    sent: Sent,
) -> Result<Vec<u8>, Error>
where
    S: AsyncRead + Unpin,
{
    let mut line = Vec::with_capacity(maximum.min(128));
    let mut keepalives = 0;
    loop {
        let mut byte = [0];
        stream
            .read_exact(&mut byte)
            .await
            .map_err(|error| Error::new(broken(&error), stage, sent))?;
        match byte[0] {
            b'\r' => {
                stream
                    .read_exact(&mut byte)
                    .await
                    .map_err(|error| Error::new(broken(&error), stage, sent))?;
                if byte[0] != b'\n' {
                    return Err(Error::new(Kind::Protocol(Violation::Framing), stage, sent));
                }
                return Ok(line);
            }
            b'\n' if skip_keepalives && line.is_empty() => {
                keepalives += 1;
                if keepalives > MAX_KEEPALIVE_BYTES {
                    return Err(Error::new(Kind::Protocol(Violation::Limit), stage, sent));
                }
            }
            b'\n' => {
                return Err(Error::new(Kind::Protocol(Violation::Framing), stage, sent));
            }
            value => {
                if line.len() == maximum {
                    return Err(Error::new(Kind::Protocol(Violation::Limit), stage, sent));
                }
                line.push(value);
            }
        }
    }
}

fn expect_ok(line: &[u8], stage: Stage) -> Result<(), Error> {
    if let Some(error) = server_error(line, stage) {
        return Err(error);
    }
    if line == b"+OK" {
        Ok(())
    } else {
        Err(replication_error(Kind::Protocol(Violation::Syntax), stage))
    }
}

fn server_error(line: &[u8], stage: Stage) -> Option<Error> {
    line.strip_prefix(b"-")
        .map(|error| Error::answered(ErrorLine::new(error)).at(stage))
}

enum ParsedPsync {
    Full {
        replication_id: ReplicationId,
        offset: u64,
    },
    Partial {
        replication_id: Option<ReplicationId>,
    },
}

fn parse_psync_response(line: &[u8], stage: Stage) -> Result<ParsedPsync, Error> {
    if let Some(error) = server_error(line, stage) {
        return Err(error);
    }
    let Some(body) = line.strip_prefix(b"+") else {
        return Err(replication_error(Kind::Protocol(Violation::Syntax), stage));
    };
    let mut words = body
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|word| !word.is_empty());
    let Some(kind) = words.next() else {
        return Err(replication_error(Kind::Protocol(Violation::Syntax), stage));
    };
    match kind {
        b"FULLRESYNC" => {
            let Some(id) = words.next().and_then(ReplicationId::parse) else {
                return Err(replication_error(Kind::Protocol(Violation::Syntax), stage));
            };
            let Some(offset) = words
                .next()
                .and_then(parse_decimal)
                .filter(|offset| *offset <= ack::MAX_REPLICATION_OFFSET)
            else {
                return Err(replication_error(Kind::Protocol(Violation::Syntax), stage));
            };
            if words.next().is_some() {
                return Err(replication_error(Kind::Protocol(Violation::Syntax), stage));
            }
            Ok(ParsedPsync::Full {
                replication_id: id,
                offset,
            })
        }
        b"CONTINUE" => {
            let replication_id =
                match words.next() {
                    Some(id) => Some(ReplicationId::parse(id).ok_or_else(|| {
                        replication_error(Kind::Protocol(Violation::Syntax), stage)
                    })?),
                    None => None,
                };
            if words.next().is_some() {
                return Err(replication_error(Kind::Protocol(Violation::Syntax), stage));
            }
            Ok(ParsedPsync::Partial { replication_id })
        }
        _ => Err(replication_error(Kind::Protocol(Violation::Syntax), stage)),
    }
}

fn parse_snapshot_header(
    line: &[u8],
    maximum: u64,
) -> Result<(SnapshotFraming, TransferState), Violation> {
    if let Some(marker) = line.strip_prefix(b"$EOF:") {
        if marker.len() != EOF_MARKER_BYTES || !marker.iter().all(u8::is_ascii_hexdigit) {
            return Err(Violation::Syntax);
        }
        let mut delimiter = [0; EOF_MARKER_BYTES];
        delimiter.copy_from_slice(marker);
        return Ok((
            SnapshotFraming::DisklessEof,
            TransferState::Diskless { marker: delimiter },
        ));
    }
    let Some(length) = line.strip_prefix(b"$").and_then(parse_decimal) else {
        return Err(Violation::Syntax);
    };
    if limits::snapshot_progress(0, length, maximum).is_none() {
        return Err(Violation::Limit);
    }
    Ok((
        SnapshotFraming::FixedLength { bytes: length },
        TransferState::Fixed { remaining: length },
    ))
}

fn parse_decimal(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    bytes.iter().try_fold(0u64, |value, byte| {
        if !byte.is_ascii_digit() {
            return None;
        }
        value.checked_mul(10)?.checked_add(u64::from(*byte - b'0'))
    })
}

fn find_marker(bytes: &[u8], marker: &[u8; EOF_MARKER_BYTES]) -> Option<usize> {
    bytes
        .windows(EOF_MARKER_BYTES)
        .position(|window| window == marker)
}
