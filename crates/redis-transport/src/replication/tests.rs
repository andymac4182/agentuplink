use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    sync::mpsc,
    time::{Instant, timeout},
};

use crate::{ConnectConfig, Dial, Error, Factory, Fresh, Verify};

use super::*;

const ID: &[u8; 40] = b"0123456789abcdef0123456789abcdef01234567";
const REPLCONF: &[u8] =
    b"*5\r\n$8\r\nREPLCONF\r\n$4\r\ncapa\r\n$3\r\neof\r\n$4\r\ncapa\r\n$6\r\npsync2\r\n";
const FRESH_PSYNC: &[u8] = b"*3\r\n$5\r\nPSYNC\r\n$1\r\n?\r\n$2\r\n-1\r\n";
const SYNC: &[u8] = b"*1\r\n$4\r\nSYNC\r\n";

struct MemoryDial(mpsc::UnboundedSender<DuplexStream>, usize);

impl Dial for MemoryDial {
    type Stream = DuplexStream;

    async fn dial(&self, _deadline: Instant) -> Result<Self::Stream, Error> {
        let (client, peer) = duplex(self.1);
        self.0.send(peer).expect("test peer receiver stays open");
        Ok(client)
    }
}

struct Accept;

impl Verify for Accept {
    type Identity = u8;

    async fn verify(&self, _connection: &mut Fresh<'_>) -> Result<Self::Identity, Error> {
        Ok(7)
    }
}

fn factory() -> (
    Factory<Accept, MemoryDial>,
    mpsc::UnboundedReceiver<DuplexStream>,
) {
    factory_with_capacity(16 * 1024)
}

fn factory_with_capacity(
    capacity: usize,
) -> (
    Factory<Accept, MemoryDial>,
    mpsc::UnboundedReceiver<DuplexStream>,
) {
    let (send, receive) = mpsc::unbounded_channel();
    (
        Factory::new(
            MemoryDial(send, capacity),
            Default::default(),
            Accept,
            ConnectConfig::default(),
        ),
        receive,
    )
}

async fn expect_wire(peer: &mut DuplexStream, expected: &[u8]) {
    let mut actual = vec![0; expected.len()];
    peer.read_exact(&mut actual).await.unwrap();
    assert_eq!(actual, expected);
}

fn ack_wire(offset: u64) -> Vec<u8> {
    let offset = offset.to_string();
    format!(
        "*3\r\n$8\r\nREPLCONF\r\n$3\r\nACK\r\n${}\r\n{}\r\n",
        offset.len(),
        offset
    )
    .into_bytes()
}

async fn fresh_psync(peer: &mut DuplexStream, response: &[u8]) {
    expect_wire(peer, REPLCONF).await;
    peer.write_all(b"+OK\r\n").await.unwrap();
    expect_wire(peer, FRESH_PSYNC).await;
    peer.write_all(response).await.unwrap();
}

fn limits(chunk_bytes: usize, max_snapshot_bytes: u64) -> ReplicationLimits {
    ReplicationLimits {
        chunk_bytes,
        max_snapshot_bytes,
        ..ReplicationLimits::default()
    }
}

#[test]
fn chunk_debug_reports_size_without_payload_bytes() {
    let chunk = ReplicationChunk {
        kind: ReplicationChunkKind::Stream,
        bytes: b"synthetic-payload".to_vec(),
        snapshot_complete: false,
    };
    let debug = format!("{chunk:?}");
    assert!(debug.contains("bytes_len: 17"));
    assert!(!debug.contains("synthetic-payload"));
}

#[test]
fn transfer_transition_table_keeps_bounds_and_only_finishes_snapshots() {
    let marker = [b'a'; EOF_MARKER_BYTES];
    let fixed = TransferState::Fixed { remaining: 5 };
    let diskless = TransferState::Diskless { marker };
    let cases = [
        (
            fixed,
            TransferEvent::FixedBytes(2),
            Some(TransferState::Fixed { remaining: 3 }),
        ),
        (
            fixed,
            TransferEvent::FixedBytes(5),
            Some(TransferState::Stream),
        ),
        (fixed, TransferEvent::FixedBytes(6), None),
        (diskless, TransferEvent::DisklessBytes, Some(diskless)),
        (
            diskless,
            TransferEvent::DisklessComplete,
            Some(TransferState::Stream),
        ),
        (
            TransferState::Stream,
            TransferEvent::StreamBytes,
            Some(TransferState::Stream),
        ),
        (TransferState::Stream, TransferEvent::DisklessComplete, None),
    ];
    for (state, event, expected) in cases {
        assert_eq!(transition(state, event), expected);
    }
}

#[test]
fn psync_server_offsets_must_fit_redis_signed_long_long() {
    let maximum = ack::MAX_REPLICATION_OFFSET;
    let accepted = format!("+FULLRESYNC {} {maximum}", std::str::from_utf8(ID).unwrap());
    assert!(matches!(
        parse_psync_response(accepted.as_bytes(), Stage::ReplicationHandshake),
        Ok(ParsedPsync::Full { offset, .. }) if offset == maximum
    ));

    let outside = format!(
        "+FULLRESYNC {} {}",
        std::str::from_utf8(ID).unwrap(),
        maximum + 1
    );
    assert!(matches!(
        parse_psync_response(outside.as_bytes(), Stage::ReplicationHandshake),
        Err(error) if error.kind() == &Kind::Protocol(Violation::Syntax)
    ));
}

#[tokio::test]
async fn psync_full_fixed_snapshot_then_stream_keeps_bytes_opaque() {
    let (factory, mut peers) = factory();
    let verified = factory
        .connect(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    let mut peer = peers.recv().await.unwrap();
    let snapshot = b"rdb\0xyz";
    let command_stream = b"*1\r\n$4\r\nPING\r\n";
    let response = format!(
        "+FULLRESYNC {} 42\r\n$7\r\n",
        std::str::from_utf8(ID).unwrap()
    );
    let transfer = tokio::spawn(async move {
        fresh_psync(&mut peer, response.as_bytes()).await;
        peer.write_all(snapshot).await.unwrap();
        peer.write_all(command_stream).await.unwrap();
    });

    let mut session = verified
        .replicate(
            ReplicationRequest::Psync(PsyncCursor::Fresh),
            limits(3, 32),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    transfer.await.unwrap();
    assert_eq!(*session.identity(), 7);
    assert_eq!(
        session.response(),
        &ReplicationResponse::Full {
            replication_id: ReplicationId::parse(ID),
            offset: Some(42),
            snapshot: SnapshotFraming::FixedLength { bytes: 7 },
        }
    );

    let mut actual_snapshot = Vec::new();
    loop {
        let chunk = session
            .pull(Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(chunk.kind, ReplicationChunkKind::Snapshot);
        assert!(chunk.bytes.len() <= 3);
        actual_snapshot.extend_from_slice(&chunk.bytes);
        if chunk.snapshot_complete {
            break;
        }
    }
    assert_eq!(actual_snapshot, snapshot);

    let mut actual_stream = Vec::new();
    while actual_stream.len() < command_stream.len() {
        let chunk = session
            .pull(Instant::now() + Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(chunk.kind, ReplicationChunkKind::Stream);
        assert!(!chunk.snapshot_complete);
        assert!(chunk.bytes.len() <= 3);
        actual_stream.extend_from_slice(&chunk.bytes);
    }
    assert_eq!(actual_stream, command_stream);
}

#[tokio::test]
async fn psync_continue_is_partial_and_has_no_snapshot_pull() {
    let (factory, mut peers) = factory();
    let verified = factory
        .connect(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    let mut peer = peers.recv().await.unwrap();
    let command_stream = b"*1\r\n$4\r\nPING\r\n";
    let transfer = tokio::spawn(async move {
        fresh_psync(&mut peer, b"+CONTINUE\r\n").await;
        peer.write_all(command_stream).await.unwrap();
    });

    let mut session = verified
        .replicate(
            ReplicationRequest::Psync(PsyncCursor::Fresh),
            limits(64, 32),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    transfer.await.unwrap();
    assert_eq!(
        session.response(),
        &ReplicationResponse::Partial {
            replication_id: None
        }
    );
    let chunk = session
        .pull(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(chunk.kind, ReplicationChunkKind::Stream);
    assert_eq!(chunk.bytes, command_stream);
    let error = session
        .acknowledge_applied(0, Instant::now() + Duration::from_secs(2))
        .await
        .unwrap_err();
    assert_eq!(
        error.kind(),
        &Kind::Refused("ACK requires a PSYNC response with a known offset base")
    );
}

#[tokio::test]
async fn psync_resume_sends_cursor_and_accepts_psync2_continue_id() {
    let (factory, mut peers) = factory();
    let verified = factory
        .connect(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    let mut peer = peers.recv().await.unwrap();
    let command_stream = b"*1\r\n$4\r\nPING\r\n";
    let id = ReplicationId::parse(ID).unwrap();
    let expected_psync = format!(
        "*3\r\n$5\r\nPSYNC\r\n$40\r\n{}\r\n$2\r\n17\r\n",
        std::str::from_utf8(ID).unwrap()
    );
    let transfer = tokio::spawn(async move {
        expect_wire(&mut peer, REPLCONF).await;
        peer.write_all(b"+OK\r\n").await.unwrap();
        expect_wire(&mut peer, expected_psync.as_bytes()).await;
        let response = format!("+CONTINUE {}\r\n", std::str::from_utf8(ID).unwrap());
        peer.write_all(response.as_bytes()).await.unwrap();
        peer.write_all(command_stream).await.unwrap();
    });

    let mut session = verified
        .replicate(
            ReplicationRequest::Psync(PsyncCursor::Resume {
                replication_id: id,
                offset: 17,
            }),
            limits(64, 32),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    transfer.await.unwrap();
    assert_eq!(
        session.response(),
        &ReplicationResponse::Partial {
            replication_id: Some(id)
        }
    );
    assert_eq!(
        session
            .pull(Instant::now() + Duration::from_secs(2))
            .await
            .unwrap()
            .bytes,
        command_stream
    );
}

#[tokio::test]
async fn resume_cursor_above_signed_offset_range_is_rejected_before_wire_write() {
    let (factory, mut peers) = factory();
    let verified = factory
        .connect(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    let mut peer = peers.recv().await.unwrap();
    let error = verified
        .replicate(
            ReplicationRequest::Psync(PsyncCursor::Resume {
                replication_id: ReplicationId::parse(ID).unwrap(),
                offset: ack::MAX_REPLICATION_OFFSET + 1,
            }),
            ReplicationLimits::default(),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap_err();
    assert_eq!(error.sent(), Sent::No);
    assert_eq!(error.stage(), Stage::Check);
    let mut byte = [0];
    assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
}

#[tokio::test]
async fn sync_uses_fixed_snapshot_without_replconf_and_skips_bounded_keepalives() {
    let (factory, mut peers) = factory();
    let verified = factory
        .connect(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    let mut peer = peers.recv().await.unwrap();
    let command_stream = b"*1\r\n$4\r\nPING\r\n";
    let transfer = tokio::spawn(async move {
        expect_wire(&mut peer, SYNC).await;
        peer.write_all(b"\n\n$3\r\nxyz").await.unwrap();
        peer.write_all(command_stream).await.unwrap();
    });

    let mut session = verified
        .replicate(
            ReplicationRequest::Sync,
            limits(8, 32),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    transfer.await.unwrap();
    assert_eq!(
        session.response(),
        &ReplicationResponse::Full {
            replication_id: None,
            offset: None,
            snapshot: SnapshotFraming::FixedLength { bytes: 3 },
        }
    );
    let snapshot = session
        .pull(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(snapshot.bytes, b"xyz");
    assert!(snapshot.snapshot_complete);
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut received = Vec::new();
    while received.len() < command_stream.len() {
        let chunk = session.pull(deadline).await.unwrap();
        assert_eq!(chunk.kind, ReplicationChunkKind::Stream);
        assert!(chunk.bytes.len() <= 8);
        received.extend(chunk.bytes);
    }
    assert_eq!(received, command_stream);
    let error = session
        .acknowledge_applied(3, Instant::now() + Duration::from_secs(2))
        .await
        .unwrap_err();
    assert_eq!(
        error.kind(),
        &Kind::Refused("ACK requires a PSYNC response with a known offset base")
    );
}

#[tokio::test]
async fn sync_refuses_diskless_framing_without_eof_capability() {
    let (factory, mut peers) = factory();
    let verified = factory
        .connect(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    let mut peer = peers.recv().await.unwrap();
    let marker = [b'd'; EOF_MARKER_BYTES];
    let response = format!("$EOF:{}\r\n", std::str::from_utf8(&marker).unwrap());
    let transfer = tokio::spawn(async move {
        expect_wire(&mut peer, SYNC).await;
        peer.write_all(response.as_bytes()).await.unwrap();
    });

    let error = verified
        .replicate(
            ReplicationRequest::Sync,
            limits(8, 32),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap_err();
    transfer.await.unwrap();
    assert_eq!(
        (error.kind(), error.stage(), error.sent()),
        (
            &Kind::Refused("diskless framing is unsupported for legacy SYNC"),
            Stage::ReplicationSnapshot,
            Sent::Answered,
        )
    );
}

#[tokio::test]
async fn diskless_delimiter_split_at_read_boundary_preserves_stream_suffix() {
    let (factory, mut peers) = factory();
    let verified = factory
        .connect(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    let mut peer = peers.recv().await.unwrap();
    let marker = [b'a'; EOF_MARKER_BYTES];
    let payload = [b'x'; READ_BUFFER_BYTES - 13];
    let command_stream = b"*1\r\n$4\r\nPING\r\n";
    let response = format!(
        "+FULLRESYNC {} 0\r\n$EOF:{}\r\n",
        std::str::from_utf8(ID).unwrap(),
        std::str::from_utf8(&marker).unwrap()
    );
    let transfer = tokio::spawn(async move {
        fresh_psync(&mut peer, response.as_bytes()).await;
        peer.write_all(&payload).await.unwrap();
        peer.write_all(&marker).await.unwrap();
        peer.write_all(command_stream).await.unwrap();
    });

    let mut session = verified
        .replicate(
            ReplicationRequest::Psync(PsyncCursor::Fresh),
            limits(16 * 1024, 16 * 1024),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    transfer.await.unwrap();
    assert!(matches!(
        session.response(),
        ReplicationResponse::Full {
            snapshot: SnapshotFraming::DisklessEof,
            ..
        }
    ));
    let first = session
        .pull(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    let last = session
        .pull(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(first.kind, ReplicationChunkKind::Snapshot);
    assert_eq!(last.kind, ReplicationChunkKind::Snapshot);
    assert!(!first.snapshot_complete);
    assert!(last.snapshot_complete);
    let mut actual = first.bytes;
    actual.extend_from_slice(&last.bytes);
    assert_eq!(actual, payload);
    let stream = session
        .pull(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(stream.kind, ReplicationChunkKind::Stream);
    assert_eq!(stream.bytes, command_stream);
}

#[tokio::test]
async fn diskless_snapshot_requires_caller_ack_before_stream_and_ack_is_unconfirmed() {
    let (factory, mut peers) = factory();
    let verified = factory
        .connect(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    let mut peer = peers.recv().await.unwrap();
    let marker = [b'e'; EOF_MARKER_BYTES];
    let snapshot = b"opaque-rdb";
    let command_stream = b"replication bytes";
    let response = format!(
        "+FULLRESYNC {} 42\r\n$EOF:{}\r\n",
        std::str::from_utf8(ID).unwrap(),
        std::str::from_utf8(&marker).unwrap()
    );
    let first_ack = ack_wire(42);
    let transfer = tokio::spawn(async move {
        fresh_psync(&mut peer, response.as_bytes()).await;
        peer.write_all(snapshot).await.unwrap();
        peer.write_all(&marker).await.unwrap();
        expect_wire(&mut peer, &first_ack).await;
        peer.write_all(command_stream).await.unwrap();
    });

    let mut session = verified
        .replicate(
            ReplicationRequest::Psync(PsyncCursor::Fresh),
            limits(64, 128),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    let early = session
        .acknowledge_applied(42, Instant::now() + Duration::from_secs(2))
        .await
        .unwrap_err();
    assert_eq!(
        early.kind(),
        &Kind::Refused("snapshot must be complete before ACK")
    );

    let snapshot_chunk = session
        .pull(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(snapshot_chunk.kind, ReplicationChunkKind::Snapshot);
    assert_eq!(snapshot_chunk.bytes, snapshot);
    assert!(snapshot_chunk.snapshot_complete);
    assert_eq!(
        session
            .acknowledge_applied(42, Instant::now() + Duration::from_secs(2))
            .await
            .unwrap(),
        ReplicationAck::SentUnconfirmed { offset: 42 }
    );
    transfer.await.unwrap();
    let stream = session
        .pull(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(stream.kind, ReplicationChunkKind::Stream);
    assert_eq!(stream.bytes, command_stream);
}

#[tokio::test]
async fn acknowledgements_cannot_advance_past_delivered_bytes_or_regress() {
    let (factory, mut peers) = factory();
    let verified = factory
        .connect(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    let mut peer = peers.recv().await.unwrap();
    let id = ReplicationId::parse(ID).unwrap();
    let resume = format!(
        "*3\r\n$5\r\nPSYNC\r\n$40\r\n{}\r\n$2\r\n10\r\n",
        std::str::from_utf8(ID).unwrap()
    );
    let ack_12 = ack_wire(12);
    let ack_14 = ack_wire(14);
    let transfer = tokio::spawn(async move {
        expect_wire(&mut peer, REPLCONF).await;
        peer.write_all(b"+OK\r\n").await.unwrap();
        expect_wire(&mut peer, resume.as_bytes()).await;
        peer.write_all(b"+CONTINUE\r\n").await.unwrap();
        peer.write_all(b"abcd").await.unwrap();
        expect_wire(&mut peer, &ack_12).await;
        expect_wire(&mut peer, &ack_14).await;
    });

    let mut session = verified
        .replicate(
            ReplicationRequest::Psync(PsyncCursor::Resume {
                replication_id: id,
                offset: 10,
            }),
            limits(2, 32),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(
        session
            .pull(Instant::now() + Duration::from_secs(2))
            .await
            .unwrap()
            .bytes,
        b"ab"
    );
    let ahead = session
        .acknowledge_applied(13, Instant::now() + Duration::from_secs(2))
        .await
        .unwrap_err();
    assert_eq!(ahead.sent(), Sent::No);
    assert_eq!(
        session
            .acknowledge_applied(12, Instant::now() + Duration::from_secs(2))
            .await
            .unwrap(),
        ReplicationAck::SentUnconfirmed { offset: 12 }
    );
    assert_eq!(
        session
            .pull(Instant::now() + Duration::from_secs(2))
            .await
            .unwrap()
            .bytes,
        b"cd"
    );
    let regression = session
        .acknowledge_applied(11, Instant::now() + Duration::from_secs(2))
        .await
        .unwrap_err();
    assert_eq!(regression.sent(), Sent::No);
    assert_eq!(
        session
            .acknowledge_applied(14, Instant::now() + Duration::from_secs(2))
            .await
            .unwrap(),
        ReplicationAck::SentUnconfirmed { offset: 14 }
    );
    transfer.await.unwrap();
}

#[tokio::test]
async fn cancelling_partial_ack_write_closes_connection() {
    let (factory, mut peers) = factory_with_capacity(1);
    let verified = factory
        .connect(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    let mut peer = peers.recv().await.unwrap();
    let id = ReplicationId::parse(ID).unwrap();
    let resume = format!(
        "*3\r\n$5\r\nPSYNC\r\n$40\r\n{}\r\n$2\r\n10\r\n",
        std::str::from_utf8(ID).unwrap()
    );
    let transfer = tokio::spawn(async move {
        expect_wire(&mut peer, REPLCONF).await;
        peer.write_all(b"+OK\r\n").await.unwrap();
        expect_wire(&mut peer, resume.as_bytes()).await;
        peer.write_all(b"+CONTINUE\r\n").await.unwrap();
        peer
    });
    let mut session = verified
        .replicate(
            ReplicationRequest::Psync(PsyncCursor::Resume {
                replication_id: id,
                offset: 10,
            }),
            ReplicationLimits::default(),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    let mut peer = transfer.await.unwrap();
    let mut ack = tokio::spawn(async move {
        session
            .acknowledge_applied(10, Instant::now() + Duration::from_secs(30))
            .await
    });
    assert!(timeout(Duration::from_millis(10), &mut ack).await.is_err());
    ack.abort();
    let _ = ack.await;

    let mut written = Vec::new();
    peer.read_to_end(&mut written).await.unwrap();
    assert_eq!(written, b"*");
}

#[tokio::test]
async fn fixed_snapshot_header_over_limit_is_rejected_as_answered() {
    let (factory, mut peers) = factory();
    let verified = factory
        .connect(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    let mut peer = peers.recv().await.unwrap();
    let response = format!(
        "+FULLRESYNC {} 42\r\n$33\r\n",
        std::str::from_utf8(ID).unwrap()
    );
    let transfer = tokio::spawn(async move {
        fresh_psync(&mut peer, response.as_bytes()).await;
    });
    let error = verified
        .replicate(
            ReplicationRequest::Psync(PsyncCursor::Fresh),
            limits(8, 32),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap_err();
    transfer.await.unwrap();
    assert_eq!(
        (error.kind(), error.stage(), error.sent()),
        (
            &Kind::Protocol(Violation::Limit),
            Stage::ReplicationSnapshot,
            Sent::Answered,
        )
    );
}

#[tokio::test]
async fn diskless_snapshot_exceeding_limit_is_rejected() {
    let (factory, mut peers) = factory();
    let verified = factory
        .connect(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    let mut peer = peers.recv().await.unwrap();
    let marker = [b'c'; EOF_MARKER_BYTES];
    let response = format!(
        "+FULLRESYNC {} 42\r\n$EOF:{}\r\n",
        std::str::from_utf8(ID).unwrap(),
        std::str::from_utf8(&marker).unwrap()
    );
    let payload = vec![b'x'; 80];
    let transfer = tokio::spawn(async move {
        fresh_psync(&mut peer, response.as_bytes()).await;
        peer.write_all(&payload).await.unwrap();
    });
    let mut session = verified
        .replicate(
            ReplicationRequest::Psync(PsyncCursor::Fresh),
            limits(8, 32),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    transfer.await.unwrap();
    let error = session
        .pull(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap_err();
    assert_eq!(
        (error.kind(), error.stage(), error.sent()),
        (
            &Kind::Protocol(Violation::Limit),
            Stage::ReplicationSnapshot,
            Sent::Answered,
        )
    );
}

#[tokio::test]
async fn cancelling_handshake_after_psync_closes_the_connection() {
    let (factory, mut peers) = factory();
    let verified = factory
        .connect(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    let mut peer = peers.recv().await.unwrap();
    let task = tokio::spawn(async move {
        verified
            .replicate(
                ReplicationRequest::Psync(PsyncCursor::Fresh),
                ReplicationLimits::default(),
                Instant::now() + Duration::from_secs(30),
            )
            .await
    });
    expect_wire(&mut peer, REPLCONF).await;
    peer.write_all(b"+OK\r\n").await.unwrap();
    expect_wire(&mut peer, FRESH_PSYNC).await;
    task.abort();
    let _ = task.await;
    let mut byte = [0];
    assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
}

#[tokio::test]
async fn cancelling_diskless_pull_closes_the_connection() {
    let (factory, mut peers) = factory();
    let verified = factory
        .connect(Instant::now() + Duration::from_secs(2))
        .await
        .unwrap();
    let mut peer = peers.recv().await.unwrap();
    let marker = [b'b'; EOF_MARKER_BYTES];
    let response = format!(
        "+FULLRESYNC {} 42\r\n$EOF:{}\r\n",
        std::str::from_utf8(ID).unwrap(),
        std::str::from_utf8(&marker).unwrap()
    );
    let transfer = tokio::spawn(async move {
        fresh_psync(&mut peer, response.as_bytes()).await;
        peer.write_all(b"x").await.unwrap();
        peer
    });
    let mut session = verified
        .replicate(
            ReplicationRequest::Psync(PsyncCursor::Fresh),
            limits(8, 32),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    let mut peer = transfer.await.unwrap();
    assert!(
        timeout(
            Duration::from_millis(10),
            session.pull(Instant::now() + Duration::from_secs(2))
        )
        .await
        .is_err()
    );
    let mut byte = [0];
    assert_eq!(peer.read(&mut byte).await.unwrap(), 0);
}
