//! A single transport write slot, two independently polled tasks. The handshake
//! uses a duplex stream. After it, every transition is a direct poll, with no
//! clock, spawned task or scheduler to rescue a lost wakeup.

use std::{
    io::{self, IoSlice, Read as _},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, DuplexStream, ReadBuf};

use super::{QuietTlsStream, assert_empty, by_hand_over};

#[derive(Default)]
struct Count(AtomicUsize);

impl Wake for Count {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

impl Count {
    fn calls(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Clone, Copy)]
enum Full {
    Wait,
    Zero,
    Fail,
}

struct Wire {
    handshake: DuplexStream,
    reset_when_empty: bool,
    room: Option<usize>,
    full: Full,
    waiter: Option<Waker>,
    sent: Vec<u8>,
}

impl Wire {
    fn new(handshake: DuplexStream) -> Self {
        Self {
            handshake,
            reset_when_empty: false,
            room: None,
            full: Full::Wait,
            waiter: None,
            sent: Vec::new(),
        }
    }

    fn unpark(&mut self) {
        self.waiter.take().expect("a transport waiter").wake();
    }
}

impl AsyncRead for Wire {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.handshake).poll_read(cx, out) {
            Poll::Pending if std::mem::take(&mut self.reset_when_empty) => {
                Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
            }
            result => result,
        }
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(room) = self.room else {
            return Pin::new(&mut self.handshake).poll_write(cx, data);
        };
        if room == 0 {
            return match self.full {
                Full::Wait => {
                    self.waiter = Some(cx.waker().clone());
                    Poll::Pending
                }
                Full::Zero => Poll::Ready(Ok(0)),
                Full::Fail => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            };
        }
        let count = room.min(data.len());
        self.sent.extend_from_slice(&data[..count]);
        self.room = Some(room - count);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.room == Some(0) {
            self.waiter = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

fn pending_read(stream: &mut QuietTlsStream<Wire>, cx: &mut Context<'_>) {
    let mut byte = [0];
    let mut read = ReadBuf::new(&mut byte);
    assert!(Pin::new(stream).poll_read(cx, &mut read).is_pending());
}

#[tokio::test]
async fn either_half_can_be_cancelled_after_both_ask_for_room() {
    for reader_first in [false, true] {
        let (mut stream, mut peer, _wire) = by_hand_over(Wire::new).await;
        let (old, reader, writer) = (
            Arc::<Count>::default(),
            Arc::<Count>::default(),
            Arc::<Count>::default(),
        );
        let (old_w, read_w, write_w) = (
            Waker::from(old.clone()),
            Waker::from(reader.clone()),
            Waker::from(writer.clone()),
        );
        let mut read_cx = Context::from_waker(&read_w);
        let mut write_cx = Context::from_waker(&write_w);
        stream.io.room = Some(2);
        let pieces = [IoSlice::new(b"one"), IoSlice::new(b"two")];
        assert!(matches!(
            Pin::new(&mut stream).poll_write_vectored(&mut write_cx, &pieces),
            Poll::Ready(Ok(6))
        ));
        let record = stream.sealed.bytes.clone();
        assert_eq!(stream.io.sent, record[..2]);
        // The next write accepts no bytes. Drop its future and replace its task.
        {
            let mut cancelled = std::pin::pin!(stream.write(b"cancelled"));
            assert!(
                cancelled
                    .as_mut()
                    .poll(&mut Context::from_waker(&old_w))
                    .is_pending()
            );
        }
        if reader_first {
            pending_read(&mut stream, &mut read_cx);
        }
        assert!(Pin::new(&mut stream).poll_flush(&mut write_cx).is_pending());
        if !reader_first {
            pending_read(&mut stream, &mut read_cx);
        }
        stream.io.unpark();
        assert_eq!(old.calls(), 0, "the replacement owns the writer slot");
        assert!(reader.calls() > 0 && writer.calls() > 0);

        // Only the survivor polls again. Every short send starts at the cursor.
        for _ in 0..record.len() {
            stream.io.room = Some(3);
            if reader_first {
                let _ = Pin::new(&mut stream).poll_flush(&mut write_cx);
            } else {
                pending_read(&mut stream, &mut read_cx);
            }
            assert!(record.starts_with(&stream.io.sent));
            if stream.sealed.is_empty() {
                break;
            }
            let survivor = if reader_first { &writer } else { &reader };
            let before = survivor.calls();
            stream.io.unpark();
            assert!(survivor.calls() > before);
        }
        assert_eq!(stream.io.sent, record);
        stream.io.room = Some(1024);
        assert!(matches!(
            Pin::new(&mut stream).poll_flush(&mut write_cx),
            Poll::Ready(Ok(()))
        ));
        assert_empty(&stream);
        let mut bytes = stream.io.sent.as_slice();
        peer.read_tls(&mut bytes).expect("one record");
        assert!(bytes.is_empty());
        let received = peer.process_new_packets().expect("valid");
        assert_eq!(received.plaintext_bytes_to_read(), 6);
        let mut text = [0; 6];
        peer.reader().read_exact(&mut text).expect("whole");
        assert_eq!(&text, b"onetwo");
    }
}

#[tokio::test]
async fn reader_finishing_a_send_wakes_the_parked_writer_without_a_socket_wake() {
    let (mut stream, _, _wire) = by_hand_over(Wire::new).await;
    let writer = Arc::<Count>::default();
    let waker = Waker::from(writer.clone());
    let mut cx = Context::from_waker(&waker);
    stream.io.room = Some(0);
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, b"once"),
        Poll::Ready(Ok(4))
    ));
    assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
    stream.io.room = Some(1024);
    pending_read(&mut stream, &mut Context::from_waker(Waker::noop()));
    assert_eq!(writer.calls(), 1);
    let sent = stream.io.sent.clone();
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(stream.io.sent, sent);
    assert_empty(&stream);
}

#[tokio::test]
async fn a_failed_partial_send_never_invites_a_plaintext_retry() {
    for (full, kind) in [
        (Full::Zero, io::ErrorKind::WriteZero),
        (Full::Fail, io::ErrorKind::BrokenPipe),
    ] {
        for during_read in [false, true] {
            let (mut stream, _, _wire) = by_hand_over(Wire::new).await;
            let writer = Arc::<Count>::default();
            let waker = Waker::from(writer.clone());
            let mut cx = Context::from_waker(&waker);
            stream.io.room = Some(2);
            if !during_read {
                stream.io.full = full;
            }
            assert!(matches!(
                Pin::new(&mut stream).poll_write(&mut cx, b"once"),
                Poll::Ready(Ok(4))
            ));
            if during_read {
                assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
                stream.io.full = full;
                pending_read(&mut stream, &mut Context::from_waker(Waker::noop()));
                assert_eq!(writer.calls(), 1);
            }
            // Even a one-shot error must survive until the next writer poll.
            stream.io.room = Some(1024);
            assert!(
                matches!(Pin::new(&mut stream).poll_flush(&mut cx), Poll::Ready(Err(e)) if e.kind() == kind)
            );
            assert!(
                matches!(Pin::new(&mut stream).poll_write(&mut cx, b"again"), Poll::Ready(Err(e)) if e.kind() == kind)
            );
            assert!(
                matches!(Pin::new(&mut stream).poll_shutdown(&mut cx), Poll::Ready(Err(e)) if e.kind() == kind)
            );
            assert_eq!(stream.io.sent.len(), 2);
            assert_empty(&stream);
        }
    }
}

#[tokio::test]
async fn a_read_reply_cannot_steal_the_underlying_flush_waker() {
    let (mut stream, _, _wire) = by_hand_over(Wire::new).await;
    let writer = Arc::<Count>::default();
    let waker = Waker::from(writer.clone());
    let mut cx = Context::from_waker(&waker);
    stream.io.room = Some(0);
    assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
    let mut read_cx = Context::from_waker(Waker::noop());
    pending_read(&mut stream, &mut read_cx);
    assert_eq!(writer.calls(), 0);
    // Model a queued TLS reply while only the underlying flush is pending.
    stream.sealed.bytes.extend_from_slice(b"reply");
    pending_read(&mut stream, &mut read_cx);
    stream.io.room = Some(10);
    stream.io.unpark();
    assert!(writer.calls() > 0);
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(stream.io.sent, b"reply");
    assert_empty(&stream);
}

#[tokio::test]
async fn cancelling_shutdown_after_a_prefix_queues_only_one_close() {
    let (mut stream, mut peer, _wire) = by_hand_over(Wire::new).await;
    stream.io.room = Some(1);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, b"tail"),
        Poll::Ready(Ok(4))
    ));
    assert!(matches!(stream.send, super::super::SendState::Idle(None)));
    {
        let mut close = std::pin::pin!(stream.shutdown());
        assert!(close.as_mut().poll(&mut cx).is_pending());
    }
    let expected = stream.sealed.bytes.clone();
    stream.io.room = Some(4);
    pending_read(&mut stream, &mut cx);
    stream.io.room = Some(1024);
    for _ in 0..2 {
        assert!(matches!(
            Pin::new(&mut stream).poll_shutdown(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }
    assert_eq!(stream.io.sent, expected);
    let mut bytes = stream.io.sent.as_slice();
    peer.read_tls(&mut bytes).expect("records");
    assert!(bytes.is_empty());
    assert!(peer.process_new_packets().expect("valid").peer_has_closed());
    let mut text = Vec::new();
    peer.reader().read_to_end(&mut text).expect("closed");
    assert_eq!(text, b"tail");
    assert_empty(&stream);
}

#[tokio::test]
async fn parked_reader_drains_after_the_first_blocked_writer_is_cancelled() {
    for flush in [true, false] {
        let (mut stream, _, _wire) = by_hand_over(Wire::new).await;
        let reader = Arc::<Count>::default();
        let read_waker = Waker::from(reader.clone());
        let mut read_cx = Context::from_waker(&read_waker);
        pending_read(&mut stream, &mut read_cx);
        assert_eq!(reader.calls(), 0);

        stream.io.room = Some(2);
        {
            let writer = Waker::from(Arc::<Count>::default());
            let mut cx = Context::from_waker(&writer);
            assert!(matches!(
                Pin::new(&mut stream).poll_write(&mut cx, b"once"),
                Poll::Ready(Ok(4))
            ));
            if flush {
                let mut pending = std::pin::pin!(stream.flush());
                assert!(pending.as_mut().poll(&mut cx).is_pending());
            }
        }
        let record = stream.sealed.bytes.clone();
        assert_eq!(stream.io.sent, record[..2]);
        stream.io.room = Some(record.len());
        let before = reader.calls();
        stream.io.unpark();
        assert!(
            reader.calls() > before,
            "parked reader missed readiness, flush={flush}"
        );
        pending_read(&mut stream, &mut read_cx);
        assert_eq!(stream.io.sent, record);
        assert_empty(&stream);
    }
}

#[tokio::test]
async fn only_the_latest_reader_stays_parked_across_a_writer_driven_drain() {
    let (mut stream, _, _wire) = by_hand_over(Wire::new).await;
    let old = Arc::<Count>::default();
    let reader = Arc::<Count>::default();
    let read_waker = Waker::from(reader.clone());
    let mut read_cx = Context::from_waker(&read_waker);
    let mut write_cx = Context::from_waker(Waker::noop());
    pending_read(
        &mut stream,
        &mut Context::from_waker(&Waker::from(old.clone())),
    );
    pending_read(&mut stream, &mut read_cx);
    let mut expected = Vec::new();
    for message in [b"lead", b"tail"] {
        stream.io.room = Some(1);
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut write_cx, message),
            Poll::Ready(Ok(4))
        ));
        expected.extend_from_slice(&stream.sealed.bytes);
        stream.io.room = Some(1024);
        if message == b"lead" {
            // Another writer poll can make progress before a readiness event.
            assert!(matches!(
                Pin::new(&mut stream).poll_flush(&mut write_cx),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(reader.calls(), 0);
        } else {
            stream.io.unpark();
            assert_eq!(old.calls(), 0);
            assert!(reader.calls() > 0);
            pending_read(&mut stream, &mut read_cx);
        }
        assert_eq!(stream.io.sent, expected);
        assert_empty(&stream);
    }
}

#[tokio::test]
async fn plaintext_precedes_a_one_shot_connection_reset() {
    for split in [false, true] {
        let (mut stream, mut peer, mut wire) = by_hand_over(Wire::new).await;
        std::io::Write::write_all(&mut peer.writer(), b"complete").expect("one record");
        super::give(&mut peer, &mut wire).await;
        stream.io.reset_when_empty = true;
        let mut cx = Context::from_waker(Waker::noop());
        let mut storage = [0; 32];
        if split {
            let mut prefix = ReadBuf::new(&mut storage[..3]);
            assert!(matches!(
                Pin::new(&mut stream).poll_read(&mut cx, &mut prefix),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(prefix.filled(), b"com");
        }
        let mut out = ReadBuf::new(&mut storage);
        if split {
            out.put_slice(b"com");
        }
        let first = Pin::new(&mut stream).poll_read(&mut cx, &mut out);
        assert!(
            matches!(first, Poll::Ready(Ok(()))),
            "first read: {first:?}"
        );
        assert_eq!(out.filled(), b"complete");
        out.clear();
        let second = Pin::new(&mut stream).poll_read(&mut cx, &mut out);
        assert!(
            matches!(second, Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset)
        );
        assert!(out.filled().is_empty());
        pending_read(&mut stream, &mut cx);
        assert_empty(&stream);
    }
}
