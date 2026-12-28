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
    fragments: std::collections::VecDeque<u8>,
    read_interrupts: usize,
    write_interrupts: usize,
    flush_interrupts: usize,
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
            fragments: Default::default(),
            read_interrupts: 0,
            write_interrupts: 0,
            flush_interrupts: 0,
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
        if self.read_interrupts > 0 {
            self.read_interrupts -= 1;
            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
        if out.remaining() != 0
            && let Some(byte) = self.fragments.pop_front()
        {
            out.put_slice(&[byte]);
            return Poll::Ready(Ok(()));
        }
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
        if self.room.unwrap_or_default() == 0 && self.write_interrupts > 0 {
            self.write_interrupts -= 1;
            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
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
        if self.flush_interrupts > 0 {
            self.flush_interrupts -= 1;
            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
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

#[tokio::test]
async fn interrupted_after_a_prefix_resumes_once_from_either_half() {
    for reader_drives in [false, true] {
        let (mut stream, mut peer, _wire) = by_hand_over(Wire::new).await;
        let reader = Arc::<Count>::default();
        let writer = Arc::<Count>::default();
        let read_waker = Waker::from(reader.clone());
        let write_waker = Waker::from(writer.clone());
        let mut read_cx = Context::from_waker(&read_waker);
        let mut write_cx = Context::from_waker(&write_waker);
        if !reader_drives {
            pending_read(&mut stream, &mut read_cx);
        }
        stream.io.room = Some(2);
        stream.io.write_interrupts = usize::from(!reader_drives);
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut write_cx, b"once"),
            Poll::Ready(Ok(4))
        ));
        if reader_drives {
            assert!(Pin::new(&mut stream).poll_flush(&mut write_cx).is_pending());
            stream.io.write_interrupts = 1;
            pending_read(&mut stream, &mut read_cx);
            assert_eq!(writer.calls(), 1, "the blocked writer must also wake");
        }
        assert_eq!(reader.calls(), 1);
        assert_eq!(stream.io.write_interrupts, 0);
        assert_eq!(stream.sealed.taken, 2);
        let expected = stream.sealed.bytes.clone();
        assert_eq!(stream.io.sent, expected[..2]);
        stream.io.room = Some(1024);
        // In both cases the writer can disappear before its next poll.
        pending_read(&mut stream, &mut read_cx);
        assert!(matches!(
            Pin::new(&mut stream).poll_flush(&mut write_cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(stream.io.sent, expected);
        let mut bytes = stream.io.sent.as_slice();
        peer.read_tls(&mut bytes).expect("one record");
        assert!(bytes.is_empty());
        assert_eq!(
            peer.process_new_packets()
                .expect("valid")
                .plaintext_bytes_to_read(),
            4
        );
        let mut text = [0; 4];
        peer.reader().read_exact(&mut text).expect("whole");
        assert_eq!(&text, b"once");
        assert_empty(&stream);
    }
}

#[tokio::test]
async fn persistent_interruptions_are_bounded_and_do_not_poison_the_stream() {
    // More errors than the retry bound. A synchronous retry loop would
    // consume the whole script in one poll and fail the call-count checks.
    // Read the socket, drain a send as the reader, or flush as the writer.
    for (read, reader_polls) in [(true, true), (false, true), (false, false)] {
        let (mut stream, mut peer, mut wire) = by_hand_over(Wire::new).await;
        let task = Arc::<Count>::default();
        let waker = Waker::from(task.clone());
        let mut cx = Context::from_waker(&waker);
        let mut storage = [0; 32];
        let mut out = ReadBuf::new(&mut storage);
        if read {
            std::io::Write::write_all(&mut peer.writer(), b"reply").expect("one record");
            super::give(&mut peer, &mut wire).await;
            stream.io.read_interrupts = 32;
        } else {
            stream.io.room = Some(2);
            assert!(matches!(
                Pin::new(&mut stream).poll_write(&mut cx, b"once"),
                Poll::Ready(Ok(4))
            ));
            stream.io.write_interrupts = 32;
        }
        let expected = stream.sealed.bytes.clone();
        let mut reported = false;
        for attempt in 1..=32 {
            let before = task.calls();
            let result = if reader_polls {
                Pin::new(&mut stream).poll_read(&mut cx, &mut out)
            } else {
                Pin::new(&mut stream).poll_flush(&mut cx)
            };
            assert_eq!(
                stream.io.read_interrupts + stream.io.write_interrupts,
                32 - attempt
            );
            assert!(out.filled().is_empty());
            if !read {
                assert_eq!(stream.io.sent, expected[..2]);
                assert_eq!(stream.sealed.rest(), &expected[2..]);
            }
            if let Poll::Ready(Err(error)) = result {
                assert_eq!(error.kind(), io::ErrorKind::Interrupted);
                assert_eq!(attempt, usize::from(super::super::INTERRUPT_RETRIES) + 1);
                assert_eq!(task.calls(), before);
                reported = true;
                break;
            }
            assert!(result.is_pending());
            assert_eq!(task.calls(), before + 1, "one scheduled retry");
        }
        assert!(
            reported,
            "persistent interruptions cannot self-wake forever"
        );
        if read {
            stream.io.read_interrupts = 0;
            assert!(matches!(
                Pin::new(&mut stream).poll_read(&mut cx, &mut out),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(out.filled(), b"reply");
        } else {
            stream.io.write_interrupts = 0;
            stream.io.room = Some(1024);
            if reader_polls {
                pending_read(&mut stream, &mut cx);
                assert_eq!(stream.io.sent, expected);
            }
            assert!(matches!(
                Pin::new(&mut stream).poll_flush(&mut cx),
                Poll::Ready(Ok(()))
            ));
            assert_eq!(stream.io.sent, expected);
        }
        assert_empty(&stream);
    }
}

#[tokio::test]
async fn interrupted_flush_and_shutdown_do_not_repeat_output() {
    for shutdown in [false, true] {
        let (mut stream, _, _wire) = by_hand_over(Wire::new).await;
        let task = Arc::<Count>::default();
        let waker = Waker::from(task.clone());
        let mut cx = Context::from_waker(&waker);
        stream.io.room = Some(1024);
        assert!(matches!(
            Pin::new(&mut stream).poll_write(&mut cx, b"once"),
            Poll::Ready(Ok(4))
        ));
        stream.io.flush_interrupts = 1;
        let mut finish = |stream: &mut QuietTlsStream<Wire>| {
            if shutdown {
                Pin::new(stream).poll_shutdown(&mut cx)
            } else {
                Pin::new(stream).poll_flush(&mut cx)
            }
        };
        assert!(finish(&mut stream).is_pending());
        assert_eq!(task.calls(), 1);
        let sent = stream.io.sent.clone();
        assert!(matches!(finish(&mut stream), Poll::Ready(Ok(()))));
        assert_eq!(stream.io.sent, sent);
        assert_empty(&stream);
    }
}

#[tokio::test]
async fn synchronous_fragments_yield_before_an_entire_record_and_resume() {
    let (mut stream, mut peer, _wire) = by_hand_over(Wire::new).await;
    let text = [42; 256];
    std::io::Write::write_all(&mut peer.writer(), &text).expect("one record");
    let mut record = Vec::new();
    while peer.wants_write() {
        peer.write_tls(&mut record).expect("seal record");
    }
    stream.io.fragments = record.into();
    let task = Arc::<Count>::default();
    let waker = Waker::from(task.clone());
    let mut cx = Context::from_waker(&waker);
    let mut storage = [0; 256];
    let mut out = ReadBuf::new(&mut storage);
    for turn in 0..32 {
        let before = task.calls();
        match Pin::new(&mut stream).poll_read(&mut cx, &mut out) {
            Poll::Pending => {
                assert!(out.filled().is_empty());
                assert_eq!(task.calls(), before + 1);
            }
            Poll::Ready(result) => {
                result.expect("read");
                assert!(turn > 0, "one poll consumed all the fragments");
                assert_eq!(out.filled(), text);
                assert_empty(&stream);
                return;
            }
        }
    }
    panic!("fragmented record did not complete");
}

#[tokio::test]
async fn interrupted_handshake_io_resumes_and_final_flush_retries_are_bounded() {
    let (mut stream, _, _wire) = by_hand_over(|io| Wire {
        read_interrupts: 1,
        write_interrupts: 1,
        flush_interrupts: 1,
        ..Wire::new(io)
    })
    .await;
    assert_eq!(stream.io.read_interrupts, 0);
    assert_eq!(stream.io.write_interrupts, 0);
    assert_eq!(stream.io.flush_interrupts, 0);
    assert_empty(&stream);

    // Model the final handshake poll with optional tickets still waiting
    // for room. The pending send must not reset the interrupted flush.
    stream.sealed.bytes.extend_from_slice(b"ticket");
    stream.io.room = Some(0);
    stream.io.flush_interrupts = 32;
    let task = Arc::<Count>::default();
    let waker = Waker::from(task.clone());
    let mut cx = Context::from_waker(&waker);
    for turn in 1..=32 {
        let result = stream.poll_handshake(&mut cx);
        assert_eq!(stream.io.flush_interrupts, 32 - turn);
        assert_eq!(stream.sealed.rest(), b"ticket");
        if let Poll::Ready(result) = result {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
            assert_eq!(turn, usize::from(super::super::INTERRUPT_RETRIES) + 1);
            assert_eq!(task.calls(), turn - 1);
            return;
        }
        assert_eq!(task.calls(), turn);
    }
    panic!("final flush kept scheduling itself");
}
