//! Buffers that a connection only holds while there is something in them.

use super::FrameHeader;
use bytes::{Buf, BytesMut};
use std::{
    cell::Cell,
    io::{self, Read, Write},
    mem,
    thread::LocalKey,
};

/// The largest buffer that a thread keeps for its next frames, and the largest size of all its
/// other ones together, for each direction.
const KEPT_SIZE: usize = 256 * 1024;
/// How often a thread lends a buffer before it starts with fresh ones, so that what a busy time
/// has left behind goes away again.
const USES: u32 = 4096;
/// How far large frames go through a buffer before they start at its front again, where it is
/// still in the CPU's cache.
const WALKED_SIZE: usize = 64 * 1024;

/// Messages are copied out of a buffer that is filled to less than one part in this many.
const SHARED_PART: usize = 4;

/// Boxed, so that a buffer goes back and forth as one pointer.
#[derive(Debug, Default)]
struct Buffer {
    bytes: BytesMut,
    /// Size of the allocation, which `bytes.capacity()` no longer shows once its front is used.
    size: usize,
}

/// Spare buffers of a thread. One is enough unless several connections hold a part of a frame at
/// the same time, so it has a place of its own.
struct Pool {
    first: Cell<Option<Box<Buffer>>>,
    #[allow(clippy::vec_box)] // They come and go boxed.
    more: Cell<Vec<Box<Buffer>>>,
    /// Size of all in `more`.
    more_size: Cell<usize>,
    /// How often a buffer came back.
    uses: Cell<u32>,
}

impl Pool {
    const fn new() -> Self {
        Self {
            first: Cell::new(None),
            more: Cell::new(Vec::new()),
            more_size: Cell::new(0),
            uses: Cell::new(0),
        }
    }

    #[cold]
    fn take_more(&self) -> Box<Buffer> {
        let mut more = self.more.take();
        let buffer = more.pop().unwrap_or_default();
        self.more.set(more);
        self.more_size.set(self.more_size.get() - buffer.size);
        buffer
    }

    #[cold]
    fn clear(&self) {
        self.first.take();
        self.more.take();
        self.more_size.set(0);
        self.uses.set(0);
    }

    #[cold]
    fn give_more(&self, buffer: Box<Buffer>) {
        let size = self.more_size.get() + buffer.size;
        if size <= KEPT_SIZE && buffer.size > 0 {
            let mut more = self.more.take();
            more.push(buffer);
            self.more.set(more);
            self.more_size.set(size);
        }
    }
}

std::thread_local! {
    static READ_BUFFERS: Pool = const { Pool::new() };
    static WRITE_BUFFERS: Pool = const { Pool::new() };
}

#[inline]
fn take(pool: &'static LocalKey<Pool>) -> Box<Buffer> {
    // The pool is gone while its thread ends.
    pool.try_with(|pool| match pool.first.take() {
        Some(buffer) => buffer,
        None => pool.take_more(),
    })
    .unwrap_or_default()
}

#[inline]
fn give(pool: &'static LocalKey<Pool>, mut buffer: Box<Buffer>) {
    if buffer.size > KEPT_SIZE {
        *buffer = Buffer::default();
    }
    let _ = pool.try_with(|pool| {
        let uses = pool.uses.get() + 1;
        if uses == USES {
            return pool.clear();
        }
        pool.uses.set(uses);
        if let Some(other) = pool.first.replace(Some(buffer)) {
            pool.give_more(other);
        }
    });
}

/// Received bytes that are not parsed yet.
#[derive(Debug, Default)]
pub(super) struct ReadBuffer {
    /// The received bytes, then room for more. All room is cleared before it is used again, so
    /// what another connection has received can't show up in it.
    buffer: Option<Box<Buffer>>,
    received: usize,
    /// How much was received since this has the buffer.
    filled: usize,
}

impl ReadBuffer {
    pub(super) fn from_part(part: Vec<u8>) -> Self {
        let received = part.len();
        let bytes = BytesMut::from_iter(part);
        let buffer = Some(Box::new(Buffer { size: bytes.capacity(), bytes }));
        Self { buffer, received, filled: received }
    }

    #[inline]
    pub(super) fn received(&self) -> &[u8] {
        match &self.buffer {
            Some(buffer) => &buffer.bytes[..self.received],
            None => &[],
        }
    }

    #[inline]
    pub(super) fn split_to(&mut self, len: usize) -> BytesMut {
        debug_assert!(len <= self.received);
        self.received -= len;
        match &mut self.buffer {
            // A few bytes that are kept for long must not hold a large buffer.
            Some(buffer) if self.filled < buffer.size / SHARED_PART => {
                let payload = BytesMut::from(&buffer.bytes[..len]);
                buffer.bytes.advance(len);
                payload
            }
            Some(buffer) => buffer.bytes.split_to(len),
            None => BytesMut::new(),
        }
    }

    #[inline]
    pub(super) fn advance(&mut self, len: usize) {
        debug_assert!(len <= self.received);
        self.received -= len;
        if let Some(buffer) = &mut self.buffer {
            buffer.bytes.advance(len);
        }
    }

    pub(super) fn into_inner(self) -> BytesMut {
        let mut bytes = self.buffer.unwrap_or_default().bytes;
        bytes.truncate(self.received);
        bytes
    }

    /// Read once from the stream. `payload` is the length of the frame whose header is parsed.
    #[inline]
    pub(super) fn read_from(
        &mut self,
        stream: &mut impl Read,
        read_size: usize,
        payload: Option<usize>,
    ) -> io::Result<usize> {
        let received = self.received;
        let mut buffer = match self.buffer.take() {
            Some(buffer) => buffer,
            None => {
                self.filled = 0;
                take(&READ_BUFFERS)
            }
        };
        let room = buffer.bytes.len() - received;
        match payload {
            None if room < read_size.div_ceil(4) => {
                buffer.make_room(received, read_size.max(received + FrameHeader::MAX_SIZE));
            }
            Some(payload)
                if room < read_size.min(payload - received)
                    || buffer.used() > received.max(WALKED_SIZE) =>
            {
                buffer = buffer.make_room_for_frame(received, payload, read_size);
            }
            _ => {}
        }

        let end = buffer.bytes.len().min(received + read_size);
        let result = stream.read(&mut buffer.bytes[received..end]);
        let size = result.as_ref().map_or(0, |size| *size);
        self.received += size;
        self.filled += size;
        if self.received == 0 && payload.is_none() {
            give(&READ_BUFFERS, buffer);
        } else {
            self.buffer = Some(buffer);
        }
        result
    }
}

impl Buffer {
    /// How much of the front is given up.
    fn used(&self) -> usize {
        self.size - self.bytes.capacity().min(self.size)
    }

    /// Make this hold `len` bytes, starting with the received ones.
    #[cold]
    #[inline(never)]
    fn make_room(&mut self, received: usize, len: usize) {
        self.reserve(received, len);
        self.bytes.resize(len, 0);
    }

    /// Make room for the next read of a frame, in a buffer that can hold all of it.
    #[cold]
    #[inline(never)]
    fn make_room_for_frame(
        mut self: Box<Self>,
        received: usize,
        payload: usize,
        read_size: usize,
    ) -> Box<Self> {
        if self.bytes.capacity() < payload || self.used() > received {
            if payload > KEPT_SIZE && payload > self.size {
                // Too large to keep, so leave the buffer at hand for the next frames.
                let mut large = Box::<Self>::default();
                large.bytes.reserve(payload + FrameHeader::MAX_SIZE);
                large.size = large.bytes.capacity();
                large.bytes.extend_from_slice(&self.bytes.split_to(received));
                give(&READ_BUFFERS, mem::replace(&mut self, large));
            } else {
                // The next frame of this size then also has room for its header.
                self.reserve(received, payload + FrameHeader::MAX_SIZE);
            }
        }
        let len = self.bytes.capacity().min(received + read_size);
        if self.bytes.len() < len {
            self.bytes.resize(len, 0);
        }
        self
    }

    fn reserve(&mut self, received: usize, len: usize) {
        self.bytes.truncate(received);
        // Start at the front again if no message holds a part of this, or else a large buffer
        // would be walked through from end to end, and each part of it be cold.
        if self.size < len || !self.bytes.try_reclaim(self.size - received) {
            self.bytes.reserve(len - received);
            self.size = self.bytes.capacity();
        }
    }
}

/// Formatted frames that are not written yet.
#[derive(Debug, Default)]
pub(super) struct WriteBuffer(Option<Box<Buffer>>);

impl WriteBuffer {
    #[inline]
    pub(super) fn len(&self) -> usize {
        self.0.as_ref().map_or(0, |buffer| buffer.bytes.len())
    }

    /// The buffer to append `additional` bytes to.
    #[inline]
    pub(super) fn reserve(&mut self, additional: usize) -> &mut BytesMut {
        let buffer = self.0.get_or_insert_with(|| take(&WRITE_BUFFERS));
        if buffer.bytes.capacity() - buffer.bytes.len() < additional {
            buffer.bytes.reserve(additional);
            buffer.size = buffer.size.max(buffer.bytes.capacity());
        }
        &mut buffer.bytes
    }

    /// Write everything to the stream.
    #[inline]
    pub(super) fn write_to(&mut self, stream: &mut impl Write) -> io::Result<()> {
        let Some(buffer) = &mut self.0 else { return Ok(()) };
        let bytes = &mut buffer.bytes;
        while !bytes.is_empty() {
            let len = stream.write(bytes)?;
            if len == 0 {
                // This is the same as "Connection reset by peer"
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "Connection reset while sending",
                ));
            }
            // `advance` also gives up the written capacity, which a later `reserve` must
            // reclaim. A full write clears instead, so the next frame starts at the same place.
            if len == bytes.len() {
                bytes.clear();
            } else {
                bytes.advance(len);
            }
        }
        if let Some(buffer) = self.0.take() {
            give(&WRITE_BUFFERS, buffer);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Gives `data` in pieces, then would block. Checks that it is given cleared room only.
    struct Pieces<'a> {
        data: &'a [u8],
        piece: usize,
    }

    impl Read for Pieces<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            assert!(!buf.is_empty(), "no room");
            assert!(buf.iter().all(|byte| *byte == 0), "room holds old bytes");
            if self.data.is_empty() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let len = self.piece.min(buf.len()).min(self.data.len());
            buf[..len].copy_from_slice(&self.data[..len]);
            self.data = &self.data[len..];
            Ok(len)
        }
    }

    /// Takes at most `piece` bytes, and nothing on every other write.
    struct SlowWriter {
        written: Vec<u8>,
        piece: usize,
        ready: bool,
    }

    impl Write for SlowWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.ready = !self.ready;
            if !self.ready {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let len = self.piece.min(buf.len());
            self.written.extend_from_slice(&buf[..len]);
            Ok(len)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn bytes(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8 + 1).collect()
    }

    fn kept(pool: &'static LocalKey<Pool>) -> Vec<usize> {
        pool.with(|pool| {
            let first = pool.first.take();
            let more = pool.more.take();
            let sizes = first.iter().chain(&more).map(|buffer| buffer.size).collect();
            pool.first.set(first);
            pool.more.set(more);
            sizes
        })
    }

    #[test]
    fn a_quiet_reader_holds_no_buffer() {
        let data = bytes(100);
        let mut buffer = ReadBuffer::default();
        let mut stream = Pieces { data: &data, piece: 100 };
        assert_eq!(buffer.read_from(&mut stream, 4096, None).unwrap(), 100);
        assert_eq!(buffer.received(), data);
        assert!(buffer.buffer.is_some());

        assert_eq!(buffer.split_to(100), data);
        assert!(buffer.read_from(&mut stream, 4096, None).is_err());
        assert!(buffer.buffer.is_none());
        assert!(!kept(&READ_BUFFERS).is_empty());
    }

    /// Otherwise a few bytes that are kept for long would hold a whole buffer.
    #[test]
    fn a_small_message_does_not_hold_the_buffer() {
        for (len, shared) in [(100, false), (1000, false), (1200, true), (4096, true)] {
            let data = bytes(len);
            let mut buffer = ReadBuffer::default();
            let mut stream = Pieces { data: &data, piece: usize::MAX };
            buffer.read_from(&mut stream, 4096, None).unwrap();
            let start = buffer.received().as_ptr();
            let message = buffer.split_to(len);
            assert_eq!(message, data);
            assert_eq!(message.as_ptr() == start, shared, "{len}");
            assert!(shared || message.capacity() < 2 * len, "{len}");
        }

        // Many small ones that fill the buffer share it.
        let data = bytes(4000);
        let mut buffer = ReadBuffer::default();
        buffer.read_from(&mut Pieces { data: &data, piece: usize::MAX }, 4096, None).unwrap();
        for _ in 0..40 {
            let start = buffer.received().as_ptr();
            assert_eq!(buffer.split_to(100).as_ptr(), start);
        }
    }

    #[test]
    fn a_reader_keeps_a_part_of_a_frame() {
        let data = bytes(10);
        let mut buffer = ReadBuffer::default();
        let mut stream = Pieces { data: &data, piece: 100 };
        buffer.read_from(&mut stream, 4096, None).unwrap();
        assert!(buffer.read_from(&mut stream, 4096, None).is_err());
        assert_eq!(buffer.received(), data);
        assert!(buffer.read_from(&mut stream, 4096, Some(5000)).is_err());
        assert_eq!(buffer.received(), data);
        assert_eq!(buffer.into_inner(), data);
    }

    /// Two connections in turn on the same buffers, with messages that are kept for a while.
    #[test]
    fn frames_arrive_whole_whatever_the_reads() {
        for read_size in [14, 100, 4096, 128 * 1024] {
            for piece in [1, 13, 4096, usize::MAX] {
                let mut messages = std::collections::VecDeque::new();
                let mut buffers = [ReadBuffer::default(), ReadBuffer::default()];
                for (i, len) in [1, 90, 5000, 70_000, 3, 200_000, 20].into_iter().enumerate() {
                    if len > 10_000 * piece.min(read_size) {
                        continue;
                    }
                    let data = bytes(len);
                    let buffer = &mut buffers[i % 2];
                    let mut stream = Pieces { data: &data, piece };
                    buffer.read_from(&mut stream, read_size, None).unwrap();
                    while buffer.received().len() < len {
                        buffer.read_from(&mut stream, read_size, Some(len)).unwrap();
                    }
                    assert_eq!(buffer.received(), data);
                    let message = buffer.split_to(len).freeze();
                    assert!(buffer.read_from(&mut stream, read_size, None).is_err());
                    messages.push_back((message, data));
                    if messages.len() > 2 {
                        messages.pop_front();
                    }
                    for (message, data) in &messages {
                        assert_eq!(message, data);
                    }
                }
            }
        }
    }

    #[test]
    fn a_thread_keeps_buffers_of_limited_size() {
        let read = |len: usize| {
            let data = bytes(len.min(4096));
            let mut buffer = ReadBuffer::default();
            let mut stream = Pieces { data: &data, piece: usize::MAX };
            buffer.read_from(&mut stream, 2048, Some(len)).unwrap();
            buffer
        };
        let mut buffers: Vec<_> = (0..10).map(|_| read(KEPT_SIZE / 4)).collect();
        buffers.push(read(KEPT_SIZE + 1));
        for buffer in &mut buffers {
            buffer.split_to(buffer.received().len());
            assert!(buffer.read_from(&mut Pieces { data: &[], piece: 1 }, 2048, None).is_err());
        }
        let kept = kept(&READ_BUFFERS);
        assert!(kept.len() > 2, "{kept:?}");
        assert!(kept[0] <= KEPT_SIZE, "{kept:?}");
        assert!(kept[1..].iter().sum::<usize>() <= KEPT_SIZE, "{kept:?}");
    }

    #[test]
    fn large_buffers_go_away_after_a_busy_time() {
        let mut busy: Vec<_> = (0..4).map(|_| WriteBuffer::default()).collect();
        for buffer in &mut busy {
            buffer.reserve(KEPT_SIZE / 4).extend_from_slice(&[1; KEPT_SIZE / 4]);
        }
        for buffer in &mut busy {
            buffer.write_to(&mut io::sink()).unwrap();
        }
        assert!(kept(&WRITE_BUFFERS).iter().sum::<usize>() >= KEPT_SIZE);

        for _ in 0..USES {
            let mut buffer = WriteBuffer::default();
            buffer.reserve(100).extend_from_slice(&[1; 100]);
            buffer.write_to(&mut io::sink()).unwrap();
        }
        assert!(kept(&WRITE_BUFFERS).iter().sum::<usize>() <= 1024);
    }

    #[test]
    fn a_writer_holds_a_buffer_until_all_is_written() {
        let data = bytes(10_000);
        let mut buffer = WriteBuffer::default();
        let mut stream = SlowWriter { written: Vec::new(), piece: 999, ready: false };
        buffer.reserve(6000).extend_from_slice(&data[..6000]);
        assert!(buffer.write_to(&mut stream).is_err());
        assert_eq!(buffer.len(), 5001);
        buffer.reserve(4000).extend_from_slice(&data[6000..]);

        // Another connection writes in between.
        let mut other = WriteBuffer::default();
        other.reserve(3).extend_from_slice(&[9; 3]);
        let mut written = Vec::new();
        other.write_to(&mut written).unwrap();
        assert_eq!(written, [9; 3]);
        assert!(other.0.is_none());

        while buffer.write_to(&mut stream).is_err() {}
        assert_eq!(stream.written, data);
        assert_eq!(buffer.len(), 0);
        assert!(buffer.0.is_none());
        assert!(kept(&WRITE_BUFFERS).len() >= 2);
    }
}
