//! Utilities to work with raw WebSocket frames.

pub mod coding;

#[allow(clippy::module_inception)]
mod frame;
mod mask;
mod utf8;

pub use self::{
    frame::{CloseFrame, Frame, FrameHeader},
    utf8::Utf8Bytes,
};

use crate::{
    error::{CapacityError, Error, ProtocolError, Result},
    protocol::frame::mask::apply_mask,
    Message,
};
use bytes::BytesMut;
use log::*;
use std::io::{Cursor, Error as IoError, ErrorKind as IoErrorKind, Read, Write};

/// Read buffer size used for `FrameSocket`.
const READ_BUF_LEN: usize = 128 * 1024;

/// A reader and writer for WebSocket frames.
#[derive(Debug)]
pub struct FrameSocket<Stream> {
    /// The underlying network stream.
    stream: Stream,
    /// Codec for reading/writing frames.
    codec: FrameCodec,
}

impl<Stream> FrameSocket<Stream> {
    /// Create a new frame socket.
    pub fn new(stream: Stream) -> Self {
        FrameSocket {
            stream,
            codec: FrameCodec::new(READ_BUF_LEN),
        }
    }

    /// Create a new frame socket from partially read data.
    pub fn from_partially_read(stream: Stream, part: Vec<u8>) -> Self {
        FrameSocket {
            stream,
            codec: FrameCodec::from_partially_read(part, READ_BUF_LEN),
        }
    }

    /// Extract a stream from the socket.
    pub fn into_inner(self) -> (Stream, BytesMut) {
        (self.stream, self.codec.in_buffer)
    }

    /// Returns a shared reference to the inner stream.
    pub fn get_ref(&self) -> &Stream {
        &self.stream
    }

    /// Returns a mutable reference to the inner stream.
    pub fn get_mut(&mut self) -> &mut Stream {
        &mut self.stream
    }
}

impl<Stream> FrameSocket<Stream>
where
    Stream: Read,
{
    /// Read a frame from stream.
    pub fn read(&mut self, max_size: Option<usize>) -> Result<Option<Frame>> {
        self.codec
            .read_frame(&mut self.stream, max_size, false, true)
    }
}

impl<Stream> FrameSocket<Stream>
where
    Stream: Write,
{
    /// Writes and immediately flushes a frame.
    /// Equivalent to calling [`write`](Self::write) then [`flush`](Self::flush).
    pub fn send(&mut self, frame: Frame) -> Result<()> {
        self.write(frame)?;
        self.flush()
    }

    /// Write a frame to stream.
    ///
    /// A subsequent call should be made to [`flush`](Self::flush) to flush writes.
    ///
    /// This function guarantees that the frame is queued unless [`Error::WriteBufferFull`]
    /// is returned.
    /// In order to handle WouldBlock or Incomplete, call [`flush`](Self::flush) afterwards.
    pub fn write(&mut self, frame: Frame) -> Result<()> {
        self.codec.buffer_frame(&mut self.stream, frame)
    }

    /// Flush writes.
    pub fn flush(&mut self) -> Result<()> {
        self.codec.write_out_buffer(&mut self.stream)?;
        Ok(self.stream.flush()?)
    }
}

/// Bytes of `out_buffer` that a quiet connection may keep.
/// An idle relay holds thousands of sockets, so an empty write buffer is freed.
const KEPT_OUT_BUFFER: usize = 0;

std::thread_local! {
    /// Shared by first reads and small immediate writes. Only reads grow it,
    /// so sending never increases the amount retained by the thread.
    static FRAME_SCRATCH: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
}

/// A codec for WebSocket frames.
#[derive(Debug)]
pub(super) struct FrameCodec {
    /// Buffer to read data from the stream.
    in_buffer: BytesMut,
    in_buf_max_read: usize,
    /// Buffer to send packets to the network.
    out_buffer: Vec<u8>,
    /// Capacity limit for `out_buffer`.
    max_out_buffer_len: usize,
    /// Buffer target length to reach before writing to the stream
    /// on calls to `buffer_frame`.
    ///
    /// Setting this to non-zero will buffer small writes from hitting
    /// the stream.
    out_buffer_write_len: usize,
    /// Header and remaining size of the incoming packet being processed.
    header: Option<(FrameHeader, u64)>,
}

impl FrameCodec {
    /// Create a new frame codec.
    pub(super) fn new(in_buf_len: usize) -> Self {
        Self {
            in_buffer: BytesMut::new(),
            in_buf_max_read: in_buf_len.max(FrameHeader::MAX_SIZE),
            out_buffer: <_>::default(),
            max_out_buffer_len: usize::MAX,
            out_buffer_write_len: 0,
            header: None,
        }
    }

    /// Create a new frame codec from partially read data.
    pub(super) fn from_partially_read(part: Vec<u8>, min_in_buf_len: usize) -> Self {
        // Keep only the leftover handshake bytes. Extra read room is taken
        // when a frame is actually arriving, then released while idle.
        let in_buffer = if part.is_empty() {
            BytesMut::new()
        } else {
            BytesMut::from_iter(part)
        };
        Self {
            in_buffer,
            in_buf_max_read: min_in_buf_len.max(FrameHeader::MAX_SIZE),
            out_buffer: <_>::default(),
            max_out_buffer_len: usize::MAX,
            out_buffer_write_len: 0,
            header: None,
        }
    }

    /// Sets a maximum size for the out buffer.
    pub(super) fn set_max_out_buffer_len(&mut self, max: usize) {
        self.max_out_buffer_len = max;
    }

    /// Sets [`Self::buffer_frame`] buffer target length to reach before
    /// writing to the stream.
    pub(super) fn set_out_buffer_write_len(&mut self, len: usize) {
        self.out_buffer_write_len = len;
    }

    /// True while encoded bytes are still waiting for the stream.
    pub(super) fn has_unwritten_output(&self) -> bool {
        !self.out_buffer.is_empty()
    }

    // Both a fresh read and a header split between reads use this limit
    // before sizing a payload buffer.
    fn checked_header(
        cursor: &mut Cursor<&[u8]>,
        max_size: usize,
    ) -> Result<Option<(FrameHeader, u64)>> {
        let header = FrameHeader::parse(cursor)?;
        if let Some((_, len)) = &header {
            if *len > max_size.min(isize::MAX as usize) as u64 {
                return Err(Error::Capacity(CapacityError::MessageTooLong {
                    size: usize::try_from(*len).unwrap_or(usize::MAX),
                    max_size,
                }));
            }
        }
        Ok(header)
    }

    /// Parse a fresh header in scratch. For a stalled frame, append the
    /// next read before sizing a larger allocation. A header alone needs
    /// no payload storage. Retain any coalesced frames after the payload.
    fn append_input(&mut self, input: &[u8], max_size: usize) -> Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        let mut cursor = Cursor::new(input);
        if self.header.is_none() {
            debug_assert!(self.in_buffer.is_empty());
            self.header = Self::checked_header(&mut cursor, max_size)?;
        }
        let rest = &input[cursor.position() as usize..];
        let received = self.in_buffer.len() + rest.len();
        let length = self.header.as_ref().map_or(0, |(_, len)| *len as usize);
        // A normal first read gets the exact payload in one allocation.
        // Keep only a short first prefix while the sender is stalled.
        // On later reads grow geometrically so tiny reads remain linear.
        let room = if length > received.saturating_mul(8) {
            if self.in_buffer.is_empty() {
                received
            } else {
                received.saturating_mul(2)
            }
        } else {
            length.max(received)
        };
        let mut next = BytesMut::with_capacity(room);
        next.extend_from_slice(&self.in_buffer);
        next.extend_from_slice(rest);
        self.in_buffer = next;
        Ok(input.len())
    }

    /// Read a frame from the provided stream.
    pub(super) fn read_frame(
        &mut self,
        stream: &mut impl Read,
        max_size: Option<usize>,
        unmask: bool,
        accept_unmasked: bool,
    ) -> Result<Option<Frame>> {
        let max_size = max_size.unwrap_or(usize::MAX);

        let mut payload = loop {
            if self.header.is_none() && !self.in_buffer.is_empty() {
                let mut cursor = Cursor::new(&self.in_buffer[..]);
                self.header = Self::checked_header(&mut cursor, max_size)?;
                let advanced = cursor.position();
                bytes::Buf::advance(&mut self.in_buffer, advanced as _);

                if self.header.is_none() {
                    self.in_buffer.reserve(FrameHeader::MAX_SIZE);
                }
            }

            if let Some((_, len)) = &self.header {
                let len = *len as usize;
                if len == self.in_buffer.len() {
                    // Keep a complete frame uniquely owned. Splitting an
                    // empty suffix would allocate a shared buffer header.
                    break std::mem::take(&mut self.in_buffer);
                }
                if len < self.in_buffer.len() {
                    break self.in_buffer.split_to(len);
                }
            }

            // Not enough data in buffer.
            if self.read_in(stream, max_size)? == 0 {
                trace!("no frame received");
                return Ok(None);
            }
        };

        let (mut header, length) = self.header.take().expect("Bug: no frame header");
        debug_assert_eq!(payload.len() as u64, length);

        if unmask {
            if let Some(mask) = header.mask.take() {
                // A server MUST remove masking for data frames received from a client
                // as described in Section 5.3. (RFC 6455)
                apply_mask(&mut payload, mask);
            } else if !accept_unmasked {
                // The server MUST close the connection upon receiving a
                // frame that is not masked. (RFC 6455)
                // The only exception here is if the user explicitly accepts given
                // stream by setting WebSocketConfig.accept_unmasked_frames to true
                return Err(Error::Protocol(ProtocolError::UnmaskedFrameFromClient));
            }
        }

        let frame = Frame::from_payload(header, payload.freeze());
        self.release_idle_input();
        trace!("received frame {frame}");
        Ok(Some(frame))
    }

    /// Drop unused read capacity once no frame is on its way.
    fn release_idle_input(&mut self) {
        if self.header.is_some() {
            return;
        }
        if self.in_buffer.is_empty() {
            self.in_buffer = BytesMut::new();
        } else if self.in_buffer.capacity() > self.in_buffer.len().saturating_mul(2) {
            self.in_buffer = BytesMut::from(&self.in_buffer[..]);
        }
    }

    /// Read into available `in_buffer` capacity.
    fn read_in(&mut self, stream: &mut impl Read, max_size: usize) -> Result<usize> {
        let len = self.in_buffer.len();
        if len == 0 || len == self.in_buffer.capacity() {
            // Wait for more data in thread scratch before growing the
            // socket buffer. Release leftover storage even on WouldBlock.
            if len == 0 {
                self.in_buffer = BytesMut::new();
            }
            // Taken and not borrowed: `stream` may be a WebSocket itself.
            let mut first = FRAME_SCRATCH.take();
            if first.len() < self.in_buf_max_read {
                // Socket types with similar read sizes share this scratch.
                // A slightly larger one need not double the worker buffer.
                first.reserve_exact(self.in_buf_max_read - first.len());
                first.resize(self.in_buf_max_read, 0);
            }
            let read_len = self
                .header
                .as_ref()
                .map_or(self.in_buf_max_read, |(_, length)| {
                    self.in_buf_max_read.min(*length as usize - len)
                });
            let result = match stream.read(&mut first[..read_len]) {
                Ok(size) => self.append_input(&first[..size], max_size),
                Err(error) => Err(error.into()),
            };
            FRAME_SCRATCH.set(first);
            return result;
        }
        debug_assert!(self.in_buffer.capacity() > len);
        self.in_buffer
            .resize(self.in_buffer.capacity().min(len + self.in_buf_max_read), 0);
        let size = stream.read(&mut self.in_buffer[len..]);
        self.in_buffer
            .truncate(len + size.as_ref().copied().unwrap_or(0));
        size.map_err(Into::into)
    }

    /// Writes a frame into the `out_buffer`.
    /// If the out buffer size is over the `out_buffer_write_len` will also write
    /// the out buffer into the provided `stream`.
    ///
    /// To ensure buffered frames are written call [`Self::write_out_buffer`].
    ///
    /// May write to the stream, will **not** flush.
    pub(super) fn buffer_frame<Stream>(&mut self, stream: &mut Stream, frame: Frame) -> Result<()>
    where
        Stream: Write,
    {
        if frame.len() + self.out_buffer.len() > self.max_out_buffer_len {
            return Err(Error::WriteBufferFull(Message::Frame(frame).into()));
        }

        trace!("writing frame {frame}");

        // The server can finish an immediate send in one call without
        // keeping a per-connection write buffer. Never bypass a queued prefix.
        let size = frame.len();
        if self.out_buffer.is_empty()
            && size > self.out_buffer_write_len
            && frame.header().mask.is_none()
            && size <= self.in_buf_max_read
        {
            // A nested WebSocket may also need this thread's scratch. Take
            // ownership across the write and fall back when none is available.
            let mut scratch = FRAME_SCRATCH.take();
            if scratch.len() >= size {
                let result = self.write_immediate(stream, frame, &mut scratch[..size]);
                FRAME_SCRATCH.set(scratch);
                return result;
            }
            FRAME_SCRATCH.set(scratch);
        }

        frame
            .format_into_buf(&mut self.out_buffer)
            .expect("Bug: can't write to vector");

        if self.out_buffer.len() > self.out_buffer_write_len {
            self.write_out_buffer(stream)
        } else {
            Ok(())
        }
    }

    fn write_immediate(
        &mut self,
        stream: &mut impl Write,
        frame: Frame,
        wire: &mut [u8],
    ) -> Result<()> {
        let mut target = &mut wire[..];
        frame.format(&mut target)?;
        assert!(target.is_empty(), "frame size and encoding must agree");
        let mut pending = &wire[..];
        let result = Self::write_bytes(stream, &mut pending);
        // On WouldBlock only the unsent suffix belongs to this socket.
        self.out_buffer.extend_from_slice(pending);
        result
    }

    fn write_bytes(stream: &mut impl Write, pending: &mut &[u8]) -> Result<()> {
        while !pending.is_empty() {
            let len = stream.write(pending)?;
            if len == 0 {
                return Err(IoError::new(
                    IoErrorKind::ConnectionReset,
                    "Connection reset while sending",
                )
                .into());
            }
            *pending = &pending[len..];
        }
        Ok(())
    }

    /// Writes the out_buffer to the provided stream.
    ///
    /// Does **not** flush.
    pub(super) fn write_out_buffer<Stream>(&mut self, stream: &mut Stream) -> Result<()>
    where
        Stream: Write,
    {
        let mut pending = self.out_buffer.as_slice();
        let result = Self::write_bytes(stream, &mut pending);
        let sent = self.out_buffer.len() - pending.len();
        self.out_buffer.drain(..sent);
        if self.out_buffer.is_empty() && self.out_buffer.capacity() > KEPT_OUT_BUFFER {
            self.out_buffer = Vec::new();
        }
        result
    }
}

#[cfg(test)]
mod tests {

    use crate::error::{CapacityError, Error};

    use super::{Frame, FrameCodec, FrameSocket, Read, Result, KEPT_OUT_BUFFER};

    use std::io::Cursor;

    #[test]
    fn read_frames() {
        let raw = Cursor::new(vec![
            0x82, 0x07, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x82, 0x03, 0x03, 0x02, 0x01,
            0x99,
        ]);
        let mut sock = FrameSocket::new(raw);

        assert_eq!(
            sock.read(None).unwrap().unwrap().into_payload(),
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07][..]
        );
        assert_eq!(
            sock.read(None).unwrap().unwrap().into_payload(),
            &[0x03, 0x02, 0x01][..]
        );
        assert!(sock.read(None).unwrap().is_none());

        let (_, rest) = sock.into_inner();
        assert_eq!(rest, vec![0x99]);
    }

    #[test]
    fn from_partially_read() {
        let raw = Cursor::new(vec![0x02, 0x03, 0x04, 0x05, 0x06, 0x07]);
        let mut sock = FrameSocket::from_partially_read(raw, vec![0x82, 0x07, 0x01]);
        assert_eq!(
            sock.read(None).unwrap().unwrap().into_payload(),
            &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07][..]
        );
    }

    #[test]
    fn write_frames() {
        let mut sock = FrameSocket::new(Vec::new());

        let frame = Frame::ping(vec![0x04, 0x05]);
        sock.send(frame).unwrap();

        let frame = Frame::pong(vec![0x01]);
        sock.send(frame).unwrap();

        let (buf, _) = sock.into_inner();
        assert_eq!(buf, vec![0x89, 0x02, 0x04, 0x05, 0x8a, 0x01, 0x01]);
    }

    #[test]
    fn immediate_writes_retain_only_the_unsent_suffix_after_a_short_write() {
        use std::io::{self, ErrorKind, Write};

        struct Short {
            written: Vec<u8>,
            limit: usize,
            zero: bool,
        }
        impl Write for Short {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.written.len() == self.limit {
                    if self.zero {
                        return Ok(0);
                    }
                    return Err(ErrorKind::WouldBlock.into());
                }
                let n = buf.len().min(7).min(self.limit - self.written.len());
                self.written.extend_from_slice(&buf[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let make_frame = || {
            Frame::message(
                vec![0x5a; 1024],
                super::coding::OpCode::Data(super::coding::Data::Binary),
                true,
            )
        };
        let mut wire = Vec::new();
        make_frame().format(&mut wire).unwrap();
        for limit in [0, 1, 3, 4, 5, 21, wire.len() - 1, wire.len()] {
            for zero in [false, true] {
                let mut stream = Short {
                    written: Vec::new(),
                    limit,
                    zero,
                };
                let mut codec = FrameCodec::new(2048);
                super::FRAME_SCRATCH.set(vec![0xbb; 2048]);
                let result = codec.buffer_frame(&mut stream, make_frame());
                if limit == wire.len() {
                    result.unwrap();
                    assert_eq!(codec.out_buffer.capacity(), 0);
                } else {
                    let kind = if zero {
                        ErrorKind::ConnectionReset
                    } else {
                        ErrorKind::WouldBlock
                    };
                    assert!(matches!(result, Err(Error::Io(e)) if e.kind() == kind));
                }
                assert_eq!(stream.written, wire[..limit]);
                assert_eq!(codec.out_buffer, wire[limit..]);
                // Another socket overwrites scratch before this one resumes.
                super::FRAME_SCRATCH.set(vec![0x55; 2048]);
                stream.limit = usize::MAX;
                codec.write_out_buffer(&mut stream).unwrap();
                assert_eq!(stream.written, wire);
                assert_eq!(codec.out_buffer.capacity(), 0);
            }
        }
    }

    #[test]
    fn an_immediate_write_honors_a_buffered_prefix_and_the_hard_limit() {
        let mut codec = FrameCodec::new(2048);
        super::FRAME_SCRATCH.set(vec![0; 2048]);
        let mut output = Vec::new();
        codec.set_out_buffer_write_len(4);
        codec.set_max_out_buffer_len(9);
        codec
            .buffer_frame(&mut output, Frame::ping(vec![7]))
            .unwrap();
        assert!(output.is_empty());
        let refused = codec.buffer_frame(&mut output, Frame::pong(vec![8; 5]));
        assert!(matches!(refused, Err(Error::WriteBufferFull(_))));
        assert!(output.is_empty());
        codec
            .buffer_frame(&mut output, Frame::pong(vec![9; 4]))
            .unwrap();
        assert_eq!(output, [0x89, 1, 7, 0x8a, 4, 9, 9, 9, 9]);
        assert!(!codec.has_unwritten_output());
    }

    /// Gives one piece for each read, and `WouldBlock` for an empty one.
    struct Pieces(std::collections::VecDeque<Vec<u8>>);

    impl Read for Pieces {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let Some(mut piece) = self.0.pop_front().filter(|piece| !piece.is_empty()) else {
                return Err(std::io::ErrorKind::WouldBlock.into());
            };
            let size = piece.len().min(buf.len());
            buf[..size].copy_from_slice(&piece[..size]);
            if size < piece.len() {
                self.0.push_front(piece.split_off(size));
            }
            Ok(size)
        }
    }

    fn blocked(result: Result<Option<Frame>>) -> bool {
        matches!(result, Err(Error::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock)
    }

    #[test]
    fn a_complete_masked_first_read_owns_only_the_payload() {
        let mut wire = vec![0x82, 0xfe, 0x04, 0x04, 1, 1, 1, 1];
        wire.resize(8 + 1028, 0x5b);
        let mut codec = FrameCodec::new(4096);
        let frame = codec
            .read_frame(&mut Cursor::new(wire), Some(1028), true, false)
            .unwrap()
            .unwrap();
        let payload = Vec::from(frame.into_payload());
        assert_eq!(payload, vec![0x5a; 1028]);
        assert_eq!(payload.capacity(), payload.len());
        assert_eq!(codec.in_buffer.capacity(), 0);
    }

    #[test]
    fn complete_and_split_headers_check_size_before_reserving_the_body() {
        for first in 1..=4 {
            let input = [0x82, 0x7e, 0xff, 0xff];
            let mut stream = Pieces([input[..first].to_vec(), input[first..].to_vec()].into());
            let mut codec = FrameCodec::new(4096);
            assert!(matches!(
                codec.read_frame(&mut stream, Some(1024), false, true),
                Err(Error::Capacity(CapacityError::MessageTooLong {
                    size: 65535,
                    max_size: 1024
                }))
            ));
            assert!(codec.in_buffer.capacity() < 1024);
            assert!(codec.header.is_none());
        }
    }

    #[test]
    fn an_idle_header_or_tiny_prefix_does_not_reserve_a_whole_frame() {
        const SIZE: usize = 65540;
        let mut header = vec![0x82, 0xff];
        header.extend_from_slice(&(SIZE as u64).to_be_bytes());
        header.extend_from_slice(&[1, 1, 1, 1]);
        for split in 1..=header.len() {
            for n in [0, 1, 31, 64, 1024, 2047, 2048, 4096, 8192] {
                let mut pieces = std::collections::VecDeque::new();
                if split < header.len() {
                    pieces.push_back(header[..split].to_vec());
                }
                let start = if split == header.len() { 0 } else { split };
                let mut last = header[start..].to_vec();
                last.resize(last.len() + n, 0x5b);
                pieces.extend([last, vec![], vec![], vec![0x5b; SIZE - n]]);
                let mut stream = Pieces(pieces);
                let mut codec = FrameCodec::new(16 * 1024);
                for _ in 0..2 {
                    assert!(blocked(codec.read_frame(
                        &mut stream,
                        Some(SIZE),
                        true,
                        false
                    )));
                    assert_eq!(codec.in_buffer.len(), n);
                    if split == header.len() {
                        assert_eq!(codec.in_buffer.capacity(), n);
                    } else if n == 0 {
                        assert_eq!(codec.in_buffer.capacity(), 0);
                    } else {
                        assert!(
                            codec.in_buffer.capacity()
                                <= (2 * n).max(2 * super::FrameHeader::MAX_SIZE)
                        );
                    }
                }
                let frame = codec
                    .read_frame(&mut stream, Some(SIZE), true, false)
                    .unwrap()
                    .unwrap();
                assert_eq!(frame.payload(), &[0x5a; SIZE][..]);
                assert_eq!(codec.in_buffer.capacity(), 0);
            }
        }
    }

    #[test]
    fn a_partial_large_frame_reserves_only_its_payload_across_would_block() {
        const SIZE: usize = 65540;
        let mut prefix = vec![0x82, 0x7f];
        prefix.extend_from_slice(&(SIZE as u64).to_be_bytes());
        prefix.resize(16 * 1024, 0x5a);
        let tail = vec![0x5a; SIZE - (prefix.len() - 10)];
        let mut stream = Pieces([prefix, vec![], tail].into());
        let mut codec = FrameCodec::new(16 * 1024);
        assert!(blocked(codec.read_frame(
            &mut stream,
            Some(SIZE),
            false,
            true
        )));
        assert_eq!(codec.in_buffer.capacity(), SIZE);
        let allocation = codec.in_buffer.as_ptr();
        let frame = codec
            .read_frame(&mut stream, Some(SIZE), false, true)
            .unwrap()
            .unwrap();
        let payload = Vec::from(frame.into_payload());
        assert_eq!(payload.as_ptr(), allocation);
        assert_eq!(payload.capacity(), SIZE);
        assert_eq!(payload, vec![0x5a; SIZE]);
        assert_eq!(codec.in_buffer.capacity(), 0);
    }

    #[test]
    fn a_quiet_codec_keeps_no_buffers() {
        let mut large = vec![0x82, 0x7e, 0xc3, 0x50];
        large.extend((0..50_000).map(|at| at as u8));
        let pieces = [large.clone(), vec![], vec![0x89, 0x00], vec![]];
        let mut stream = Pieces(pieces.into());
        let mut codec = FrameCodec::new(4096);
        assert_eq!(codec.in_buffer.capacity(), 0);
        for size in [50_000, 0] {
            let frame = codec
                .read_frame(&mut stream, None, false, true)
                .unwrap()
                .unwrap();
            assert_eq!(frame.into_payload(), &large[4..4 + size]);
            assert!(blocked(codec.read_frame(&mut stream, None, false, true)));
            assert_eq!(codec.in_buffer.capacity(), 0, "nothing is on its way");
        }

        let mut sent = Vec::new();
        codec.buffer_frame(&mut sent, Frame::ping(vec![])).unwrap();
        codec
            .buffer_frame(&mut sent, Frame::ping(vec![1; 50_000]))
            .unwrap();
        codec.write_out_buffer(&mut sent).unwrap();
        assert!(codec.out_buffer.capacity() <= KEPT_OUT_BUFFER);
    }

    #[test]
    fn leftover_handshake_bytes_keep_no_spare_read_capacity() {
        let codec = FrameCodec::from_partially_read(Vec::new(), 16 * 1024);
        assert_eq!(codec.in_buffer.capacity(), 0);

        let codec = FrameCodec::from_partially_read(vec![0x82, 0x01, 0x00], 16 * 1024);
        assert_eq!(codec.in_buffer.as_ref(), &[0x82, 0x01, 0x00]);
        assert!(codec.in_buffer.capacity() < 16 * 1024);
    }

    #[test]
    fn a_frame_that_never_ends_holds_no_more_than_its_limit() {
        const LIMIT: usize = 65_536;
        let claims = |size: usize| {
            let mut start = vec![0x82, 0x7f];
            start.extend((size as u64).to_be_bytes());
            start
        };
        // One byte at a time, each followed by a read that has to wait.
        let mut pieces: Vec<_> = claims(LIMIT)
            .iter()
            .flat_map(|&byte| [vec![byte], vec![]])
            .collect();
        pieces.extend((0..1000).flat_map(|_| [vec![7; 3], vec![]]));
        let mut stream = Pieces(pieces.into());
        let mut codec = FrameCodec::new(4096);
        while !stream.0.is_empty() {
            assert!(blocked(codec.read_frame(
                &mut stream,
                Some(LIMIT),
                false,
                true
            )));
            assert!(codec.in_buffer.capacity() <= LIMIT + super::FrameHeader::MAX_SIZE);
        }

        let mut stream = Pieces([claims(LIMIT + 1)].into());
        let refused = FrameCodec::new(4096).read_frame(&mut stream, Some(LIMIT), false, true);
        assert!(matches!(refused, Err(Error::Capacity(_))));
    }

    #[test]
    fn frames_survive_any_split() {
        let mut bytes = Vec::new();
        for size in [0_usize, 1, 125, 126, 300] {
            let mut codec = FrameCodec::new(64);
            let frame = Frame::ping(vec![size as u8; size]);
            codec.buffer_frame(&mut bytes, frame).unwrap();
        }
        for piece in 1..=bytes.len() {
            // Every piece is followed by a read that has to wait.
            let pieces = bytes.chunks(piece).flat_map(|part| [part.to_vec(), vec![]]);
            let mut stream = Pieces(pieces.collect());
            let mut codec = FrameCodec::new(64);
            let mut got = Vec::new();
            while got.len() < 5 {
                match codec.read_frame(&mut stream, None, false, true) {
                    Ok(frame) => got.push(frame.unwrap().into_payload().len()),
                    result => assert!(blocked(result)),
                }
            }
            assert_eq!(got, [0, 1, 125, 126, 300], "pieces of {piece}");
        }
    }

    #[test]
    fn parse_overflow() {
        let raw = Cursor::new(vec![
            0x83, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        ]);
        let mut sock = FrameSocket::new(raw);
        let _ = sock.read(None); // should not crash
    }

    #[test]
    fn size_limit_hit() {
        let raw = Cursor::new(vec![0x82, 0x07, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]);
        let mut sock = FrameSocket::new(raw);
        assert!(matches!(
            sock.read(Some(5)),
            Err(Error::Capacity(CapacityError::MessageTooLong {
                size: 7,
                max_size: 5
            }))
        ));
    }
}
