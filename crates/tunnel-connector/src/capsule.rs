//! Capsules (RFC 9297) of CONNECT-UDP (RFC 9298) and connect-tcp
//! (draft-ietf-httpbis-connect-tcp).

use std::{
    fmt, io,
    pin::Pin,
    task::{Context, Poll, ready},
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const DATAGRAM: u64 = 0x00;
const DATA: u64 = 0x08;
const FINAL_DATA: u64 = 0x09;

/// The most one UDP datagram carries.
pub const MAX_DATAGRAM: usize = 65_527;
/// With its context, which is one byte for the only one there is.
const MAX_HELD: u64 = MAX_DATAGRAM as u64 + 8;
/// The largest DATA capsule written.
const MAX_WRITE: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapsuleError(&'static str);

impl fmt::Display for CapsuleError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for CapsuleError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Piece {
    /// Bytes of a connection.  Where capsules end means nothing.
    Data(Bytes),
    /// The sender closed its side.
    End,
    /// One UDP payload.
    Datagram(Bytes),
}

mod integers;

/// The next QUIC variable-length integer, if it is all there.
fn varint(input: &mut BytesMut) -> Option<u64> {
    let (value, width) = integers::decode(input)?;
    input.advance(width);
    Some(value)
}

fn put_varint(output: &mut BytesMut, value: u64) {
    let (word, width) = integers::encode(value);
    output.put_uint(word, width);
}

fn capsule_header(kind: u64, value_len: usize) -> BytesMut {
    // With an exact fit, freezing a unique buffer needs no shared metadata.
    let capacity = integers::width(kind) + integers::width(value_len as u64) + value_len;
    let mut capsule = BytesMut::with_capacity(capacity);
    put_varint(&mut capsule, kind);
    put_varint(&mut capsule, value_len as u64);
    capsule
}

/// One UDP payload as a capsule.
#[must_use]
pub fn datagram(payload: &[u8]) -> Bytes {
    // Context zero occupies one byte of the capsule value.
    let mut capsule = capsule_header(DATAGRAM, payload.len() + 1);
    put_varint(&mut capsule, 0);
    capsule.put_slice(payload);
    capsule.freeze()
}

fn data(kind: u64, payload: &[u8]) -> Bytes {
    let mut capsule = capsule_header(kind, payload.len());
    capsule.put_slice(payload);
    capsule.freeze()
}

#[derive(Clone, Copy, Debug)]
enum State {
    Type,
    Length(u64),
    /// In a DATA capsule, or in FINAL_DATA.
    Data {
        left: u64,
        last: bool,
    },
    Datagram {
        length: u64,
    },
    Skip {
        left: u64,
    },
    Ended,
}

/// Reads capsules as their bytes arrive.  Unknown ones are skipped, and only
/// a datagram is held until it is whole.
#[derive(Debug)]
pub struct Capsules {
    state: State,
    input: BytesMut,
}

impl Default for Capsules {
    fn default() -> Self {
        Self {
            state: State::Type,
            input: BytesMut::new(),
        }
    }
}

impl Capsules {
    pub fn push(&mut self, bytes: &[u8]) {
        self.input.extend_from_slice(bytes);
    }

    /// Whether the bytes so far end where a capsule does.
    #[must_use]
    pub fn is_whole(&self) -> bool {
        self.input.is_empty() && matches!(self.state, State::Type | State::Ended)
    }

    /// The next piece of what was pushed, or `None` until more is.
    ///
    /// # Errors
    /// What cannot be a stream of capsules.
    pub fn piece(&mut self) -> Result<Option<Piece>, CapsuleError> {
        loop {
            match self.state {
                State::Type => {
                    let Some(kind) = varint(&mut self.input) else {
                        return Ok(None);
                    };
                    self.state = State::Length(kind);
                }
                State::Length(kind) => {
                    let Some(length) = varint(&mut self.input) else {
                        return Ok(None);
                    };
                    self.state = match kind {
                        DATAGRAM if length <= MAX_HELD => State::Datagram { length },
                        DATAGRAM => return Err(CapsuleError("a datagram is too long")),
                        DATA | FINAL_DATA => State::Data {
                            left: length,
                            last: kind == FINAL_DATA,
                        },
                        _ => State::Skip { left: length },
                    };
                }
                State::Data { left: 0, last } => {
                    self.state = if last { State::Ended } else { State::Type };
                    if last {
                        return Ok(Some(Piece::End));
                    }
                }
                State::Data { left, last } => {
                    let Some(bytes) = self.take(left) else {
                        return Ok(None);
                    };
                    self.state = State::Data {
                        left: left - bytes.len() as u64,
                        last,
                    };
                    return Ok(Some(Piece::Data(bytes)));
                }
                State::Skip { left: 0 } => self.state = State::Type,
                State::Skip { left } => {
                    let Some(bytes) = self.take(left) else {
                        return Ok(None);
                    };
                    self.state = State::Skip {
                        left: left - bytes.len() as u64,
                    };
                }
                State::Datagram { length } => {
                    if (self.input.len() as u64) < length {
                        return Ok(None);
                    }
                    let mut value = self.input.split_to(length as usize);
                    self.state = State::Type;
                    let context =
                        varint(&mut value).ok_or(CapsuleError("a datagram without its context"))?;
                    if value.len() > MAX_DATAGRAM {
                        return Err(CapsuleError("a datagram is too long"));
                    }
                    // Others are extensions that nobody agreed on.
                    if context == 0 {
                        return Ok(Some(Piece::Datagram(value.freeze())));
                    }
                }
                State::Ended if self.input.is_empty() => return Ok(None),
                State::Ended => return Err(CapsuleError("bytes after the last capsule")),
            }
        }
    }

    // A single DATA payload can stay in the caller's buffer. Only commit
    // the parse if this read has no trailing capsule or partial next header.
    fn direct_data(&mut self, wire: &[u8]) -> Option<(usize, usize)> {
        if !self.input.is_empty() {
            return None;
        }
        let (left, last, header_len) = match self.state {
            State::Type => {
                let (kind, type_len) = integers::decode(wire)?;
                if !matches!(kind, DATA | FINAL_DATA) {
                    return None;
                }
                let (length, length_len) = integers::decode(wire.get(type_len..)?)?;
                (length, kind == FINAL_DATA, type_len + length_len)
            }
            State::Data { left, last } => (left, last, 0),
            _ => return None,
        };
        let payload_len = wire.len().checked_sub(header_len)?;
        if payload_len == 0 || payload_len as u64 > left {
            return None;
        }
        self.state = State::Data {
            left: left - payload_len as u64,
            last,
        };
        Some((header_len, payload_len))
    }

    fn take(&mut self, most: u64) -> Option<Bytes> {
        let length = usize::try_from(most)
            .unwrap_or(usize::MAX)
            .min(self.input.len());
        (length > 0).then(|| self.input.split_to(length).freeze())
    }
}

/// A connection inside connect-tcp's capsules, as its plain bytes.
#[derive(Debug)]
pub struct CapsuleIo<S> {
    inner: S,
    capsules: Capsules,
    unread: Bytes,
    ended: bool,
    unwritten: Bytes,
    closing: bool,
}

impl<S> CapsuleIo<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            capsules: Capsules::default(),
            unread: Bytes::new(),
            ended: false,
            unwritten: Bytes::new(),
            closing: false,
        }
    }
}

impl<S: AsyncWrite + Unpin> CapsuleIo<S> {
    /// A short write commits this capsule. Stop before a later error
    /// could make the caller retry input that we already accepted.
    fn poll_write_once(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let wrote = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.unwritten))?;
        if wrote == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        if wrote == self.unwritten.len() {
            // Release the capsule even if the connection now stays idle.
            self.unwritten.clear();
        } else {
            self.unwritten.advance(wrote);
        }
        Poll::Ready(Ok(()))
    }

    fn poll_unwritten(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.unwritten.is_empty() {
            ready!(self.poll_write_once(cx))?;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CapsuleIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let invalid = |error: CapsuleError| io::Error::new(io::ErrorKind::InvalidData, error);
        loop {
            if !this.unread.is_empty() {
                let length = this.unread.len().min(buffer.remaining());
                buffer.put_slice(&this.unread.split_to(length));
                return Poll::Ready(Ok(()));
            }
            if this.ended {
                return Poll::Ready(Ok(()));
            }
            match this.capsules.piece().map_err(invalid)? {
                Some(Piece::Data(bytes)) => this.unread = bytes,
                Some(Piece::End) => this.ended = true,
                Some(Piece::Datagram(_)) => {}
                None => {
                    // Large destinations can receive DATA directly. Keep a
                    // bounded staging area for small caller buffers.
                    const SMALL: usize = 512;
                    let mut small;
                    let capacity = buffer.remaining().min(MAX_WRITE);
                    let direct = capacity >= SMALL;
                    let mut more = ReadBuf::new(if direct {
                        buffer.initialize_unfilled_to(capacity)
                    } else {
                        small = [0; SMALL];
                        &mut small
                    });
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut more))?;
                    if more.filled().is_empty() {
                        // Only FINAL_DATA is an orderly end.
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    if direct
                        && let Some((header, payload)) = this.capsules.direct_data(more.filled())
                    {
                        if header != 0 {
                            more.filled_mut().copy_within(header.., 0);
                        }
                        buffer.advance(payload);
                        return Poll::Ready(Ok(()));
                    }
                    this.capsules.push(more.filled());
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CapsuleIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // Even a cancelled shutdown may already have sent part of
        // FINAL_DATA. Only flush or shutdown may finish that capsule.
        if this.closing && !bytes.is_empty() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        ready!(this.poll_unwritten(cx))?;
        let length = bytes.len().min(MAX_WRITE);
        if length > 0 {
            this.unwritten = data(DATA, &bytes[..length]);
            // Keep a pending or partial capsule for the next write, flush
            // or shutdown. A failure here accepted none of the new input.
            if let Poll::Ready(Err(error)) = this.poll_write_once(cx) {
                this.unwritten.clear();
                return Poll::Ready(Err(error));
            }
        }
        Poll::Ready(Ok(length))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_unwritten(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_unwritten(cx))?;
        if !std::mem::replace(&mut this.closing, true) {
            this.unwritten = data(FINAL_DATA, &[]);
            ready!(this.poll_unwritten(cx))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// Everything in `bytes`, pushed `step` at a time.
    fn read(bytes: &[u8], step: usize) -> Result<Vec<Piece>, CapsuleError> {
        let mut capsules = Capsules::default();
        let mut pieces: Vec<Piece> = Vec::new();
        for chunk in bytes.chunks(step) {
            capsules.push(chunk);
            while let Some(piece) = capsules.piece()? {
                match (pieces.last_mut(), piece) {
                    (Some(Piece::Data(all)), Piece::Data(more)) => {
                        *all = [&all[..], &more[..]].concat().into();
                    }
                    (_, piece) => pieces.push(piece),
                }
            }
        }
        assert!(capsules.is_whole());
        Ok(pieces)
    }

    #[tokio::test]
    async fn direct_read_copies_one_data_payload_into_the_caller_buffer() {
        let payload = vec![7; 1024];
        let wire = data(DATA, &payload);
        let mut reader = CapsuleIo::new(wire.as_ref());
        let mut output = vec![0; 2048];
        let length = reader.read(&mut output).await.unwrap();
        assert_eq!(length, payload.len());
        assert_eq!(&output[..length], payload.as_slice());
    }

    #[tokio::test]
    async fn direct_reads_preserve_varint_length_boundaries() {
        for length in [63, 64, 1024, 16_383, 16_384, 16_385] {
            let payload = vec![length as u8; length];
            let wire = data(DATA, &payload);
            let mut reader = CapsuleIo::new(wire.as_ref());
            let mut received = vec![0; length];
            reader.read_exact(&mut received).await.unwrap();
            assert_eq!(received, payload, "length={length}");
        }
    }

    #[tokio::test]
    async fn direct_reads_preserve_coalesced_capsules_and_zero_length_data() {
        let wire = [
            data(DATA, b""),
            data(DATA, b"body"),
            datagram(b"ignored"),
            data(FINAL_DATA, b""),
        ]
        .concat();
        let mut reader = CapsuleIo::new(wire.as_slice());
        let mut output = [0; 1024];
        let length = reader.read(&mut output).await.unwrap();
        assert_eq!(&output[..length], b"body");
        assert_eq!(reader.read(&mut output).await.unwrap(), 0);
        assert_eq!(reader.read(&mut output).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn direct_reads_preserve_a_filled_prefix_and_split_headers() {
        let (mut peer, stream) = tokio::io::duplex(2048);
        let mut reader = CapsuleIo::new(stream);
        let wire = data(FINAL_DATA, &[7; 1024]);
        peer.write_all(&wire[..2]).await.unwrap();
        let mut storage = vec![0; 2048];
        let mut buffer = ReadBuf::new(&mut storage);
        buffer.put_slice(b"prefix");
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(
            Pin::new(&mut reader)
                .poll_read(&mut cx, &mut buffer)
                .is_pending()
        );
        assert_eq!(buffer.filled(), b"prefix");
        peer.write_all(&wire[2..]).await.unwrap();
        assert!(matches!(
            Pin::new(&mut reader).poll_read(&mut cx, &mut buffer),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(&buffer.filled()[..6], b"prefix");
        assert_eq!(&buffer.filled()[6..], &[7; 1024]);
        assert_eq!(reader.read(&mut storage).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn a_truncated_direct_data_body_is_not_orderly_eof() {
        let wire = data(FINAL_DATA, &[7; 1024]);
        let mut reader = CapsuleIo::new(&wire[..1000]);
        let mut storage = vec![0; 2048];
        assert_eq!(reader.read(&mut storage).await.unwrap(), 997);
        assert_eq!(
            reader.read(&mut storage).await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn capsules_fit_exactly_at_length_boundaries() {
        for (len, tcp_header, udp_header) in [
            (0, 2, 3),
            (62, 2, 3),
            (63, 2, 4),
            (64, 3, 4),
            (16_382, 3, 4),
            (16_383, 3, 6),
            (MAX_WRITE, 5, 6),
        ] {
            let payload = vec![7; len];
            for (wire, header) in [
                (data(DATA, &payload), tcp_header),
                (datagram(&payload), udp_header),
            ] {
                assert_eq!(wire.len(), len + header);
                assert_eq!(&wire[header..], payload.as_slice());
                assert_eq!(Vec::from(wire).capacity(), len + header);
            }
        }
        assert_eq!(data(FINAL_DATA, &[]).as_ref(), &[9, 0]);
        assert_eq!(data(0x1234, &[]).as_ref(), &[0x52, 0x34, 0]);
    }

    #[test]
    fn capsules_arrive_in_any_pieces() {
        let mut bytes = Vec::new();
        bytes.extend(data(DATA, b"hello "));
        // An unknown one, and a datagram of an unknown context.
        bytes.extend(data(0x1234, &[7; 100]));
        bytes.extend([0, 3, 2, b'x', b'x']);
        bytes.extend(datagram(b"ping"));
        bytes.extend(datagram(&[9; 20_000]));
        bytes.extend(data(FINAL_DATA, b"bye"));
        let expected = [
            Piece::Data(Bytes::from_static(b"hello ")),
            Piece::Datagram(Bytes::from_static(b"ping")),
            Piece::Datagram(vec![9; 20_000].into()),
            Piece::Data(Bytes::from_static(b"bye")),
            Piece::End,
        ];
        for step in [1, 2, 7, 1000, bytes.len()] {
            assert_eq!(read(&bytes, step).unwrap(), expected, "{step}");
        }
    }

    #[test]
    fn what_cannot_be_is_an_error() {
        let mut after = data(FINAL_DATA, b"").to_vec();
        after.push(8);
        assert!(read(&after, 100).is_err());
        let mut long = BytesMut::new();
        put_varint(&mut long, DATAGRAM);
        put_varint(&mut long, MAX_HELD + 1);
        assert!(read(&long, 100).is_err());
        assert!(read(&[0, 0], 100).is_err());
        assert_eq!(datagram(&[0; MAX_DATAGRAM]).len(), MAX_DATAGRAM + 6);
        assert!(read(&datagram(&[0; MAX_DATAGRAM]), 1000).is_ok());
    }

    /// Write a prefix, fail once, then take everything.
    #[derive(Default)]
    struct Interrupted {
        wire: Vec<u8>,
        fail_at: usize,
        failed: bool,
    }

    impl AsyncWrite for Interrupted {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            if !self.failed && self.wire.len() == self.fail_at {
                self.failed = true;
                return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
            }
            let len = if self.failed {
                bytes.len()
            } else {
                bytes.len().min(self.fail_at - self.wire.len())
            };
            self.wire.extend_from_slice(&bytes[..len]);
            Poll::Ready(Ok(len))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn retrying_after_a_short_write_sends_one_capsule() {
        let payload = b"once";
        let expected = data(DATA, payload);
        for fail_at in 1..expected.len() {
            let mut stream = CapsuleIo::new(Interrupted {
                fail_at,
                ..Default::default()
            });
            // write_all retries Interrupted with the same slice. Once
            // accepted, only the flush may have to be retried.
            stream.write_all(payload).await.unwrap();
            if let Err(error) = stream.flush().await {
                assert_eq!(error.kind(), io::ErrorKind::Interrupted);
                stream.flush().await.unwrap();
            }
            assert!(stream.inner.failed);
            assert_eq!(stream.inner.wire, expected.as_ref(), "failed at {fail_at}");
        }
    }

    #[tokio::test]
    async fn a_failed_first_write_leaves_no_capsule_to_flush() {
        let mut stream = CapsuleIo::new(Interrupted::default());
        let error = stream.write(b"discard").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        stream.write_all(b"next").await.unwrap();
        stream.flush().await.unwrap();
        assert_eq!(stream.inner.wire, data(DATA, b"next").as_ref());
    }

    #[tokio::test]
    async fn cancelling_a_write_while_the_previous_capsule_drains_discards_only_the_new_bytes() {
        use futures_util::FutureExt as _;

        let (writer, mut reader) = tokio::io::duplex(1);
        let mut stream = CapsuleIo::new(writer);
        stream.write_all(b"a").await.unwrap();
        assert!(stream.write(b"cancelled").now_or_never().is_none());
        let mut wire = Vec::new();
        let finish = async {
            stream.write_all(b"b").await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let ((), read) = tokio::join!(finish, reader.read_to_end(&mut wire));
        read.unwrap();
        assert_eq!(wire, [8, 1, b'a', 8, 1, b'b', 9, 0]);
    }

    #[tokio::test]
    async fn a_partial_write_releases_the_capsule_on_flush() {
        let (writer, mut reader) = tokio::io::duplex(2);
        let mut io = CapsuleIo::new(writer);
        io.write_all(b"ab").await.unwrap();
        let tail = io.unwritten.clone();
        assert_eq!(tail.as_ref(), b"ab");
        let mut bytes = [0; 2];
        reader.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, [8, 2]);
        io.flush().await.unwrap();
        assert!(tail.is_unique());
        reader.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"ab");
    }

    #[tokio::test]
    async fn interrupted_shutdown_cannot_append_data_after_final_data() {
        let (writer, mut reader) = tokio::io::duplex(1);
        let mut stream = CapsuleIo::new(writer);
        assert!(futures_util::FutureExt::now_or_never(stream.shutdown()).is_none());
        assert_eq!(reader.read_u8().await.unwrap(), 9);
        let error = stream.write(b"late").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        stream.shutdown().await.unwrap();
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, [0]);
    }

    #[tokio::test]
    async fn a_connection_ends_one_way_at_a_time() {
        let (one, other) = tokio::io::duplex(100);
        let (mut one, mut other) = (CapsuleIo::new(one), CapsuleIo::new(other));
        let sent = vec![5; 100_000];
        let ask = async {
            one.write_all(&sent).await.unwrap();
            one.shutdown().await.unwrap();
            let mut answer = String::new();
            one.read_to_string(&mut answer).await.unwrap();
            answer
        };
        let answer = async {
            let mut asked = Vec::new();
            other.read_to_end(&mut asked).await.unwrap();
            assert_eq!(asked, sent);
            other.write_all(b"got it").await.unwrap();
            other.shutdown().await.unwrap();
        };
        assert_eq!(tokio::join!(ask, answer).0, "got it");
    }

    #[tokio::test]
    async fn a_cut_connection_is_no_end() {
        let (mut raw, other) = tokio::io::duplex(100);
        raw.write_all(&data(DATA, b"half")).await.unwrap();
        drop(raw);
        let mut read = Vec::new();
        let ended = CapsuleIo::new(other).read_to_end(&mut read).await;
        assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(read, b"half");
    }
}
