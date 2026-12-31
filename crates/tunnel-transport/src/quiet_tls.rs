//! The server's side of a TLS connection that keeps no buffers while nothing
//! moves on it.
//!
//! `tokio_rustls` keeps a read buffer of 4 KiB for each connection from its
//! first byte on, 8 KiB for an exit with two. All cryptography, every check of
//! a record and the whole protocol are rustls's own here too, through its
//! `unbuffered` interface; this file only carries bytes. What is read from the
//! socket lies on the stack while rustls works on it. Only these are kept, and
//! each only as long as it has something in it: the start of a record whose
//! end hasn't come, plaintext that the reader had no room for, and records
//! that the socket hasn't taken.
//!
//! # A good record right before a bad one
//!
//! Both can come with one read of the socket. The good one is passed on, and
//! the next read gives the error. `tokio_rustls` gives the error alone in that
//! case, but passes the same record on when it came one read earlier, so with
//! it the network decides. Either way the record is the peer's own, whole and in
//! its place, and whoever forged the bad one couldn't have made it, changed it
//! or put it there. What the relay does with it is what it does with the last
//! record before any cut:
//!
//! - A WebSocket message counts once its last byte is there. Its command or
//!   frame goes to the relay's actor, which checks it like every other against
//!   the session as it is then. The start of a message has no effect.
//! - The same task then reads the error and reports the socket as lost. That
//!   report goes to the actor behind the message, never ahead of it. After it,
//!   or after a revocation, the session takes nothing more.
//! - Over HTTP/2 the same holds for a frame of its framing layer.
//!
//! So a message can take effect here where `tokio_rustls` would have lost it,
//! but only one that the peer sent and that would have counted had the bad
//! record come a moment later.

use std::{
    io,
    mem::{self, MaybeUninit},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Wake, Waker, ready},
};

use futures_util::task::AtomicWaker;
use rustls::{
    CommonState, ServerConfig,
    server::{ServerConnectionData, UnbufferedServerConnection},
    unbuffered::{
        ConnectionState, EncodeError, EncodeTlsData, EncryptError, UnbufferedStatus, WriteTraffic,
    },
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Read at once, and on the stack: a full record with its header and tag.
const READ_BYTES: usize = 16 * 1024 + 256;
/// Encrypted by one write.
const WRITE_BYTES: usize = 64 * 1024;
/// The most plaintext in one record.
const RECORD_BYTES: usize = 16 * 1024;
/// Header, content type, nonce and tag of one record, rounded up.
const RECORD_EXTRA: usize = 64;
/// The most that may wait for its end. rustls refuses a longer record at its
/// header, and a handshake message of more than 64 KiB.
const MAX_UNFINISHED: usize = 0xffff + READ_BYTES;
/// A transport can keep returning fragments without ever yielding or
/// completing a record. Share this budget across one read or handshake poll.
const READS_PER_POLL: usize = 32;
/// No readiness notification follows Interrupted. Schedule one retry per
/// turn, then surface the original error instead of self-waking forever.
const INTERRUPT_RETRIES: u8 = 8;

fn retry_interrupted<T>(
    cx: &Context<'_>,
    retries: &mut u8,
    result: Poll<io::Result<T>>,
) -> Poll<io::Result<T>> {
    if matches!(&result, Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted)
        && *retries < INTERRUPT_RETRIES
    {
        *retries += 1;
        cx.waker().wake_by_ref();
        return Poll::Pending;
    }
    // Real readiness waits, progress and errors delivered to the caller all
    // end this streak. A later explicit retry still owns the unsent suffix.
    *retries = 0;
    result
}

/// Bytes on their way through. Without content it has no memory.
#[derive(Default)]
struct Held {
    bytes: Vec<u8>,
    taken: usize,
}

impl Held {
    fn rest(&self) -> &[u8] {
        &self.bytes[self.taken..]
    }

    fn is_empty(&self) -> bool {
        self.taken == self.bytes.len()
    }

    fn take(&mut self, count: usize) {
        self.taken += count;
        if self.is_empty() {
            *self = Self::default();
        }
    }
}

/// What to do once rustls has nothing left to say.
enum Then<'a> {
    Wait,
    Send(&'a [u8]),
    Close,
}

/// Accepts TLS connections for one listener, all of one kind.
#[derive(Clone)]
pub struct TlsAcceptor {
    config: Arc<ServerConfig>,
    quiet: bool,
}

impl From<Arc<ServerConfig>> for TlsAcceptor {
    fn from(config: Arc<ServerConfig>) -> Self {
        Self::new(config, false)
    }
}

impl TlsAcceptor {
    /// Choose the unbuffered path only for an explicitly opted-in device
    /// listener. Converting a server configuration with `From` keeps tokio-rustls.
    pub fn new(config: Arc<ServerConfig>, quiet: bool) -> Self {
        Self { config, quiet }
    }

    pub(crate) async fn accept<IO>(self, io: IO) -> io::Result<TlsStream<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        if self.quiet {
            let accept = QuietTlsStream::accept(self.config, io);
            accept.await.map(TlsStream::Quiet)
        } else {
            let accept = tokio_rustls::TlsAcceptor::from(self.config).accept(io);
            accept.await.map(TlsStream::Usual)
        }
    }
}

/// An accepted TLS connection, with `tokio_rustls` or without its buffers.
pub enum TlsStream<IO> {
    /// `tokio_rustls` reads and writes it.
    Usual(tokio_rustls::server::TlsStream<IO>),
    /// It keeps no buffers while nothing moves.
    Quiet(QuietTlsStream<IO>),
}

impl<IO> TlsStream<IO> {
    /// The transport, and what the handshake settled.
    pub fn get_ref(&self) -> (&IO, &CommonState) {
        match self {
            Self::Usual(stream) => {
                let (io, session) = stream.get_ref();
                (io, session)
            }
            Self::Quiet(stream) => stream.get_ref(),
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Usual(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Quiet(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Usual(stream) => Pin::new(stream).poll_write(cx, data),
            Self::Quiet(stream) => Pin::new(stream).poll_write(cx, data),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        pieces: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Usual(stream) => Pin::new(stream).poll_write_vectored(cx, pieces),
            Self::Quiet(stream) => Pin::new(stream).poll_write_vectored(cx, pieces),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Usual(stream) => stream.is_write_vectored(),
            Self::Quiet(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Usual(stream) => Pin::new(stream).poll_flush(cx),
            Self::Quiet(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Usual(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Quiet(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// The socket has one write slot. Either half can drive the same sealed
/// bytes, and either future can be dropped without polling again.
enum SendState {
    // A reader can be asleep on inbound data long before the first send.
    // Keep its waker inline until a send actually blocks.
    Idle(Option<Waker>),
    Waiting(Arc<Waiters>),
    Failed(io::ErrorKind),
}

#[derive(Clone, Copy)]
enum SendOp {
    /// Handshake or an already accepted write. No separate waiter to keep.
    Try,
    Read,
    Write,
    Flush,
    Shutdown,
}

/// Allocated only across a blocked send. Replacing a cancelled future on one
/// half must leave the other half registered.
#[derive(Default)]
struct Waiters {
    reader: AtomicWaker,
    writer: AtomicWaker,
}

impl Waiters {
    fn register(&self, op: SendOp, waker: &Waker) {
        match op {
            SendOp::Read => self.reader.register(waker),
            SendOp::Write | SendOp::Flush | SendOp::Shutdown => self.writer.register(waker),
            SendOp::Try => {}
        }
    }
}

impl Wake for Waiters {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.reader.wake();
        self.writer.wake();
    }
}

/// An accepted TLS connection. See the module's documentation.
pub struct QuietTlsStream<IO> {
    io: IO,
    session: UnbufferedServerConnection,
    /// The start of a record or of a handshake message.
    unfinished: Vec<u8>,
    plain: Held,
    sealed: Held,
    /// The peer has said that it sends nothing more.
    peer_closed: bool,
    closing: bool,
    read_interrupts: u8,
    write_interrupts: u8,
    failed: Option<rustls::Error>,
    send: SendState,
}

impl<IO> QuietTlsStream<IO> {
    /// The transport, and what the handshake settled.
    pub fn get_ref(&self) -> (&IO, &CommonState) {
        (&self.io, &self.session)
    }

    /// Let rustls work through `input`, then do `then`. Plaintext goes to `out`
    /// first. Returns how much of `input` is done with.
    fn digest(
        &mut self,
        input: &mut [u8],
        out: &mut ReadBuf<'_>,
        then: &Then<'_>,
    ) -> Result<usize, rustls::Error> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let mut used = 0;
        loop {
            let UnbufferedStatus {
                mut discard, state, ..
            } = self.session.process_tls_records(&mut input[used..]);
            let finished = match state {
                Ok(ConnectionState::ReadTraffic(mut traffic)) => {
                    let mut result = Ok(());
                    while let Some(record) = traffic.next_record() {
                        match record {
                            Ok(record) => {
                                discard += record.discard;
                                let mut payload = record.payload;
                                if self.plain.is_empty() {
                                    let fits = payload.len().min(out.remaining());
                                    out.put_slice(&payload[..fits]);
                                    payload = &payload[fits..];
                                }
                                self.plain.bytes.extend_from_slice(payload);
                            }
                            Err(error) => {
                                result = Err(error);
                                break;
                            }
                        }
                    }
                    result.map(|()| false)
                }
                Ok(ConnectionState::EncodeTlsData(mut message)) => {
                    encode(&mut message, &mut self.sealed.bytes).map(|()| false)
                }
                // It lies in `sealed`, ahead of everything that is sealed later.
                Ok(ConnectionState::TransmitTlsData(message)) => {
                    message.done();
                    Ok(false)
                }
                Ok(ConnectionState::PeerClosed) => {
                    self.peer_closed = true;
                    Ok(false)
                }
                Ok(ConnectionState::WriteTraffic(traffic)) => {
                    seal(traffic, then, &mut self.sealed.bytes).map(|()| true)
                }
                Ok(ConnectionState::BlockedHandshake | ConnectionState::Closed) => Ok(true),
                // Every configuration here has early data turned off.
                Ok(_) => Err(rustls::Error::General("unexpected TLS state".into())),
                Err(error) => Err(error),
            };
            used += discard;
            match finished {
                Ok(false) => {}
                // Nothing that follows the peer's goodbye counts.
                Ok(true) if self.peer_closed => return Ok(input.len()),
                Ok(true) => return Ok(used),
                Err(error) => {
                    self.failed = Some(error.clone());
                    self.seal_alert();
                    return Err(error);
                }
            }
        }
    }

    /// After an error, take what rustls has to say about it to the peer. It
    /// must not see any input again, so it is asked only while it has something.
    fn seal_alert(&mut self) {
        while self.session.wants_write() {
            let UnbufferedStatus {
                state: Ok(ConnectionState::EncodeTlsData(mut message)),
                ..
            } = self.session.process_tls_records(&mut [])
            else {
                return;
            };
            if encode(&mut message, &mut self.sealed.bytes).is_err() {
                return;
            }
        }
    }

    /// Say `then` to the peer. It is sealed, not sent yet.
    fn say(&mut self, then: &Then<'_>) -> io::Result<()> {
        let mut input = mem::take(&mut self.unfinished);
        let used = self
            .digest(&mut input, &mut ReadBuf::new(&mut []), then)
            .map_err(invalid)?;
        self.keep(input, used)
    }

    /// Keep what rustls couldn't use yet.
    fn keep(&mut self, mut input: Vec<u8>, used: usize) -> io::Result<()> {
        if used == input.len() {
            return Ok(());
        }
        if input.len() - used > MAX_UNFINISHED {
            return Err(invalid(rustls::Error::General(
                "a TLS message is too long".into(),
            )));
        }
        if used > 0 {
            input.drain(..used);
        }
        if input.capacity() > 2 * input.len() {
            input.shrink_to_fit();
        }
        self.unfinished = input;
        Ok(())
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> QuietTlsStream<IO> {
    /// Accept a TLS connection on `io`.
    ///
    /// # Errors
    /// The handshake failed. An error of the protocol has the
    /// [`rustls::Error`] inside, as with `tokio_rustls`.
    pub async fn accept(config: Arc<ServerConfig>, io: IO) -> io::Result<Self> {
        let mut stream = Self {
            io,
            session: UnbufferedServerConnection::new(config).map_err(io::Error::other)?,
            unfinished: Vec::new(),
            plain: Held::default(),
            sealed: Held::default(),
            peer_closed: false,
            closing: false,
            read_interrupts: 0,
            write_interrupts: 0,
            failed: None,
            send: SendState::Idle(None),
        };
        std::future::poll_fn(|cx| stream.poll_handshake(cx)).await?;
        Ok(stream)
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut reads = READS_PER_POLL;
        while self.session.is_handshaking() {
            ready!(self.poll_send(cx, SendOp::Try))?;
            if self.peer_closed
                || ready!(self.poll_more(cx, &mut ReadBuf::new(&mut []), &mut reads))? == 0
            {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "tls handshake eof",
                )));
            }
        }

        // Only optional tickets remain. A real socket wait can be left for
        // application I/O. Treat the final send and flush as a single attempt:
        // blocked tickets must not reset a streak of interrupted flushes.
        let result = match self.poll_io(cx, SendOp::Try) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            _ => Pin::new(&mut self.io).poll_flush(cx),
        };
        match retry_interrupted(cx, &mut self.write_interrupts, result) {
            Poll::Pending if self.write_interrupts == 0 => Poll::Ready(Ok(())),
            other => other,
        }
    }

    /// Read from the transport once. Returns the number of bytes, encrypted.
    fn poll_more(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
        reads: &mut usize,
    ) -> Poll<io::Result<usize>> {
        if *reads == 0 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        *reads -= 1;
        let mut space = [const { MaybeUninit::uninit() }; READ_BYTES];
        let mut read = ReadBuf::uninit(&mut space);
        // The previous read can end just inside the next TLS record.
        // Finish a short prefix on the same stack, leaving at least half
        // the scratch for new bytes. A fragment still growing geometrically
        // keeps its spare capacity instead of being copied on every read.
        let prefix = self.unfinished.len();
        let on_stack = prefix == 0
            || (!self.session.is_handshaking()
                && prefix <= READ_BYTES / 2
                && prefix == self.unfinished.capacity());
        if on_stack {
            read.put_slice(&self.unfinished);
        }
        let before = read.filled().len();
        let result = Pin::new(&mut self.io).poll_read(cx, &mut read);
        ready!(retry_interrupted(cx, &mut self.read_interrupts, result))?;
        let count = read.filled().len() - before;
        if count == 0 {
            return Poll::Ready(Ok(0));
        }
        let handshaking = self.session.is_handshaking();
        let digested = if on_stack {
            let input = read.filled_mut();
            let mut tail = mem::take(&mut self.unfinished);
            self.digest(input, out, &Then::Wait).map(|used| {
                let rest = &input[used..];
                if tail.is_empty() {
                    return (rest.to_vec(), 0);
                }
                tail.clear();
                tail.extend_from_slice(rest);
                (tail, 0)
            })
        } else {
            let mut input = mem::take(&mut self.unfinished);
            input.extend_from_slice(read.filled());
            self.digest(&mut input, out, &Then::Wait)
                .map(|used| (input, used))
        };
        let result = digested
            .map_err(invalid)
            .and_then(|(input, used)| self.keep(input, used));
        // On success the caller drives output once at the top of its loop.
        // On failure it may never poll again, so try the alert here.
        if result.is_err() && !self.sealed.is_empty() {
            let op = if handshaking {
                SendOp::Try
            } else {
                SendOp::Read
            };
            let _ = self.poll_send(cx, op);
        }
        Poll::Ready(result.map(|()| count))
    }

    fn poll_plain(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let mut reads = READS_PER_POLL;
        loop {
            let sent = self.send_beside_reads(cx);
            let fits = self.plain.rest().len().min(buf.remaining());
            if fits > 0 {
                buf.put_slice(&self.plain.rest()[..fits]);
                self.plain.take(fits);
            }
            // A later socket poll could consume a one-shot error. Return all
            // progress first, including the tail of a previously decoded record.
            if buf.remaining() == 0 || buf.filled().len() > before || self.peer_closed {
                return Poll::Ready(Ok(()));
            }
            if let Some(error) = &self.failed {
                return Poll::Ready(Err(invalid(error.clone())));
            }
            ready!(sent)?;
            match ready!(self.poll_more(cx, buf, &mut reads)) {
                Ok(0) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed connection without sending TLS close_notify",
                    )));
                }
                Ok(_) => {}
                // Two records arrived together. The TLS error is retained
                // until all plaintext from the good record has been delivered.
                Err(_) if buf.filled().len() > before && self.failed.is_some() => {
                    return Poll::Ready(Ok(()));
                }
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }

    fn send_beside_reads(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // A read with nothing to send must leave a blocked flush alone.
        if self.sealed.is_empty() {
            return Poll::Ready(Ok(()));
        }
        match self.poll_send(cx, SendOp::Read) {
            // Yield before this read loop can retry an interrupted write.
            Poll::Pending if self.write_interrupts != 0 => Poll::Pending,
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {
                Poll::Ready(Err(error))
            }
            // Ordinary backpressure must allow full-duplex reads. Permanent
            // send failures remain available to the writer.
            _ => Poll::Ready(Ok(())),
        }
    }

    fn poll_send_for_writer(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_send(cx, SendOp::Write)
    }

    /// Make the transition for one poll, including the underlying flush or
    /// shutdown: those can use the same socket waker as a write.
    fn poll_send(&mut self, cx: &mut Context<'_>, op: SendOp) -> Poll<io::Result<()>> {
        let mut result = match &self.send {
            SendState::Idle(_) => self.poll_io(cx, op),
            SendState::Failed(kind) => {
                self.sealed = Held::default();
                return Poll::Ready(Err((*kind).into()));
            }
            SendState::Waiting(waiters) => {
                waiters.register(op, cx.waker());
                let both = Waker::from(waiters.clone());
                self.poll_io(&mut Context::from_waker(&both), op)
            }
        };
        if result.is_pending()
            && let SendState::Idle(reader) = &self.send
            && (reader.is_some() || !matches!(op, SendOp::Try))
        {
            let waiters = Arc::<Waiters>::default();
            waiters.register(op, cx.waker());
            if let Some(reader) = reader
                && !matches!(op, SendOp::Read)
            {
                // The socket saw only the writer. Replace that registration now,
                // even if this accepted write is never followed by a flush.
                // Recheck only the unsent suffix. Readiness can race this poll.
                waiters.reader.register(reader);
                let both = Waker::from(waiters.clone());
                result = self.poll_io(&mut Context::from_waker(&both), op);
            }
            self.send = SendState::Waiting(waiters);
        }
        let mut other = None;
        if let Poll::Ready(done) = &result {
            if let SendState::Waiting(waiters) = &self.send {
                // Detach both tasks from any copy of the socket waker. A
                // writer can finish without waking the reader on inbound data.
                let reader = waiters.reader.take();
                let writer = waiters.writer.take();
                if matches!(op, SendOp::Read) {
                    other = writer;
                }
                self.send = SendState::Idle(reader);
            }
            if let Err(error) = done {
                if error.kind() != io::ErrorKind::Interrupted {
                    // A permanent failure must never invite a plaintext retry.
                    self.sealed = Held::default();
                    self.send = SendState::Failed(error.kind());
                } else if !matches!(op, SendOp::Read)
                    && !self.sealed.is_empty()
                    && let SendState::Idle(reader) = &mut self.send
                {
                    // A writer can disappear before its scheduled retry.
                    // An interruption registered no socket wake for the reader.
                    other = reader.take();
                }
            }
        }
        let result = retry_interrupted(cx, &mut self.write_interrupts, result);
        if let Some(other) = other
            && (result.is_ready() || !other.will_wake(cx.waker()))
        {
            other.wake();
        }
        result
    }

    fn poll_io(&mut self, cx: &mut Context<'_>, op: SendOp) -> Poll<io::Result<()>> {
        while !self.sealed.is_empty() {
            let count = ready!(Pin::new(&mut self.io).poll_write(cx, self.sealed.rest()))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sealed.take(count);
            self.write_interrupts = 0;
        }
        match op {
            SendOp::Flush => Pin::new(&mut self.io).poll_flush(cx),
            SendOp::Shutdown => Pin::new(&mut self.io).poll_shutdown(cx),
            _ => Poll::Ready(Ok(())),
        }
    }
}

fn invalid(error: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

fn encode(
    message: &mut EncodeTlsData<'_, ServerConnectionData>,
    sealed: &mut Vec<u8>,
) -> Result<(), rustls::Error> {
    append(sealed, 0, |space| {
        message.encode(space).map_err(|error| match error {
            EncodeError::InsufficientSize(size) => Some(size.required_size),
            EncodeError::AlreadyEncoded => None,
        })
    })
}

fn seal(
    mut traffic: WriteTraffic<'_, ServerConnectionData>,
    then: &Then<'_>,
    sealed: &mut Vec<u8>,
) -> Result<(), rustls::Error> {
    let needs = |error| match error {
        EncryptError::InsufficientSize(size) => Some(size.required_size),
        EncryptError::EncryptExhausted => None,
    };
    match then {
        Then::Wait => Ok(()),
        Then::Send(data) => {
            // One record more, for a change of keys that goes ahead.
            let records = data.len().div_ceil(RECORD_BYTES) + 1;
            append(sealed, data.len() + records * RECORD_EXTRA, |space| {
                traffic.encrypt(data, space).map_err(needs)
            })
        }
        Then::Close => append(sealed, RECORD_EXTRA, |space| {
            traffic.queue_close_notify(space).map_err(needs)
        }),
    }
}

/// Let `write` fill the end of `sealed`. It says how much it wrote, or how much
/// room it needs.
fn append(
    sealed: &mut Vec<u8>,
    mut room: usize,
    mut write: impl FnMut(&mut [u8]) -> Result<usize, Option<usize>>,
) -> Result<(), rustls::Error> {
    let start = sealed.len();
    loop {
        sealed.resize(start + room, 0);
        match write(&mut sealed[start..]) {
            Ok(written) => {
                sealed.truncate(start + written);
                return Ok(());
            }
            Err(Some(needed)) if needed > room => room = needed,
            Err(_) => {
                sealed.truncate(start);
                return Err(rustls::Error::EncryptError);
            }
        }
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncRead for QuietTlsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = this.poll_plain(cx, buf);
        // Replace a cancelled read on the next poll and release completed
        // readers, including when a reply is still waiting for write space.
        match &mut this.send {
            SendState::Idle(reader) => *reader = result.is_pending().then(|| cx.waker().clone()),
            SendState::Waiting(waiters) if result.is_pending() => {
                waiters.reader.register(cx.waker())
            }
            SendState::Waiting(waiters) => drop(waiters.reader.take()),
            SendState::Failed(_) => {}
        }
        result
    }
}

impl<IO: AsyncRead + AsyncWrite + Unpin> AsyncWrite for QuietTlsStream<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        ready!(this.poll_send_for_writer(cx))?;
        if this.closing {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let data = &data[..data.len().min(WRITE_BYTES)];
        this.say(&Then::Send(data))?;
        // Sealing accepted this plaintext. Even a short send followed by an
        // error must report the count once. The next write or flush gets the
        // error; returning it here would invite a retry of the same plaintext.
        let _ = this.poll_send(cx, SendOp::Try);
        Poll::Ready(Ok(data.len()))
    }

    /// Several small pieces go out as one record.
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        pieces: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut filled = pieces.iter().filter(|piece| !piece.is_empty());
        let (Some(first), second) = (filled.next(), filled.next()) else {
            return Poll::Ready(Ok(0));
        };
        if second.is_none() || first.len() >= RECORD_BYTES {
            return self.poll_write(cx, first);
        }
        // Not before there is room: the copy would be made again.
        let this = self.get_mut();
        ready!(this.poll_send_for_writer(cx))?;
        let total: usize = pieces.iter().map(|piece| piece.len()).sum();
        let mut together = Vec::with_capacity(total.min(WRITE_BYTES));
        for piece in pieces {
            let room = WRITE_BYTES - together.len();
            together.extend_from_slice(&piece[..piece.len().min(room)]);
        }
        Pin::new(this).poll_write(cx, &together)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_send(cx, SendOp::Flush)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.closing {
            this.closing = true;
            // After an error the alert has said it already.
            if this.failed.is_none() && !matches!(this.send, SendState::Failed(_)) {
                this.say(&Then::Close)?;
            }
        }
        this.poll_send(cx, SendOp::Shutdown)
    }
}

#[cfg(test)]
#[path = "quiet_tls_tests.rs"]
mod tests;
