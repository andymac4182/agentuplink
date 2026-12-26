//! Calls between two relays in frames of our own, without HTTP.
//!
//! A trial, off unless a relay names it in `cluster.peer_transport`. It needs
//! nothing but an ordered stream of bytes whose two ends have proved who they
//! are: TLS on TCP ([`super::tcp`]), or one QUIC stream.
//!
//! ```text
//! frame:   kind and END u8 | length u24 | call u32 | payload
//! HELLO    version u16, calls u32, window u32     first frame each way
//! OPEN     a request head ([`head`])              dialling side only
//! ANSWER   an answer head                         accepting side only
//! DATA     body bytes; END: the sender is done
//! CREDIT   u32 more body bytes may be sent
//! RESET    u32 why: the sender gives up its body
//! STOP     u32 why: the sender takes no more
//! PING, PONG
//! LEAVING  no new calls; END: closing now
//! ```
//!
//! A frame of a kind that this side doesn't know is skipped, so a later
//! version can add some. Everything else that breaks the rules ends the
//! connection.
//!
//! **Calls** are numbered by the dialling side: a place (24 bits) and how
//! often it was used (8 bits). So both ends find a call in an array, and a
//! late frame of an earlier call is told from the next one's.
//!
//! **Credit** is per call. The connection has none, so a call that nobody
//! reads holds up no other. What a relay can be made to hold is its places
//! times the window, and a frame's length is checked against what its call
//! may still send before any memory is set aside for it.
//!
//! **Order.** One task owns the connection. It writes what callers queued in
//! as few writes as it can: small calls first, then those that have sent more
//! than [`QUICK_BYTES`], in turns.

use std::{
    collections::VecDeque,
    future::Future,
    io::IoSlice,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use crossbeam_queue::{ArrayQueue, SegQueue};
use futures_util::task::AtomicWaker;
use http::{Request, Response};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::mpsc,
    time::{Instant, Sleep},
};
use tokio_util::io::poll_read_buf;

use super::{
    PeerTransportError,
    pace::{Pace, SetUnsent},
};

pub(super) mod head;

const VERSION: u16 = 1;
const HEADER: usize = 8;
const END: u8 = 0x80;
/// The largest DATA frame. Never more than one body chunk.
const LARGEST_DATA: usize = 64 * 1024;
/// The largest frame of any other kind.
const LARGEST_OTHER: usize = head::MAX_HEAD;
/// A DATA payload up to this size is copied out of the read buffer. A larger
/// one is read straight into memory of its own.
const COPIED_BYTES: usize = 4 * 1024;
const READ_BYTES: usize = 32 * 1024;
/// How much a call may send before others that have sent less go first.
const QUICK_BYTES: usize = 16 * 1024;
/// The turn of one large call while there are several.
const TURN_BYTES: usize = 16 * 1024;
/// Body bytes that one call may have waiting in this process.
const QUEUED_BYTES: usize = 128 * 1024;
/// What a call may send before the peer has said how much it takes.
const FIRST_WINDOW: usize = 64 * 1024;
/// The calls that every accepting side has numbers for.
const FEWEST_CALLS: usize = 128;
const MOST_CALLS: usize = 1 << 23;
/// Bytes of answers to the peer's own frames that may wait. A peer that asks
/// and does not read is not read either.
const OWED_BYTES: usize = 64 * 1024;
/// Rounds of work before other tasks get a turn.
const ROUNDS: usize = 32;

/// Why a body ended early. The first ones are the relays' own meaning.
pub(super) const CANCELLED: u32 = 1;
/// The peer is closing and did not run the call.
pub(super) const REFUSED: u32 = 2;
/// Every place is taken. The call did not run.
pub(super) const BUSY: u32 = 3;
/// Never on the wire: the connection ended.
const LOST: u32 = u32::MAX;

mod kind {
    pub(super) const HELLO: u8 = 0;
    pub(super) const OPEN: u8 = 1;
    pub(super) const ANSWER: u8 = 2;
    pub(super) const DATA: u8 = 3;
    pub(super) const CREDIT: u8 = 4;
    pub(super) const RESET: u8 = 5;
    pub(super) const STOP: u8 = 6;
    pub(super) const PING: u8 = 7;
    pub(super) const PONG: u8 = 8;
    pub(super) const LEAVING: u8 = 9;
}

fn why(code: u32) -> PeerTransportError {
    match code {
        REFUSED => PeerTransportError::GoAway,
        BUSY => PeerTransportError::Capacity,
        LOST => PeerTransportError::H3("the relay link has ended".to_owned()),
        code => PeerTransportError::H3(format!("the peer gave the call up ({code})")),
    }
}

fn broken(what: &str) -> PeerTransportError {
    PeerTransportError::H3(format!("the peer broke the relay link's rules: {what}"))
}

/// What a call's halves ask of the task that owns the connection.
enum Out {
    Open {
        id: u32,
        call: Arc<Call>,
        head: Bytes,
        /// What the call may send so far.
        window: usize,
    },
    Answer {
        id: u32,
        head: Bytes,
    },
    Data {
        id: u32,
        bytes: Bytes,
        end: bool,
    },
    Credit {
        id: u32,
        bytes: u32,
    },
    Reset {
        id: u32,
        code: u32,
    },
    Stop {
        id: u32,
        code: u32,
    },
}

/// What arrived for a call.
enum In {
    Answer(Bytes),
    Data(Bytes),
    End,
    Reset(u32),
}

/// One call, shared by its two halves and the connection's task.
struct Call {
    /// Body bytes that this side may still send.
    credit: AtomicI64,
    /// Body bytes that wait for the connection's task.
    queued: AtomicUsize,
    /// Why the peer takes no more, or 0.
    stopped: AtomicU32,
    sender: AtomicWaker,
    arrived: SegQueue<In>,
    receiver: AtomicWaker,
}

impl Call {
    fn new(window: usize) -> Arc<Self> {
        Arc::new(Self {
            credit: AtomicI64::new(i64::try_from(window).unwrap_or(i64::MAX)),
            queued: AtomicUsize::new(0),
            stopped: AtomicU32::new(0),
            sender: AtomicWaker::new(),
            arrived: SegQueue::new(),
            receiver: AtomicWaker::new(),
        })
    }

    fn stop(&self, code: u32) {
        let _ = self
            .stopped
            .compare_exchange(0, code, Ordering::Release, Ordering::Relaxed);
        self.sender.wake();
    }

    fn deliver(&self, what: In) {
        self.arrived.push(what);
        self.receiver.wake();
    }

    /// The connection has ended under the call.
    fn lose(&self) {
        self.stop(LOST);
        self.deliver(In::Reset(LOST));
    }
}

/// What every caller of a connection shares.
struct Shared {
    out: mpsc::UnboundedSender<Out>,
    /// Numbers for new calls. Only the dialling side has any.
    free: ArrayQueue<u32>,
    /// What a new call may send at first.
    window: AtomicUsize,
    /// How much this side takes of a call before it was read.
    takes: usize,
    /// The largest piece of a body that a reader here accepts.
    largest: usize,
    /// The peer takes no new calls.
    leaving: AtomicBool,
}

/// Opens calls on a connection.
#[derive(Clone)]
pub(super) struct Opener(Arc<Shared>);

impl Opener {
    pub(super) fn open(&self, request: &Request<()>) -> Result<(Tx, Rx), PeerTransportError> {
        if self.is_leaving() {
            return Err(PeerTransportError::GoAway);
        }
        let head = head::encode_request(request)
            .map_err(|_| PeerTransportError::H3("the request head is too large".to_owned()))?;
        // Every caller has a stream permit, and there are more numbers than
        // permits.
        let id = self.0.free.pop().ok_or(PeerTransportError::Capacity)?;
        let window = self.0.window.load(Ordering::Acquire);
        let call = Call::new(window);
        let opened = Out::Open {
            id,
            call: call.clone(),
            head,
            window,
        };
        if self.0.out.send(opened).is_err() {
            return Err(why(LOST));
        }
        Ok(halves(id, call, &self.0))
    }

    /// Whether the peer has said that it takes no more calls, or is gone.
    pub(super) fn is_leaving(&self) -> bool {
        self.0.leaving.load(Ordering::Acquire) || self.0.out.is_closed()
    }
}

fn halves(id: u32, call: Arc<Call>, shared: &Arc<Shared>) -> (Tx, Rx) {
    (
        Tx {
            id,
            call: call.clone(),
            shared: shared.clone(),
            ended: false,
        },
        Rx {
            id,
            call,
            shared: shared.clone(),
            read: 0,
            rest: Bytes::new(),
            ended: false,
        },
    )
}

/// The half of a call that sends. Dropped before its end, it tells the peer
/// that the body is not whole.
pub(super) struct Tx {
    id: u32,
    call: Arc<Call>,
    shared: Arc<Shared>,
    ended: bool,
}

impl Tx {
    fn tell(&self, what: Out) -> Result<(), PeerTransportError> {
        self.shared.out.send(what).map_err(|_| why(LOST))
    }

    pub(super) fn answer(&mut self, answer: &Response<()>) -> Result<(), PeerTransportError> {
        self.check()?;
        let head = head::encode_answer(answer)
            .map_err(|_| PeerTransportError::H3("the answer head is too large".to_owned()))?;
        self.tell(Out::Answer { id: self.id, head })
    }

    fn check(&self) -> Result<(), PeerTransportError> {
        match self.call.stopped.load(Ordering::Acquire) {
            0 if self.ended => Err(PeerTransportError::H3("the body has ended".to_owned())),
            0 => Ok(()),
            code => Err(why(code)),
        }
    }

    /// How much may go now. The other task only ever adds to it.
    fn poll_room(&self, context: &mut Context<'_>) -> Poll<Result<usize, PeerTransportError>> {
        let room = || {
            self.check()?;
            let queued = self.call.queued.load(Ordering::Acquire);
            let credit = self.call.credit.load(Ordering::Acquire);
            Ok(usize::try_from(credit)
                .unwrap_or(0)
                .min(QUEUED_BYTES.saturating_sub(queued)))
        };
        match room() {
            Ok(0) => {}
            ready => return Poll::Ready(ready),
        }
        self.call.sender.register(context.waker());
        match room() {
            Ok(0) => Poll::Pending,
            ready => Poll::Ready(ready),
        }
    }

    pub(super) async fn send(&mut self, mut chunk: Bytes) -> Result<(), PeerTransportError> {
        while !chunk.is_empty() {
            let room = std::future::poll_fn(|context| self.poll_room(context)).await?;
            let part = chunk.split_to(room.min(chunk.len()));
            let length = part.len();
            self.call
                .credit
                .fetch_sub(i64::try_from(length).unwrap_or(i64::MAX), Ordering::AcqRel);
            self.call.queued.fetch_add(length, Ordering::AcqRel);
            self.tell(Out::Data {
                id: self.id,
                bytes: part,
                end: false,
            })?;
        }
        Ok(())
    }

    pub(super) fn finish(&mut self) -> Result<(), PeerTransportError> {
        self.check()?;
        self.ended = true;
        self.tell(Out::Data {
            id: self.id,
            bytes: Bytes::new(),
            end: true,
        })
    }

    pub(super) fn reset(&mut self, code: u32) {
        if !self.ended {
            self.ended = true;
            let _ = self.tell(Out::Reset { id: self.id, code });
        }
    }

    /// Ready once the peer takes no more, for whatever reason.
    pub(super) fn poll_stopped(&self, context: &mut Context<'_>) -> Poll<()> {
        self.call.sender.register(context.waker());
        if self.call.stopped.load(Ordering::Acquire) == 0 {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }
}

impl Drop for Tx {
    fn drop(&mut self) {
        self.reset(CANCELLED);
    }
}

/// The half of a call that receives. Dropped before the end, it tells the
/// peer to stop sending.
pub(super) struct Rx {
    id: u32,
    call: Arc<Call>,
    shared: Arc<Shared>,
    /// Bytes read since the last credit for the peer.
    read: usize,
    /// What is left of a frame that is larger than a reader here accepts.
    rest: Bytes,
    ended: bool,
}

impl Rx {
    async fn next(&mut self) -> In {
        std::future::poll_fn(|context| {
            if let Some(what) = self.call.arrived.pop() {
                return Poll::Ready(what);
            }
            self.call.receiver.register(context.waker());
            self.call.arrived.pop().map_or(Poll::Pending, Poll::Ready)
        })
        .await
    }

    pub(super) async fn answer(&mut self) -> Result<Response<()>, PeerTransportError> {
        if self.ended {
            return Err(why(CANCELLED));
        }
        match self.next().await {
            In::Answer(head) => {
                head::decode_answer(&head).map_err(|_| broken("an answer head that cannot be read"))
            }
            In::Reset(code) => {
                self.ended = true;
                Err(why(code))
            }
            In::Data(_) | In::End => {
                self.stop(CANCELLED);
                Err(broken("a body without an answer"))
            }
        }
    }

    pub(super) async fn receive(&mut self) -> Result<Option<Bytes>, PeerTransportError> {
        let largest = self.shared.largest;
        if !self.rest.is_empty() {
            return Ok(Some(self.rest.split_to(self.rest.len().min(largest))));
        }
        if self.ended {
            return Ok(None);
        }
        match self.next().await {
            In::Data(mut bytes) => {
                self.read += bytes.len();
                // Give credit back in halves of the window, so that a steady
                // reader sends little and never lets the sender run dry.
                if self.read >= self.shared.takes / 2 {
                    let credit = u32::try_from(self.read).unwrap_or(u32::MAX);
                    self.read = 0;
                    let _ = self.shared.out.send(Out::Credit {
                        id: self.id,
                        bytes: credit,
                    });
                }
                if bytes.len() > largest {
                    self.rest = bytes.split_off(largest);
                }
                Ok(Some(bytes))
            }
            In::End => {
                self.ended = true;
                Ok(None)
            }
            In::Reset(code) => {
                self.ended = true;
                Err(why(code))
            }
            In::Answer(_) => {
                self.stop(CANCELLED);
                Err(broken("a second answer"))
            }
        }
    }

    pub(super) fn stop(&mut self, code: u32) {
        if !self.ended {
            self.ended = true;
            let _ = self.shared.out.send(Out::Stop { id: self.id, code });
        }
    }
}

impl Drop for Rx {
    fn drop(&mut self) {
        // What already arrived says that the peer has ended: no need to ask.
        while let Some(what) = self.call.arrived.pop() {
            if matches!(what, In::End | In::Reset(_)) {
                self.ended = true;
            }
        }
        self.stop(CANCELLED);
    }
}

/// A large call's body, waiting for its turn.
#[derive(Default)]
struct Waiting {
    parts: VecDeque<Bytes>,
    end: bool,
}

/// What the connection's task knows of a call.
struct Place {
    id: u32,
    call: Arc<Call>,
    /// What the peer may still send.
    granted: usize,
    sent: usize,
    /// The body that waits, once the call counts as large.
    waiting: Option<Waiting>,
    sending: bool,
    receiving: bool,
    answered: bool,
}

/// How many places there are for so many calls at once. More, because a number
/// is free again only when both ends are done with its call.
const fn numbers(calls: usize) -> usize {
    let calls = if calls < FEWEST_CALLS {
        FEWEST_CALLS
    } else if calls > MOST_CALLS {
        MOST_CALLS
    } else {
        calls
    };
    2 * calls
}

fn add_numbers(free: &ArrayQueue<u32>, more: std::ops::Range<usize>) {
    for id in more {
        let _ = free.push(u32::try_from(id).unwrap_or(0));
    }
}

const fn place_of(id: u32) -> usize {
    (id & 0x00ff_ffff) as usize
}

/// The same place, for its next call.
const fn next_use(id: u32) -> u32 {
    id.wrapping_add(1 << 24)
}

/// What waits to be written: headers and small payloads together, large
/// payloads as they are.
#[derive(Default)]
struct Outgoing {
    ready: VecDeque<Bytes>,
    last: BytesMut,
    bytes: usize,
}

impl Outgoing {
    fn frame(&mut self, kind: u8, id: u32, payload: &[u8]) {
        self.header(kind, id, payload.len());
        self.last.put_slice(payload);
        self.bytes += payload.len();
    }

    fn header(&mut self, kind: u8, id: u32, length: usize) {
        let length = u32::try_from(length).unwrap_or(0) & 0x00ff_ffff;
        self.last.reserve(HEADER);
        self.last.put_u32(u32::from(kind) << 24 | length);
        self.last.put_u32(id);
        self.bytes += HEADER;
    }

    fn data(&mut self, id: u32, payload: Bytes, end: bool) {
        let kind = if end { kind::DATA | END } else { kind::DATA };
        if payload.len() <= COPIED_BYTES {
            return self.frame(kind, id, &payload);
        }
        self.header(kind, id, payload.len());
        self.bytes += payload.len();
        self.ready.push_back(self.last.split().freeze());
        self.ready.push_back(payload);
    }

    fn poll_write<T: AsyncWrite + Unpin>(
        &mut self,
        io: &mut T,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        const PARTS: usize = 32;
        while self.bytes > 0 {
            let mut parts = [IoSlice::new(&[]); PARTS];
            let mut count = 0;
            let all = self.ready.iter().map(|part| &part[..]);
            for (place, part) in parts.iter_mut().zip(all.chain([&self.last[..]])) {
                *place = IoSlice::new(part);
                count += 1;
            }
            let mut written = match Pin::new(&mut *io).poll_write_vectored(context, &parts[..count])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(written)) => written,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            };
            self.bytes -= written;
            while let Some(part) = self.ready.front_mut() {
                if written < part.len() {
                    part.advance(written);
                    written = 0;
                    break;
                }
                written -= part.len();
                self.ready.pop_front();
            }
            self.last.advance(written);
        }
        Poll::Ready(Ok(()))
    }
}

/// A large DATA payload on its way into memory of its own.
struct Reading {
    id: u32,
    end: bool,
    length: usize,
    bytes: BytesMut,
}

/// A call that the peer opened.
pub(super) struct Arrived {
    pub(super) request: Request<()>,
    pub(super) tx: Tx,
    pub(super) rx: Rx,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Dialled,
    Accepted,
}

/// How far a planned end has come.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Leaving {
    No,
    /// This side takes no new calls and has said so.
    Said,
    /// Both have, so no call can be on its way.
    Agreed,
    /// Everything was written; the connection is being closed.
    Closing,
}

/// Limits of one connection.
#[derive(Clone, Copy)]
pub(super) struct Bounds {
    pub(super) calls: usize,
    /// Body bytes of one call that this side takes before they were read.
    pub(super) window: usize,
    /// The largest piece of a body that a reader accepts.
    pub(super) largest: usize,
    /// After how long without a word to ask for a sign of life.
    pub(super) interval: Duration,
    /// After how long without one the peer is gone.
    pub(super) liveness: Duration,
}

/// The task that owns one connection. Polling it moves everything.
pub(super) struct Connection<T> {
    io: T,
    role: Role,
    shared: Arc<Shared>,
    wanted: mpsc::UnboundedReceiver<Out>,
    batch: Vec<Out>,
    places: Vec<Option<Place>>,
    active: usize,
    /// Large calls that have something to send, in turn.
    turns: VecDeque<u32>,
    outgoing: Outgoing,
    flushed: bool,
    /// Written since the last flush.
    written: usize,
    pace: Pace,
    /// Of what waits, how much answers the peer's own frames.
    owed: usize,
    unread: BytesMut,
    reading: Option<Reading>,
    arrived: VecDeque<Arrived>,
    greeted: bool,
    leaving: Leaving,
    bounds: Bounds,
    heard: Instant,
    asked: bool,
    alarm: Pin<Box<Sleep>>,
}

impl<T: AsyncRead + AsyncWrite + Unpin> Connection<T> {
    fn new(io: T, role: Role, bounds: Bounds) -> Self {
        let (out, wanted) = mpsc::unbounded_channel();
        let free = ArrayQueue::new(match role {
            Role::Dialled => numbers(bounds.calls),
            Role::Accepted => 1,
        });
        if role == Role::Dialled {
            add_numbers(&free, 0..numbers(FEWEST_CALLS));
        }
        let mut outgoing = Outgoing::default();
        let mut hello = BytesMut::with_capacity(10);
        hello.put_u16(VERSION);
        hello.put_u32(u32::try_from(bounds.calls).unwrap_or(u32::MAX));
        hello.put_u32(u32::try_from(bounds.window).unwrap_or(u32::MAX));
        outgoing.frame(kind::HELLO, 0, &hello);
        let now = Instant::now();
        Self {
            io,
            role,
            shared: Arc::new(Shared {
                out,
                free,
                window: AtomicUsize::new(FIRST_WINDOW),
                takes: bounds.window,
                largest: bounds.largest,
                leaving: AtomicBool::new(false),
            }),
            wanted,
            batch: Vec::with_capacity(64),
            places: Vec::new(),
            active: 0,
            turns: VecDeque::new(),
            outgoing,
            flushed: true,
            written: 0,
            pace: Pace::new(None),
            owed: 0,
            unread: BytesMut::with_capacity(READ_BYTES),
            reading: None,
            arrived: VecDeque::new(),
            greeted: false,
            leaving: Leaving::No,
            bounds,
            heard: now,
            asked: false,
            alarm: Box::pin(tokio::time::sleep_until(now + bounds.interval)),
        }
    }

    /// The side that dialled, which opens all calls.
    pub(super) fn dialled(io: T, bounds: Bounds) -> (Opener, Self) {
        let this = Self::new(io, Role::Dialled, bounds);
        (Opener(this.shared.clone()), this)
    }

    pub(super) fn accepted(io: T, bounds: Bounds) -> Self {
        Self::new(io, Role::Accepted, bounds)
    }

    /// What bounds the kernel's queue. Without it the queue stays as it is.
    pub(super) fn sets_unsent(&mut self, set: Option<SetUnsent>) {
        self.pace = Pace::new(set);
    }

    /// Whether the peer has said what it takes.
    pub(super) const fn has_heard(&self) -> bool {
        self.greeted
    }

    /// Take no new calls, and end once the open ones have.
    pub(super) fn leave(&mut self) {
        if self.leaving == Leaving::No {
            self.leaving = Leaving::Said;
            self.outgoing.frame(kind::LEAVING, 0, &[]);
        }
    }

    /// Say that the end is deliberate, and write what waits.
    pub(super) async fn close(mut self) {
        self.outgoing.frame(kind::LEAVING | END, 0, &[]);
        let _ = std::future::poll_fn(|context| {
            std::task::ready!(self.outgoing.poll_write(&mut self.io, context))?;
            std::task::ready!(Pin::new(&mut self.io).poll_flush(context))?;
            Pin::new(&mut self.io).poll_shutdown(context)
        })
        .await;
    }

    /// The next call that the peer opened, or how the connection ended.
    pub(super) async fn accept(&mut self) -> Option<Result<Arrived, PeerTransportError>> {
        std::future::poll_fn(|context| self.poll_accept(context)).await
    }

    pub(super) fn poll_accept(
        &mut self,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Arrived, PeerTransportError>>> {
        for _ in 0..ROUNDS {
            if let Some(arrived) = self.arrived.pop_front() {
                return Poll::Ready(Some(Ok(arrived)));
            }
            let moved = match self.round(context) {
                Ok(Round::Moved) => true,
                Ok(Round::Waits) => false,
                Ok(Round::Ended) => return Poll::Ready(None),
                Err(error) => return Poll::Ready(Some(Err(error))),
            };
            if !moved && self.arrived.is_empty() {
                return Poll::Pending;
            }
        }
        context.waker().wake_by_ref();
        Poll::Pending
    }

    /// Take what callers want, write, read. All that can be done now.
    fn round(&mut self, context: &mut Context<'_>) -> Result<Round, PeerTransportError> {
        let mut moved = false;
        if self.leaving == Leaving::Closing {
            return match Pin::new(&mut self.io).poll_shutdown(context) {
                Poll::Ready(_) => Ok(Round::Ended),
                Poll::Pending => Ok(Round::Waits),
            };
        }
        let mut batch = std::mem::take(&mut self.batch);
        if self
            .wanted
            .poll_recv_many(context, &mut batch, 256)
            .is_ready()
        {
            moved = true;
            for wanted in batch.drain(..) {
                self.wanted(wanted);
            }
        }
        self.batch = batch;

        // Large calls add to a write only when nothing of the last one is
        // left, here or in TLS.
        if self.flushed {
            self.take_turns();
        }
        if self.outgoing.bytes > 0 {
            if self.flushed {
                self.pace.begin();
            }
            let before = self.outgoing.bytes;
            let wrote = self.outgoing.poll_write(&mut self.io, context);
            self.written += before - self.outgoing.bytes;
            self.flushed = false;
            match wrote {
                Poll::Ready(Ok(())) => self.owed = 0,
                Poll::Ready(Err(error)) => return Err(ended(&error)),
                Poll::Pending => self.pace.waited = true,
            }
        }
        if !self.flushed && self.outgoing.bytes == 0 {
            match Pin::new(&mut self.io).poll_flush(context) {
                Poll::Ready(Ok(())) => {
                    self.flushed = true;
                    self.pace.wrote(std::mem::take(&mut self.written));
                    moved = moved || !self.turns.is_empty();
                }
                Poll::Ready(Err(error)) => return Err(ended(&error)),
                Poll::Pending => self.pace.waited = true,
            }
        }

        let read = if self.owed > OWED_BYTES {
            Poll::Pending
        } else {
            self.poll_read(context)
        };
        match read {
            Poll::Ready(Ok(true)) => {
                self.heard = Instant::now();
                self.asked = false;
                moved = true;
            }
            Poll::Ready(Ok(false)) => return Ok(Round::Ended),
            Poll::Ready(Err(error)) => return Err(error),
            Poll::Pending => {}
        }
        if self.leaving == Leaving::Agreed
            && self.role == Role::Accepted
            && self.active == 0
            && self.arrived.is_empty()
            && self.outgoing.bytes == 0
            && self.flushed
        {
            self.leaving = Leaving::Closing;
            return Ok(Round::Moved);
        }
        while self.alarm.as_mut().poll(context).is_ready() {
            let quiet = self.heard.elapsed();
            if quiet >= self.bounds.liveness {
                return Err(PeerTransportError::Timeout);
            }
            if quiet >= self.bounds.interval && !self.asked {
                self.asked = true;
                self.outgoing.frame(kind::PING, 0, &[]);
                moved = true;
            }
            let next = self.heard
                + if self.asked {
                    self.bounds.liveness
                } else {
                    self.bounds.interval
                };
            self.alarm
                .as_mut()
                .reset(next.max(Instant::now() + Duration::from_millis(1)));
        }
        Ok(if moved { Round::Moved } else { Round::Waits })
    }

    fn place(&mut self, id: u32) -> Option<&mut Place> {
        self.places
            .get_mut(place_of(id))
            .and_then(Option::as_mut)
            .filter(|place| place.id == id)
    }

    /// Give the place of a call back once neither end sends any more.
    fn settle(&mut self, id: u32) {
        let done = self
            .place(id)
            .is_some_and(|place| !place.sending && !place.receiving);
        if done {
            self.places[place_of(id)] = None;
            self.active -= 1;
            if self.role == Role::Dialled {
                let _ = self.shared.free.push(next_use(id));
            }
        }
    }

    fn put(&mut self, place: Place) {
        let index = place_of(place.id);
        if self.places.len() <= index {
            self.places.resize_with(index + 1, || None);
        }
        self.places[index] = Some(place);
        self.active += 1;
    }

    fn wanted(&mut self, wanted: Out) {
        match wanted {
            Out::Open {
                id,
                call,
                head,
                window,
            } => {
                if self.leaving != Leaving::No || self.shared.leaving.load(Ordering::Acquire) {
                    call.stop(REFUSED);
                    call.deliver(In::Reset(REFUSED));
                    let _ = self.shared.free.push(next_use(id));
                    return;
                }
                // The peer's window may have become known since the call was
                // made.
                let more = self.shared.window.load(Ordering::Acquire) - window;
                if more > 0 {
                    call.credit
                        .fetch_add(i64::try_from(more).unwrap_or(0), Ordering::AcqRel);
                    call.sender.wake();
                }
                self.outgoing.frame(kind::OPEN, id, &head);
                self.put(Place {
                    id,
                    call,
                    granted: self.bounds.window,
                    sent: 0,
                    waiting: None,
                    sending: true,
                    receiving: true,
                    answered: false,
                });
            }
            Out::Answer { id, head } => {
                if self.place(id).is_some_and(|place| place.sending) {
                    self.outgoing.frame(kind::ANSWER, id, &head);
                }
            }
            Out::Data { id, bytes, end } => self.send(id, bytes, end),
            Out::Credit { id, bytes } => {
                if let Some(place) = self.place(id).filter(|place| place.receiving) {
                    place.granted += bytes as usize;
                    self.outgoing.frame(kind::CREDIT, id, &bytes.to_be_bytes());
                }
            }
            Out::Reset { id, code } => {
                let Some(place) = self.place(id).filter(|place| place.sending) else {
                    return;
                };
                place.sending = false;
                place.waiting = None;
                self.outgoing.frame(kind::RESET, id, &code.to_be_bytes());
                self.settle(id);
            }
            Out::Stop { id, code } => {
                let Some(place) = self.place(id).filter(|place| place.receiving) else {
                    return;
                };
                place.receiving = false;
                self.outgoing.frame(kind::STOP, id, &code.to_be_bytes());
                self.settle(id);
            }
        }
    }

    /// Put a piece of a body where its call's size says it belongs.
    fn send(&mut self, id: u32, bytes: Bytes, end: bool) {
        let Some(place) = self.place(id).filter(|place| place.sending) else {
            return;
        };
        place.sent = place.sent.saturating_add(bytes.len());
        if place.sent <= QUICK_BYTES || (bytes.is_empty() && place.waiting.is_none()) {
            place.call.queued.fetch_sub(bytes.len(), Ordering::AcqRel);
            place.sending = !end;
            self.outgoing.data(id, bytes, end);
            if end {
                self.settle(id);
            }
            return;
        }
        let waiting = place.waiting.get_or_insert_with(Waiting::default);
        let first = waiting.parts.is_empty() && !waiting.end;
        if !bytes.is_empty() {
            waiting.parts.push_back(bytes);
        }
        waiting.end |= end;
        if first {
            self.turns.push_back(id);
        }
    }

    /// Fill the next write with the bodies of large calls.
    fn take_turns(&mut self) {
        let write_bytes = self.pace.write_bytes();
        let turn_bytes = TURN_BYTES.min(write_bytes);
        while self.outgoing.bytes < write_bytes {
            let Some(id) = self.turns.pop_front() else {
                return;
            };
            let alone = self.turns.is_empty();
            let Some(place) = self.place(id) else {
                continue;
            };
            let Some(waiting) = &mut place.waiting else {
                continue;
            };
            let mut part = waiting.parts.pop_front().unwrap_or_default();
            let most = if alone { write_bytes } else { turn_bytes };
            if part.len() > most {
                let rest = part.split_off(most);
                waiting.parts.push_front(rest);
            }
            let more = !waiting.parts.is_empty();
            let end = waiting.end && !more;
            if !more {
                place.waiting = None;
            }
            place.sending = !end;
            let before = place.call.queued.fetch_sub(part.len(), Ordering::AcqRel);
            // Wake the sender when half of its queue is free, not for each
            // piece.
            if before > QUEUED_BYTES / 2 && before - part.len() <= QUEUED_BYTES / 2 {
                place.call.sender.wake();
            }
            self.outgoing.data(id, part, end);
            if more {
                self.turns.push_back(id);
            }
            if end {
                self.settle(id);
            }
        }
    }

    /// Read once and act on it. `false` when the peer has closed in order.
    fn poll_read(&mut self, context: &mut Context<'_>) -> Poll<Result<bool, PeerTransportError>> {
        let io = Pin::new(&mut self.io);
        let read = if let Some(reading) = &mut self.reading {
            let missing = reading.length - reading.bytes.len();
            poll_read_buf(io, context, &mut (&mut reading.bytes).limit(missing))
        } else {
            self.unread.reserve(READ_BYTES / 2);
            poll_read_buf(io, context, &mut self.unread)
        };
        match std::task::ready!(read) {
            Ok(0) => {
                let expected = self.leaving != Leaving::No
                    || self.shared.leaving.load(Ordering::Acquire)
                    || self.active == 0;
                if expected {
                    return Poll::Ready(Ok(false));
                }
                Poll::Ready(Err(PeerTransportError::Quic(
                    "the peer closed a link with open calls".to_owned(),
                )))
            }
            Ok(_) => Poll::Ready(self.arrivals().map(|()| true)),
            Err(error) => Poll::Ready(Err(ended(&error))),
        }
    }

    fn arrivals(&mut self) -> Result<(), PeerTransportError> {
        if let Some(reading) = self
            .reading
            .take_if(|reading| reading.bytes.len() == reading.length)
        {
            self.data(reading.id, reading.bytes.freeze(), reading.end);
        }
        while self.reading.is_none() && self.unread.len() >= HEADER {
            let first = u32::from_be_bytes([
                self.unread[0],
                self.unread[1],
                self.unread[2],
                self.unread[3],
            ]);
            let id = u32::from_be_bytes([
                self.unread[4],
                self.unread[5],
                self.unread[6],
                self.unread[7],
            ]);
            let end = (first >> 24) as u8 & END != 0;
            let kind = (first >> 24) as u8 & !END;
            let length = (first & 0x00ff_ffff) as usize;
            if !self.greeted && kind != kind::HELLO {
                return Err(broken("no greeting"));
            }
            if kind == kind::DATA {
                if length > LARGEST_DATA {
                    return Err(broken("a frame that is too large"));
                }
                let there = self.unread.len() - HEADER;
                if there < length && length <= COPIED_BYTES {
                    return Ok(());
                }
                // Before memory is set aside for it.
                self.charge(id, length)?;
                self.unread.advance(HEADER);
                if there >= length {
                    let bytes = Bytes::copy_from_slice(&self.unread[..length]);
                    self.unread.advance(length);
                    self.data(id, bytes, end);
                } else {
                    let mut bytes = BytesMut::with_capacity(length);
                    bytes.put_slice(&self.unread[..]);
                    self.unread.clear();
                    self.reading = Some(Reading {
                        id,
                        end,
                        length,
                        bytes,
                    });
                }
                continue;
            }
            if length > LARGEST_OTHER {
                return Err(broken("a frame that is too large"));
            }
            if self.unread.len() < HEADER + length {
                self.unread.reserve(HEADER + length - self.unread.len());
                return Ok(());
            }
            self.unread.advance(HEADER);
            let payload = self.unread.split_to(length);
            self.other(kind, id, end, &payload)?;
        }
        Ok(())
    }

    /// Take `length` body bytes off what the call's sender may still send.
    fn charge(&mut self, id: u32, length: usize) -> Result<(), PeerTransportError> {
        // A call that has ended here: its bytes are read and dropped.
        let Some(place) = self.place(id).filter(|place| place.receiving) else {
            return Ok(());
        };
        place.granted = place
            .granted
            .checked_sub(length)
            .ok_or_else(|| broken("more than a call may send"))?;
        Ok(())
    }

    fn data(&mut self, id: u32, bytes: Bytes, end: bool) {
        let Some(place) = self.place(id).filter(|place| place.receiving) else {
            return;
        };
        if !bytes.is_empty() {
            place.call.arrived.push(In::Data(bytes));
        }
        if end {
            place.receiving = false;
            place.call.arrived.push(In::End);
        }
        place.call.receiver.wake();
        if end {
            self.settle(id);
        }
    }

    fn other(
        &mut self,
        kind: u8,
        id: u32,
        end: bool,
        mut payload: &[u8],
    ) -> Result<(), PeerTransportError> {
        let mut number = || payload.try_get_u32().map_err(|_| broken("a short frame"));
        match kind {
            kind::HELLO => {
                if self.greeted {
                    return Err(broken("two greetings"));
                }
                self.greeted = true;
                // Later versions are told apart by the name that TLS agrees
                // on, so this number is only for them.
                let _version = payload.try_get_u16().map_err(|_| broken("a short frame"))?;
                let calls = payload.try_get_u32().map_err(|_| broken("a short frame"))? as usize;
                if self.role == Role::Dialled {
                    let all = numbers(calls.min(self.bounds.calls));
                    add_numbers(&self.shared.free, numbers(FEWEST_CALLS)..all);
                }
                let window = payload.try_get_u32().map_err(|_| broken("a short frame"))? as usize;
                if window < FIRST_WINDOW {
                    return Err(broken("a window that is too small"));
                }
                self.shared.window.store(window, Ordering::Release);
                // Calls made before this was known began with less.
                let more = i64::try_from(window - FIRST_WINDOW).unwrap_or(0);
                for place in self.places.iter().flatten() {
                    place.call.credit.fetch_add(more, Ordering::AcqRel);
                    place.call.sender.wake();
                }
            }
            kind::OPEN => self.opened(id, payload)?,
            kind::ANSWER => {
                if self.role == Role::Accepted {
                    return Err(broken("an answer from the side that asks"));
                }
                let head = Bytes::copy_from_slice(payload);
                if let Some(place) = self.place(id).filter(|place| place.receiving) {
                    if std::mem::replace(&mut place.answered, true) {
                        return Err(broken("two answers"));
                    }
                    place.call.deliver(In::Answer(head));
                }
            }
            kind::CREDIT => {
                let bytes = i64::from(number()?);
                if let Some(place) = self.place(id) {
                    let before = place.call.credit.fetch_add(bytes, Ordering::AcqRel);
                    if before.saturating_add(bytes) > i64::from(u32::MAX) {
                        return Err(broken("more credit than there can be"));
                    }
                    place.call.sender.wake();
                }
            }
            kind::RESET => {
                let code = number()?;
                if let Some(place) = self.place(id).filter(|place| place.receiving) {
                    place.receiving = false;
                    place.call.deliver(In::Reset(code));
                    self.settle(id);
                }
            }
            kind::STOP => {
                let code = number()?;
                if let Some(place) = self.place(id).filter(|place| place.sending) {
                    // The sender hears of it; nothing more goes out.
                    place.call.stop(code);
                    place.sending = false;
                    place.waiting = None;
                    self.settle(id);
                }
            }
            kind::PING => {
                self.outgoing.frame(kind::PONG, 0, &[]);
                self.owed += HEADER;
            }
            kind::LEAVING => {
                self.shared.leaving.store(true, Ordering::Release);
                match self.leaving {
                    Leaving::Said => self.leaving = Leaving::Agreed,
                    Leaving::No if !end => {
                        // Every call that this side opened went out before
                        // this frame does.
                        self.outgoing.frame(kind::LEAVING, 0, &[]);
                        self.leaving = Leaving::Agreed;
                    }
                    _ => {}
                }
            }
            // PONG has done its work by arriving. Unknown kinds are a later
            // version's.
            _ => {}
        }
        Ok(())
    }

    fn opened(&mut self, id: u32, head: &[u8]) -> Result<(), PeerTransportError> {
        if self.role == Role::Dialled {
            return Err(broken("a call from the side that answers"));
        }
        if place_of(id) >= numbers(self.bounds.calls) {
            return Err(broken("a call number out of range"));
        }
        let request =
            head::decode_request(head).map_err(|_| broken("a request head that cannot be read"))?;
        if self.leaving != Leaving::No {
            self.outgoing.frame(kind::RESET, id, &REFUSED.to_be_bytes());
            self.outgoing.frame(kind::STOP, id, &REFUSED.to_be_bytes());
            self.owed += 2 * (HEADER + 4);
            return Ok(());
        }
        // The dialling side is done with the earlier call of this place, or it
        // would not have used it again.
        if let Some(earlier) = self.places.get_mut(place_of(id)).and_then(Option::take) {
            if earlier.id == id {
                return Err(broken("a call opened twice"));
            }
            self.active -= 1;
            earlier.call.stop(CANCELLED);
            earlier.call.deliver(In::Reset(CANCELLED));
        }
        let call = Call::new(self.shared.window.load(Ordering::Acquire));
        let (tx, rx) = halves(id, call.clone(), &self.shared);
        self.put(Place {
            id,
            call,
            granted: self.bounds.window,
            sent: 0,
            waiting: None,
            sending: true,
            receiving: true,
            answered: false,
        });
        self.arrived.push_back(Arrived { request, tx, rx });
        Ok(())
    }
}

enum Round {
    Moved,
    Waits,
    Ended,
}

fn ended(error: &std::io::Error) -> PeerTransportError {
    PeerTransportError::Quic(error.to_string())
}

impl<T> Drop for Connection<T> {
    fn drop(&mut self) {
        self.wanted.close();
        for place in self.places.iter().flatten() {
            place.call.lose();
        }
        // Calls that were opened and never seen by this task.
        while let Ok(wanted) = self.wanted.try_recv() {
            if let Out::Open { call, .. } = wanted {
                call.lose();
            }
        }
    }
}

#[cfg(test)]
mod tests;
