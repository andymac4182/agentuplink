//! One connection that many callers share.
//!
//! Commands that wait for it go out together.  Over TLS, Redis takes one TLS
//! record from a connection in each turn of its loop, and with `appendfsync
//! always` a turn ends with a sync of the disk, so a command in a record of
//! its own costs its connection a whole sync.  The first commands go at once,
//! and those that come while [`SharedConfig::batches`] batches are unanswered
//! go in one record after them.  A quiet connection waits for nothing.
//!
//! One task owns the socket, the queue and every deadline.  It alone decides
//! that a command leaves, in the step that puts its bytes in front of the
//! socket, and it alone tells a caller that time is up, so "never sent" and
//! "may have run" are facts and not guesses.  It reads at all times: while it
//! writes, or a peer that waits for us to read could stop both sides, and
//! while nothing is owed, so a connection that Redis closed is not used for
//! one command more.
//!
//! The connection ends when Redis has owed an answer and completed none for
//! [`SharedConfig::silence`], whether or not a caller still waits.  Part of
//! an answer does not count, or one that never ends could hold it for ever.

use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{
        Notify, Semaphore,
        mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
    },
    time::{Instant, Sleep, sleep_until, timeout_at},
};

use crate::{
    error::{Error, Kind, Sent, Stage, Violation},
    reply::{ReplyLimits, Scan, Scanner, Value, Values},
    request::{Parcel, Place, Reply, Request},
};

/// How a [`Shared`] connection groups and bounds its work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedConfig {
    /// Batches on their way at once.  With a second one Redis has work while
    /// the answer to the first travels.
    pub batches: usize,
    /// Most commands in a batch of more than one request.
    pub batch_commands: usize,
    /// Most bytes in a batch of more than one request: one TLS record, which
    /// is also what Redis reads at a time.
    pub batch_bytes: usize,
    /// Commands that wait here.  More of them wait to get in, each under its
    /// own deadline.
    pub queue_commands: usize,
    /// Bytes of the commands that wait here, and the largest request.
    pub queue_bytes: usize,
    /// How long Redis may owe an answer without completing one.
    pub silence: Duration,
    /// So long before that nobody new should use the connection, see
    /// [`Shared::is_lost`].
    pub handover: Duration,
    pub reply: ReplyLimits,
}

impl Default for SharedConfig {
    fn default() -> Self {
        Self {
            batches: 2,
            batch_commands: 64,
            batch_bytes: 16 * 1024,
            queue_commands: 256,
            queue_bytes: 4 * 1024 * 1024,
            silence: Duration::from_secs(2),
            handover: Duration::from_millis(50),
            reply: ReplyLimits::default(),
        }
    }
}

/// A script and its SHA-1 in hexadecimal, as Redis names it.
#[derive(Clone, Copy, Debug)]
pub struct Script<'a> {
    pub source: &'a str,
    pub hash: &'a str,
}

/// One verified connection, shared by all clones of this handle.
///
/// Dropping the last one ends the connection after the answers it still owes.
#[derive(Clone)]
pub struct Shared {
    mailbox: UnboundedSender<Box<Parcel>>,
    room: Arc<Room>,
    config: SharedConfig,
}

impl Shared {
    /// Share `stream`, on which a server that was already verified waits for
    /// commands.  Must be called inside a Tokio runtime.
    pub(crate) fn start<S>(stream: S, config: SharedConfig) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let config = SharedConfig {
            batches: config.batches.max(1),
            batch_commands: config.batch_commands.max(1),
            queue_commands: config.queue_commands.clamp(1, Room::COMMANDS),
            queue_bytes: config.queue_bytes.clamp(1, Room::BYTES),
            ..config
        };
        let (mailbox, incoming) = unbounded_channel();
        let room = Arc::new(Room::new(config));
        tokio::spawn(Driver::new(stream, incoming, Arc::clone(&room), config));
        Self {
            mailbox,
            room,
            config,
        }
    }

    /// Send `request` once and wait for its answer, until `deadline`.
    ///
    /// A single command that Redis refused is an error.  Of several commands
    /// each has its own answer, errors among them.
    ///
    /// Dropping the future withdraws a request that still waits.  One that
    /// has left is answered to nobody.
    pub async fn run(&self, request: Request, deadline: Instant) -> Result<Reply, Error> {
        if request.place() != Place::Shared {
            return Err(Error::unsent(
                Kind::Refused("the command needs a connection of its own"),
                Stage::Check,
            ));
        }
        let gone = |sent| Error::new(Kind::Closed, Stage::Queue, sent);
        let mut caller = request.close().ok_or_else(|| gone(Sent::No))?;
        let parcel = caller.hand_over(deadline).ok_or_else(|| gone(Sent::No))?;
        let commands = parcel.commands;
        if let Err(error) = self
            .room
            .enter(commands, parcel.bytes.len(), deadline)
            .await
        {
            caller.put_back(parcel);
            caller.keep();
            return Err(error);
        }
        if let Err(refused) = self.mailbox.send(parcel) {
            caller.put_back(refused.0);
            caller.keep();
            return Err(gone(Sent::No));
        }
        let Some(parcel) = caller.come_back().await else {
            // Only when the runtime that ran the task is gone.
            return Err(if caller.had_left() {
                Error::unanswered(Kind::Closed)
            } else {
                gone(Sent::No)
            });
        };
        if let Err(error) = std::mem::replace(&mut parcel.outcome, Ok(())) {
            caller.keep();
            return Err(error);
        }
        if commands == 1
            && parcel.bytes.first() == Some(&b'-')
            && let Some(Value::Error(line)) = Values::new(&parcel.bytes, 1).next()
        {
            let error = Error::answered(line);
            caller.keep();
            return Err(error);
        }
        Ok(Reply::new(caller))
    }

    /// Run a script by its name.  If Redis does not know it, nothing ran, and
    /// this is the one answer after which something is sent again: the source,
    /// once, on this connection and within the same deadline.
    pub async fn script<K: AsRef<[u8]>, A: AsRef<[u8]>>(
        &self,
        script: Script<'_>,
        keys: &[K],
        arguments: &[A],
        deadline: Instant,
    ) -> Result<Reply, Error> {
        let request = |command, script| {
            Request::new(command)
                .arg(script)
                .number(keys.len() as i64)
                .args(keys)
                .args(arguments)
        };
        match self.run(request("EVALSHA", script.hash), deadline).await {
            Err(error) if error.is_noscript() => {
                self.run(request("EVAL", script.source), deadline).await
            }
            answer => answer,
        }
    }

    /// Whether the connection is of no more use: it ended, or Redis has been
    /// silent on it for nearly too long.  One that is only slow is neither.
    #[must_use]
    pub fn is_lost(&self) -> bool {
        self.mailbox.is_closed()
            || self
                .room
                .silent_for()
                .is_some_and(|silent| silent + self.config.handover >= self.config.silence)
    }

    /// Wait until the connection has ended, for whatever reason.
    pub async fn ended(&self) {
        self.mailbox.closed().await;
    }

    /// Take no more commands, from any clone, and end the connection when all
    /// it has taken are answered.  At the deadline it ends at once.
    pub async fn drain(&self, deadline: Instant) -> Result<(), Error> {
        self.room.close();
        let end = Request::end().and_then(|mut caller| {
            let parcel = caller.hand_over(deadline)?;
            Some((caller, parcel))
        });
        let Some((mut caller, parcel)) = end else {
            return Ok(());
        };
        if self.mailbox.send(parcel).is_err() {
            return Ok(());
        }
        match caller.come_back().await {
            Some(parcel) => std::mem::replace(&mut parcel.outcome, Ok(())),
            None => Ok(()),
        }
    }
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Shared")
            .field("lost", &self.is_lost())
            .finish_non_exhaustive()
    }
}

/// The bound of what waits, and what the task says about the connection.
///
/// A command with room gets in with one atomic step.  Only those that find
/// none wait in line, and only they use what has a lock inside.
struct Room {
    /// Commands in the upper bits, bytes in the lower.
    taken: AtomicU64,
    commands: u64,
    bytes: u64,
    closed: AtomicBool,
    /// Those in line, who go before anybody new.
    in_line: AtomicUsize,
    line: Semaphore,
    freed: Notify,
    origin: Instant,
    /// Milliseconds after `origin` since when Redis owes an answer, plus one.
    silent: AtomicU64,
}

impl Room {
    const SHIFT: u32 = 40;
    const COMMANDS: usize = 1 << 20;
    const BYTES: usize = 1 << 39;

    fn new(config: SharedConfig) -> Self {
        Self {
            taken: AtomicU64::new(0),
            commands: config.queue_commands as u64,
            bytes: config.queue_bytes as u64,
            closed: AtomicBool::new(false),
            in_line: AtomicUsize::new(0),
            line: Semaphore::new(1),
            freed: Notify::new(),
            origin: Instant::now(),
            silent: AtomicU64::new(0),
        }
    }

    fn share(commands: usize, bytes: usize) -> u64 {
        ((commands as u64) << Self::SHIFT) | bytes as u64
    }

    fn try_enter(&self, commands: u64, bytes: u64) -> bool {
        let mut taken = self.taken.load(Ordering::Relaxed);
        loop {
            let after = (
                (taken >> Self::SHIFT) + commands,
                (taken & ((1 << Self::SHIFT) - 1)) + bytes,
            );
            if after.0 > self.commands || after.1 > self.bytes {
                return false;
            }
            match self.taken.compare_exchange_weak(
                taken,
                (after.0 << Self::SHIFT) | after.1,
                Ordering::SeqCst,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(now) => taken = now,
            }
        }
    }

    async fn enter(&self, commands: usize, bytes: usize, deadline: Instant) -> Result<(), Error> {
        let (commands, bytes) = (commands as u64, bytes as u64);
        if commands > self.commands || bytes > self.bytes {
            return Err(Error::unsent(Kind::TooLarge, Stage::Check));
        }
        if self.closed.load(Ordering::Acquire) {
            return Err(Error::unsent(Kind::Closed, Stage::Queue));
        }
        if self.in_line.load(Ordering::SeqCst) == 0 && self.try_enter(commands, bytes) {
            return Ok(());
        }
        self.wait_in_line(commands, bytes, deadline).await
    }

    #[cold]
    async fn wait_in_line(
        &self,
        commands: u64,
        bytes: u64,
        deadline: Instant,
    ) -> Result<(), Error> {
        struct InLine<'a>(&'a AtomicUsize);
        impl Drop for InLine<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        self.in_line.fetch_add(1, Ordering::SeqCst);
        let _in_line = InLine(&self.in_line);
        let waits = async {
            // First come, first served: only the first in line looks.
            let _turn = self.line.acquire().await;
            loop {
                let freed = self.freed.notified();
                if self.closed.load(Ordering::Acquire) {
                    return Err(Error::unsent(Kind::Closed, Stage::Queue));
                }
                if self.try_enter(commands, bytes) {
                    return Ok(());
                }
                freed.await;
            }
        };
        timeout_at(deadline, waits)
            .await
            .unwrap_or_else(|_| Err(Error::unsent(Kind::TimedOut, Stage::Queue)))
    }

    fn leave(&self, share: u64) {
        self.taken.fetch_sub(share, Ordering::SeqCst);
        if self.in_line.load(Ordering::SeqCst) > 0 {
            self.freed.notify_one();
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.line.close();
        self.freed.notify_one();
    }

    fn set_silent(&self, since: Option<Instant>) {
        let since = since.map_or(0, |since| {
            let after = since.saturating_duration_since(self.origin).as_millis();
            u64::try_from(after).unwrap_or(u64::MAX - 1) + 1
        });
        self.silent.store(since, Ordering::Release);
    }

    fn silent_for(&self) -> Option<Duration> {
        let since = self.silent.load(Ordering::Acquire).checked_sub(1)?;
        let now = self.origin.elapsed();
        Some(now.saturating_sub(Duration::from_millis(since)))
    }
}

/// A request whose answer Redis owes.
struct Owed {
    /// `None` when its caller was told that time is up.  The answer is still
    /// read, or the next one would be taken for it.
    parcel: Option<Box<Parcel>>,
    /// Commands whose answers are still to come.
    left: usize,
    /// The last request of its batch.
    ends_batch: bool,
}

/// The task that owns the connection.
struct Driver<S> {
    stream: S,
    mailbox: UnboundedReceiver<Box<Parcel>>,
    room: Arc<Room>,
    config: SharedConfig,
    waiting: VecDeque<Box<Parcel>>,
    owed: VecDeque<Owed>,
    batches: usize,
    /// The batch that is being written, and how much of it has gone.
    out: Vec<u8>,
    written: usize,
    unflushed: bool,
    input: Box<[u8]>,
    scanner: Scanner,
    /// Since when Redis has owed an answer without completing one.
    silent: Option<Instant>,
    /// No deadline of a request here is earlier.
    earliest: Option<Instant>,
    timer: Pin<Box<Sleep>>,
    armed: Option<Instant>,
    /// Nothing more comes, and who wants to know when all is done.
    ending: bool,
    drained: VecDeque<Box<Parcel>>,
}

/// What a quiet connection reads into, and a busy one.
const QUIET_INPUT: usize = 2 * 1024;
const BUSY_INPUT: usize = 32 * 1024;
/// A batch's buffer with more room than this is not kept.
const KEPT_OUT: usize = 32 * 1024;
/// Most room made for the rest of a value before that has come.
const AHEAD: usize = 64 * 1024;

impl<S: AsyncRead + AsyncWrite + Unpin> Driver<S> {
    fn new(
        stream: S,
        mailbox: UnboundedReceiver<Box<Parcel>>,
        room: Arc<Room>,
        config: SharedConfig,
    ) -> Self {
        Self {
            stream,
            mailbox,
            room,
            config,
            waiting: VecDeque::new(),
            owed: VecDeque::new(),
            batches: 0,
            out: Vec::new(),
            written: 0,
            unflushed: false,
            input: vec![0; QUIET_INPUT].into_boxed_slice(),
            scanner: Scanner::new(config.reply),
            silent: None,
            earliest: None,
            timer: Box::pin(sleep_until(Instant::now())),
            armed: None,
            ending: false,
            drained: VecDeque::new(),
        }
    }

    /// Everything that can go on now.  `Ready` ends the connection.
    fn step(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Kind>> {
        loop {
            self.collect(context);
            if self.out.is_empty() && self.batches < self.config.batches && !self.waiting.is_empty()
            {
                self.gather();
            }
            // An answer that is already here counts, whatever became of the
            // writing.
            let wrote = self.write(context);
            let read = self.read(context)?;
            let wrote = wrote?;
            if self.ending && self.waiting.is_empty() && self.owed.is_empty() {
                return Poll::Ready(Ok(()));
            }
            // A finished batch may leave room for the next one.
            let more = self.out.is_empty()
                && self.batches < self.config.batches
                && !self.waiting.is_empty();
            if !(read || wrote && more) {
                break;
            }
        }
        self.keep_time(context)
    }

    /// Take what callers have put into the mailbox.
    fn collect(&mut self, context: &mut Context<'_>) {
        while !self.ending {
            match self.mailbox.poll_recv(context) {
                Poll::Ready(Some(parcel)) if parcel.commands > 0 => {
                    if self.earliest.is_none_or(|due| parcel.deadline < due) {
                        self.earliest = Some(parcel.deadline);
                    }
                    self.waiting.push_back(parcel);
                }
                Poll::Ready(Some(end)) => {
                    if self.earliest.is_none_or(|due| end.deadline < due) {
                        self.earliest = Some(end.deadline);
                    }
                    self.drained.push_back(end);
                    // Those that were sent before this still count.
                    self.mailbox.close();
                }
                Poll::Ready(None) => self.ending = true,
                Poll::Pending => return,
            }
        }
    }

    /// Put the next batch in front of the socket.  From here on its commands
    /// count as sent.
    fn gather(&mut self) {
        let now = Instant::now();
        let (mut commands, mut freed) = (0, 0);
        while let Some(next) = self.waiting.front() {
            let size = next.bytes.len();
            let abandoned = next.abandoned();
            let late = next.deadline <= now;
            if !(abandoned || late) && commands > 0 {
                let full = self.out.len() + size > self.config.batch_bytes
                    || commands + next.commands > self.config.batch_commands;
                if full {
                    break;
                }
            }
            let Some(mut parcel) = self.waiting.pop_front() else {
                break;
            };
            freed += Room::share(parcel.commands, size);
            if abandoned {
                continue;
            }
            if late {
                parcel.go_back(Err(Error::unsent(Kind::TimedOut, Stage::Queue)));
                continue;
            }
            parcel.sent.store(true, Ordering::Release);
            commands += parcel.commands;
            if commands == parcel.commands && size > self.config.batch_bytes {
                // Alone, so it need not be copied.
                std::mem::swap(&mut self.out, &mut parcel.bytes);
            } else {
                self.out.extend_from_slice(&parcel.bytes);
            }
            parcel.bytes.clear();
            self.owed.push_back(Owed {
                left: parcel.commands,
                parcel: Some(parcel),
                ends_batch: false,
            });
        }
        if freed > 0 {
            self.room.leave(freed);
        }
        if commands > 0 {
            if let Some(last) = self.owed.back_mut() {
                last.ends_batch = true;
            }
            self.batches += 1;
            if self.silent.is_none() {
                self.set_silent(Some(now));
            }
        }
    }

    /// Whether a batch has gone out whole.
    fn write(&mut self, context: &mut Context<'_>) -> Result<bool, Kind> {
        while self.written < self.out.len() {
            let rest = &self.out[self.written..];
            match Pin::new(&mut self.stream).poll_write(context, rest) {
                Poll::Ready(Ok(0)) => return Err(Kind::Closed),
                Poll::Ready(Ok(count)) => {
                    self.written += count;
                    self.unflushed = true;
                }
                Poll::Ready(Err(error)) => return Err(broken(&error)),
                Poll::Pending => break,
            }
        }
        if self.unflushed {
            match Pin::new(&mut self.stream).poll_flush(context) {
                Poll::Ready(Ok(())) => self.unflushed = false,
                Poll::Ready(Err(error)) => return Err(broken(&error)),
                Poll::Pending => {}
            }
        }
        if self.out.is_empty() || self.unflushed || self.written < self.out.len() {
            return Ok(false);
        }
        self.written = 0;
        self.out.clear();
        if self.out.capacity() > KEPT_OUT {
            self.out = Vec::new();
        }
        Ok(true)
    }

    /// Read what has come and hand out the answers in it.  Whether any came.
    fn read(&mut self, context: &mut Context<'_>) -> Result<bool, Kind> {
        let mut any = false;
        loop {
            let mut buffer = ReadBuf::new(&mut self.input);
            match Pin::new(&mut self.stream).poll_read(context, &mut buffer) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Err(broken(&error)),
                Poll::Pending => return Ok(any),
            }
            let count = buffer.filled().len();
            if count == 0 {
                return Err(Kind::Closed);
            }
            any = true;
            self.answer(count).map_err(Kind::Protocol)?;
            if count < self.input.len() {
                // Most likely all of it.  The next look costs a system call
                // unless the stream knows better, and there is work to hand
                // on first.
                return Ok(true);
            }
            if count < BUSY_INPUT {
                self.input = vec![0; BUSY_INPUT].into_boxed_slice();
            }
        }
    }

    /// Give each caller its part of the first `count` bytes of the input.
    fn answer(&mut self, count: usize) -> Result<(), Violation> {
        let mut rest = &self.input[..count];
        let mut completed = false;
        while !rest.is_empty() {
            let owed = self.owed.front_mut().ok_or(Violation::Unasked)?;
            let (here, whole) = match self.scanner.scan(rest)? {
                Scan::Whole(end) => (end, true),
                Scan::More => (rest.len(), false),
            };
            let (part, after) = rest.split_at(here);
            rest = after;
            if let Some(parcel) = &mut owed.parcel {
                if !whole {
                    let rest = self.scanner.body_left().min(AHEAD);
                    parcel.bytes.reserve(part.len() + rest);
                }
                parcel.bytes.extend_from_slice(part);
            }
            if !whole {
                break;
            }
            completed = true;
            owed.left -= 1;
            if owed.left > 0 {
                continue;
            }
            self.scanner.renew();
            if let Some(owed) = self.owed.pop_front() {
                if owed.ends_batch {
                    self.batches -= 1;
                }
                if let Some(parcel) = owed.parcel {
                    parcel.go_back(Ok(()));
                }
            }
        }
        if completed {
            let since = (!self.owed.is_empty()).then(Instant::now);
            self.set_silent(since);
        }
        Ok(())
    }

    fn set_silent(&mut self, since: Option<Instant>) {
        self.silent = since;
        self.room.set_silent(since);
    }

    /// Tell those whose time is up, and end a connection that is silent.
    ///
    /// The timer is set for the earliest moment that may matter and looks
    /// again then, so an ordinary command never touches it.
    fn keep_time(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Kind>> {
        loop {
            let silence_ends = self.silent.map(|since| since + self.config.silence);
            let due = match (self.earliest, silence_ends) {
                (Some(one), Some(other)) => Some(one.min(other)),
                (one, other) => one.or(other),
            };
            if let Some(due) = due
                && self.armed.is_none_or(|armed| due < armed)
            {
                self.timer.as_mut().reset(due);
                self.armed = Some(due);
            }
            if self.armed.is_none() {
                return Poll::Pending;
            }
            ready!(self.timer.as_mut().poll(context));
            self.armed = None;
            let now = Instant::now();
            if silence_ends.is_some_and(|end| end <= now) {
                return Poll::Ready(Err(Kind::TimedOut));
            }
            self.expire(now);
            if self.drained.iter().any(|end| end.deadline <= now) {
                return Poll::Ready(Err(Kind::TimedOut));
            }
            if self.owed.is_empty() && self.waiting.is_empty() {
                self.rest();
            }
        }
    }

    fn expire(&mut self, now: Instant) {
        let mut earliest: Option<Instant> = None;
        let mut later = |deadline: Instant| {
            earliest = Some(earliest.map_or(deadline, |earliest| earliest.min(deadline)));
        };
        for owed in &mut self.owed {
            if let Some(parcel) = owed.parcel.take_if(|parcel| parcel.deadline <= now) {
                parcel.go_back(Err(Error::unanswered(Kind::TimedOut)));
            } else if let Some(parcel) = &owed.parcel {
                later(parcel.deadline);
            }
        }
        let mut freed = 0;
        for _ in 0..self.waiting.len() {
            let Some(parcel) = self.waiting.pop_front() else {
                break;
            };
            if parcel.deadline <= now {
                freed += Room::share(parcel.commands, parcel.bytes.len());
                parcel.go_back(Err(Error::unsent(Kind::TimedOut, Stage::Queue)));
            } else {
                later(parcel.deadline);
                self.waiting.push_back(parcel);
            }
        }
        if freed > 0 {
            self.room.leave(freed);
        }
        for end in &self.drained {
            later(end.deadline);
        }
        self.earliest = earliest;
    }

    /// A quiet connection keeps little.
    fn rest(&mut self) {
        if self.input.len() > QUIET_INPUT {
            self.input = vec![0; QUIET_INPUT].into_boxed_slice();
        }
        if self.out.is_empty() {
            self.out = Vec::new();
        }
        self.waiting.shrink_to(8);
        self.owed.shrink_to(8);
    }

    /// The connection is over: tell everybody how far they came.
    fn end(&mut self, ended: Result<(), Kind>) {
        self.room.close();
        self.mailbox.close();
        let why = ended.clone().err().unwrap_or(Kind::Closed);
        for owed in self.owed.drain(..) {
            if let Some(parcel) = owed.parcel {
                parcel.go_back(Err(Error::unanswered(why.clone())));
            }
        }
        let late = std::iter::from_fn(|| self.mailbox.try_recv().ok());
        for parcel in self.waiting.drain(..).chain(late) {
            if parcel.commands == 0 {
                self.drained.push_back(parcel);
            } else {
                parcel.go_back(Err(Error::unsent(Kind::Closed, Stage::Queue)));
            }
        }
        for end in self.drained.drain(..) {
            let ended = ended.clone();
            end.go_back(ended.map_err(|kind| Error::unsent(kind, Stage::Reply)));
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Future for Driver<S> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        let ended = match self.step(context) {
            Poll::Ready(ended) => ended,
            Poll::Pending => return Poll::Pending,
        };
        self.end(ended);
        Poll::Ready(())
    }
}

fn broken(error: &std::io::Error) -> Kind {
    match error.kind() {
        std::io::ErrorKind::UnexpectedEof => Kind::Closed,
        kind => Kind::Io(kind),
    }
}
