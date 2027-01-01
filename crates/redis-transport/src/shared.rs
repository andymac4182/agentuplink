//! One connection that many callers share.
//!
//! Commands that wait for it go out together.  Over TLS, Redis takes one TLS
//! record from a connection in each turn of its loop.  On a Redis that syncs
//! its disk for every turn, a command in a record of its own costs a whole
//! sync.  In-memory ElastiCache and Valkey have no such stall, so a gathered
//! batch is written and flushed at once.  The first commands go at once, and
//! those that come while [`SharedConfig::batches`] batches are unanswered go
//! in one record after them.  A quiet connection waits for nothing.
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
    future::{Future, poll_fn},
    num::NonZeroUsize,
    pin::{Pin, pin},
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker, ready},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    sync::{
        Notify, Semaphore,
        mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel},
    },
    task::unconstrained,
    time::{Instant, Sleep, sleep_until, timeout_at},
};

use crate::{
    diagnostics::{Diagnostics, Inner},
    error::{Error, Kind, Sent, Stage, Violation, broken},
    line::unasked,
    pipeline::{Held, RetainedBudget},
    recycle::{BUSY_INPUT, FIRST_INPUT},
    reply::{ReplyLimits, Scan, Scanner, Value, Values},
    request::{Caller, FIRST_BUFFER, LOOSE_BUFFER, Parcel, Place, Reply, Request, extend_short},
    script::{PreparedScript, Script},
    words::{Gone, Left, Taken},
};

/// How a [`Shared`] connection groups and bounds its work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedConfig {
    /// Batches on their way at once.  With a second one Redis has work while
    /// the answer to the first travels.
    pub batches: usize,
    /// Maximum in-flight batches on a high-latency connection. The driver
    /// increases the limit when batches are waiting and recent reply times
    /// stay near their measured minimum. It reduces the limit as delays grow,
    /// down to [`batches`](Self::batches).
    pub far_batches: usize,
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
    /// Reply views a caller may hold, including answers still in flight.
    pub retained_replies: usize,
    /// Combined wire bytes of those retained views.
    pub retained_bytes: usize,
}

impl Default for SharedConfig {
    fn default() -> Self {
        Self {
            batches: 2,
            far_batches: 32,
            batch_commands: 64,
            batch_bytes: 16 * 1024,
            queue_commands: 1024,
            queue_bytes: 4 * 1024 * 1024,
            silence: Duration::from_secs(2),
            handover: Duration::from_millis(50),
            reply: ReplyLimits::default(),
            retained_replies: 1024,
            retained_bytes: 64 * 1024 * 1024,
        }
    }
}

/// Commands spend queue credit. At most one of each notice can be pending.
enum Mail {
    Command(Box<Parcel>),
    Sweep,
    Drain,
}

/// Only the driver and senders inside publish() hold strong references.
/// If a send is still in progress when the driver stops, the last sender
/// finishes rejecting the closed mailbox. No runtime is needed for that.
#[derive(Default)]
struct Publishers(OnceLock<Remaining>);

struct Remaining {
    mailbox: UnboundedReceiver<Mail>,
    room: Arc<Room>,
    timed_out: bool,
    ending: bool,
}

impl Drop for Publishers {
    fn drop(&mut self) {
        let Some(mut rest) = self.0.take() else {
            return;
        };
        // Every send has returned. No message can still be in publication.
        while let Ok(mail) = rest.mailbox.try_recv() {
            rest.room
                .reject_mail(mail, rest.timed_out, &mut rest.ending);
        }
    }
}

/// One verified connection, shared by all clones of this handle.
///
/// Dropping the last one ends the connection after the answers it still owes.
#[derive(Clone)]
pub struct Shared {
    mailbox: UnboundedSender<Mail>,
    room: Arc<Room>,
    config: SharedConfig,
    diagnostics: Diagnostics,
}

pub(crate) enum ReclaimError {
    Recoverable(Request),
    Noscript(Error, Option<crate::owner::FastTicket>),
    Final(Error),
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
            far_batches: config.far_batches.max(config.batches).max(1),
            batch_commands: config.batch_commands.max(1),
            queue_commands: config.queue_commands.clamp(1, Taken::COMMANDS),
            queue_bytes: config.queue_bytes.clamp(1, Taken::BYTES),
            retained_replies: config.retained_replies.max(1),
            retained_bytes: config.retained_bytes.max(1),
            ..config
        };
        let (shared, driver) = Driver::pair(stream, config);
        tokio::spawn(driver);
        shared
    }

    fn publish(&self, mail: Mail) -> Result<(), Mail> {
        // Cover the entire send, including the gap between obtaining the
        // channel's permission and making this FIFO entry visible.
        let Some(_publishing) = self.room.publishers.upgrade() else {
            return Err(mail);
        };
        self.mailbox.send(mail).map_err(|refused| refused.0)
    }

    /// Send `request` once and wait for its answer, until `deadline`.
    ///
    /// A single command that Redis refused is an error.  Of several commands
    /// each has its own answer, errors among them.
    ///
    /// The driver checks this request's deadline immediately before it tries
    /// to claim the request for dispatch. Equality is too late. Dropping the
    /// future competes for the same claim. Once the driver wins, even before
    /// the first socket write, it must consume every reply in order.
    pub async fn run(&self, request: Request, deadline: Instant) -> Result<Reply, Error> {
        self.run_inner(request, deadline, None, None).await
    }

    pub(crate) async fn run_bounded(
        &self,
        request: Request,
        deadline: Instant,
        max_reply_bytes: usize,
    ) -> Result<Reply, Error> {
        self.run_inner(request, deadline, Some(max_reply_bytes), None)
            .await
    }

    pub(crate) async fn run_with_hold(
        &self,
        request: Request,
        deadline: Instant,
        hold: Held,
    ) -> Result<Reply, Error> {
        self.run_inner(request, deadline, None, Some(hold)).await
    }

    /// Run a request without waiting for this lane's queue or retained-reply
    /// credit. A definitely unclaimed request is returned so its owner can
    /// enter the ordered actor path without opening its fast gate.
    pub(crate) async fn run_reclaimable(
        &self,
        mut request: Request,
        deadline: Instant,
        started: Instant,
        on_accepted: impl FnOnce(),
    ) -> Result<(Reply, Instant), ReclaimError> {
        if deadline <= started {
            let error = Error::unsent(Kind::TimedOut, Stage::Queue);
            self.room.diagnostics.note_admission_error(&error);
            return Err(ReclaimError::Final(error));
        }
        if request.place() != Place::Shared {
            let error = Error::unsent(
                Kind::Refused("the command needs a connection of its own"),
                Stage::Check,
            );
            self.room.diagnostics.note_admission_error(&error);
            return Err(ReclaimError::Final(error));
        }
        let commands = request.command_count();
        let bytes = request.encoded_len();
        if !self.room.taken.fits(commands, bytes) {
            let error = Error::unsent(Kind::TooLarge, Stage::Check);
            self.room.diagnostics.note_admission_error(&error);
            return Err(ReclaimError::Final(error));
        }

        if self.is_lost() {
            let (error, request) = if deadline <= Instant::now() {
                (Error::unsent(Kind::TimedOut, Stage::Queue), None)
            } else {
                (
                    Error::unsent(self.room.queue_failure(), Stage::Queue),
                    Some(request),
                )
            };
            self.room.diagnostics.note_admission_error(&error);
            return Err(match request {
                Some(request) => ReclaimError::Recoverable(request),
                None => ReclaimError::Final(error),
            });
        }

        let Some(hold) = self.room.retained.try_reserve() else {
            let expired = deadline <= Instant::now();
            let error = if expired {
                Error::unsent(Kind::TimedOut, Stage::Queue)
            } else if self
                .room
                .diagnostics
                .retained_closed
                .load(Ordering::Acquire)
            {
                Error::unsent(self.room.queue_failure(), Stage::Queue)
            } else {
                Error::unsent(Kind::Refused("retained reply capacity"), Stage::Queue)
            };
            self.room.diagnostics.note_admission_error(&error);
            return Err(if expired {
                ReclaimError::Final(error)
            } else {
                ReclaimError::Recoverable(request)
            });
        };
        match self.room.try_enter(commands, bytes) {
            Ok(true) => {}
            Ok(false) => {
                drop(hold);
                let expired = deadline <= Instant::now();
                let error = if expired {
                    Error::unsent(Kind::TimedOut, Stage::Queue)
                } else {
                    Error::unsent(Kind::Refused("shared queue capacity"), Stage::Queue)
                };
                self.room.diagnostics.note_admission_error(&error);
                return Err(if expired {
                    ReclaimError::Final(error)
                } else {
                    ReclaimError::Recoverable(request)
                });
            }
            Err(error) => {
                drop(hold);
                let recoverable = error.sent() == Sent::No
                    && !matches!(error.kind(), Kind::TooLarge | Kind::Refused(_))
                    && deadline > Instant::now();
                self.room.diagnostics.note_admission_error(&error);
                return Err(if recoverable {
                    ReclaimError::Recoverable(request)
                } else {
                    ReclaimError::Final(error)
                });
            }
        }
        self.room.diagnostics.admitted();
        let redis_at = started;

        let Some((mut caller, parts)) = request.into_parts() else {
            self.room.leave(Taken::share(commands, bytes));
            drop(hold);
            self.room.diagnostics.finished_active();
            let error = Error::unsent(Kind::Closed, Stage::Queue);
            self.room.diagnostics.note_admission_error(&error);
            self.room
                .diagnostics
                .admission_wait(started.elapsed().as_nanos() as u64);
            return Err(ReclaimError::Final(error));
        };
        let Some(mut parcel) = caller.hand_over(deadline) else {
            self.room.leave(Taken::share(commands, bytes));
            drop(hold);
            self.room.diagnostics.finished_active();
            let error = Error::unsent(Kind::Closed, Stage::Queue);
            self.room.diagnostics.note_admission_error(&error);
            self.room
                .diagnostics
                .admission_wait(started.elapsed().as_nanos() as u64);
            return Err(if deadline > Instant::now() {
                ReclaimError::Recoverable(Request::from_parts(caller, parts))
            } else {
                ReclaimError::Final(error)
            });
        };
        parcel.reply_limit = None;
        let queue_share = Taken::share(commands, bytes);
        if let Err(refused) = self.publish(Mail::Command(parcel)) {
            let Mail::Command(parcel) = refused else {
                unreachable!("run_reclaimable only publishes a command")
            };
            self.room.leave(queue_share);
            caller.put_back(parcel);
            self.room.diagnostics.finished_active();
            let error = Error::unsent(self.room.queue_failure(), Stage::Queue);
            self.room.diagnostics.note_admission_error(&error);
            self.room
                .diagnostics
                .admission_wait(started.elapsed().as_nanos() as u64);
            return Err(if deadline > Instant::now() {
                ReclaimError::Recoverable(Request::from_parts(caller, parts))
            } else {
                ReclaimError::Final(error)
            });
        }

        self.room.diagnostics.admission_fast();
        on_accepted();
        let mut waits = Waits {
            shared: self,
            caller: Some(caller),
            admitted: true,
        };
        let came_back = match &mut waits.caller {
            Some(caller) => caller.come_back().await.is_some(),
            None => false,
        };
        let Some(mut caller) = waits.caller.take() else {
            return Err(ReclaimError::Final(Error::unsent(
                Kind::Closed,
                Stage::Queue,
            )));
        };
        waits.admitted = false;
        self.room.diagnostics.finished_active();
        let Some(parcel) = caller.parcel_mut().filter(|_| came_back) else {
            self.room.diagnostics.redis_wait(
                Instant::now()
                    .saturating_duration_since(redis_at)
                    .as_nanos() as u64,
            );
            let error = if caller.had_left() {
                Error::unanswered(Kind::Closed)
            } else {
                Error::unsent(self.room.queue_failure(), Stage::Queue)
            };
            self.room.diagnostics.note_result(&Err(error.clone()));
            return Err(ReclaimError::Final(error));
        };
        let returned_at = if parcel.outcome.is_ok() {
            parcel.deadline
        } else {
            Instant::now()
        };
        self.room
            .diagnostics
            .redis_wait(returned_at.saturating_duration_since(redis_at).as_nanos() as u64);
        if let Err(error) = std::mem::replace(&mut parcel.outcome, Ok(())) {
            let recoverable = error.sent() == Sent::No
                && error.stage() != Stage::Check
                && !matches!(error.kind(), Kind::TooLarge | Kind::Refused(_))
                && deadline > Instant::now();
            if recoverable {
                self.room.diagnostics.note_result(&Err(error.clone()));
                return Err(ReclaimError::Recoverable(Request::from_parts(
                    caller, parts,
                )));
            }
            caller.keep();
            self.room.diagnostics.note_result(&Err(error.clone()));
            return Err(ReclaimError::Final(error));
        }
        if commands == 1
            && parcel.bytes.first() == Some(&b'-')
            && let Some(Value::Error(line)) = Values::new(&parcel.bytes, 1).next()
        {
            let error = Error::answered(line);
            if error.is_noscript() {
                let ticket = parcel.fast_ticket.take();
                caller.keep();
                return Err(ReclaimError::Noscript(error, ticket));
            }
            caller.keep();
            return Err(ReclaimError::Final(error));
        }
        parcel.fast_ticket = None;
        Ok((
            Reply::with_hold_and_diagnostics(caller, hold, self.diagnostics.inner()),
            returned_at,
        ))
    }

    pub(crate) fn is_ended(&self) -> bool {
        self.room.outcome.get().is_some()
    }

    pub(crate) fn try_reserve_retained(&self) -> Option<Held> {
        self.room.retained.try_reserve()
    }

    /// Execute a merged read batch whose callers already hold their own
    /// retained-reply reservations. `dispatch` lets the caller atomically
    /// withdraw the merged request if it has not yet been claimed for the wire.
    /// On partial failure, returns both the error and any already-read bytes so
    /// completed prefix replies can be preserved per caller.
    pub(crate) async fn run_merged(
        &self,
        request: Request,
        deadline: Instant,
        dispatch: Arc<Gone>,
    ) -> Result<Vec<u8>, (Error, Vec<u8>)> {
        let admitted_at = Instant::now();
        if request.place() != Place::Shared {
            return Err((
                Error::unsent(
                    Kind::Refused("the command needs a connection of its own"),
                    Stage::Check,
                ),
                Vec::new(),
            ));
        }
        if dispatch.is_withdrawn() {
            return Err((Error::unsent(Kind::Closed, Stage::Queue), Vec::new()));
        }
        let gone = |sent| Error::new(self.room.queue_failure(), Stage::Queue, sent);
        let mut caller = request
            .close()
            .ok_or_else(|| (gone(Sent::No), Vec::new()))?;
        let parcel = caller
            .hand_over_with_sent(deadline, dispatch)
            .ok_or_else(|| (gone(Sent::No), Vec::new()))?;
        let commands = parcel.commands;
        if !self.room.taken.fits(commands, parcel.bytes.len()) {
            let error = Error::unsent(Kind::TooLarge, Stage::Check);
            self.room.diagnostics.note_admission_error(&error);
            self.room
                .diagnostics
                .admission_wait(admitted_at.elapsed().as_nanos() as u64);
            caller.put_back(parcel);
            caller.keep();
            return Err((error, Vec::new()));
        }
        if let Err(error) = self
            .room
            .enter(commands, parcel.bytes.len(), deadline)
            .await
        {
            self.room.diagnostics.note_admission_error(&error);
            self.room
                .diagnostics
                .admission_wait(admitted_at.elapsed().as_nanos() as u64);
            caller.put_back(parcel);
            caller.keep();
            return Err((error, Vec::new()));
        }
        self.room.diagnostics.admitted();
        self.room
            .diagnostics
            .admission_wait(admitted_at.elapsed().as_nanos() as u64);
        if let Err(refused) = self.publish(Mail::Command(parcel)) {
            if let Mail::Command(parcel) = refused {
                self.room.leave(Taken::share(commands, parcel.bytes.len()));
                caller.put_back(parcel);
                caller.keep();
            }
            self.room.diagnostics.finished_active();
            let error = gone(Sent::No);
            self.room.diagnostics.note_admission_error(&error);
            return Err((error, Vec::new()));
        }
        let redis_at = Instant::now();
        let mut waits = Waits {
            shared: self,
            caller: Some(caller),
            admitted: true,
        };
        let came_back = match &mut waits.caller {
            Some(caller) => caller.come_back().await.is_some(),
            None => false,
        };
        let mut caller = waits
            .caller
            .take()
            .ok_or_else(|| (gone(Sent::No), Vec::new()))?;
        waits.admitted = false;
        self.room.diagnostics.finished_active();
        self.room
            .diagnostics
            .redis_wait(redis_at.elapsed().as_nanos() as u64);
        let Some(parcel) = caller.parcel_mut().filter(|_| came_back) else {
            let error = if caller.had_left() {
                Error::unanswered(Kind::Closed)
            } else {
                gone(Sent::No)
            };
            self.room.diagnostics.note_result(&Err(error.clone()));
            return Err((error, Vec::new()));
        };
        if let Err(error) = std::mem::replace(&mut parcel.outcome, Ok(())) {
            let partial = if error.completed() > 0 {
                std::mem::take(&mut parcel.bytes)
            } else {
                Vec::new()
            };
            caller.keep();
            self.room.diagnostics.note_result(&Err(error.clone()));
            return Err((error, partial));
        }
        let wire = std::mem::take(&mut parcel.bytes);
        caller.keep();
        Ok(wire)
    }

    async fn run_inner(
        &self,
        request: Request,
        deadline: Instant,
        reply_limit: Option<usize>,
        pre_reserved: Option<Held>,
    ) -> Result<Reply, Error> {
        let started = Instant::now();
        if request.place() != Place::Shared {
            return Err(Error::unsent(
                Kind::Refused("the command needs a connection of its own"),
                Stage::Check,
            ));
        }
        let gone = |sent| Error::new(self.room.queue_failure(), Stage::Queue, sent);
        let mut caller = request.close().ok_or_else(|| gone(Sent::No))?;
        let mut parcel = caller.hand_over(deadline).ok_or_else(|| gone(Sent::No))?;
        parcel.reply_limit = reply_limit;
        let commands = parcel.commands;
        if !self.room.taken.fits(commands, parcel.bytes.len()) {
            let error = Error::unsent(Kind::TooLarge, Stage::Check);
            self.room.diagnostics.note_admission_error(&error);
            self.room
                .diagnostics
                .admission_wait(started.elapsed().as_nanos() as u64);
            caller.put_back(parcel);
            caller.keep();
            return Err(error);
        }
        let (hold, retained_fast) = match pre_reserved {
            Some(hold) => (hold, true),
            None => match self.room.retained.try_reserve() {
                Some(hold) => (hold, true),
                None => match self.room.retained.reserve(deadline, started).await {
                    Ok(hold) => (hold, false),
                    Err(error) => {
                        let error = if matches!(error.kind(), Kind::Closed) {
                            gone(Sent::No)
                        } else {
                            error
                        };
                        self.room.diagnostics.note_admission_error(&error);
                        self.room
                            .diagnostics
                            .admission_wait(started.elapsed().as_nanos() as u64);
                        caller.put_back(parcel);
                        caller.keep();
                        return Err(error);
                    }
                },
            },
        };
        let queue_fast = match self
            .room
            .enter(commands, parcel.bytes.len(), deadline)
            .await
        {
            Ok(fast) => fast,
            Err(error) => {
                self.room.diagnostics.note_admission_error(&error);
                self.room
                    .diagnostics
                    .admission_wait(started.elapsed().as_nanos() as u64);
                caller.put_back(parcel);
                caller.keep();
                return Err(error);
            }
        };
        self.room.diagnostics.admitted();
        let fast = retained_fast && queue_fast;
        let redis_at = if fast {
            self.room.diagnostics.admission_fast();
            started
        } else {
            let admitted = Instant::now();
            self.room
                .diagnostics
                .admission_wait(admitted.saturating_duration_since(started).as_nanos() as u64);
            admitted
        };
        if let Err(refused) = self.publish(Mail::Command(parcel)) {
            if let Mail::Command(parcel) = refused {
                // The receiver closed between admission and publication.
                self.room.leave(Taken::share(commands, parcel.bytes.len()));
                caller.put_back(parcel);
                caller.keep();
            }
            self.room.diagnostics.finished_active();
            let error = gone(Sent::No);
            self.room.diagnostics.note_admission_error(&error);
            return Err(error);
        }
        let mut waits = Waits {
            shared: self,
            caller: Some(caller),
            admitted: true,
        };
        let came_back = match &mut waits.caller {
            Some(caller) => caller.come_back().await.is_some(),
            None => false,
        };
        let mut caller = waits.caller.take().ok_or_else(|| gone(Sent::No))?;
        waits.admitted = false;
        self.room.diagnostics.finished_active();
        let Some(parcel) = caller.parcel_mut().filter(|_| came_back) else {
            let returned_at = Instant::now();
            self.room
                .diagnostics
                .redis_wait(returned_at.saturating_duration_since(redis_at).as_nanos() as u64);
            // Only when the runtime that ran the task is gone.
            let error = if caller.had_left() {
                Error::unanswered(Kind::Closed)
            } else {
                gone(Sent::No)
            };
            self.room.diagnostics.note_result(&Err(error.clone()));
            return Err(error);
        };
        let returned_at = if parcel.outcome.is_ok() {
            parcel.deadline
        } else {
            Instant::now()
        };
        self.room
            .diagnostics
            .redis_wait(returned_at.saturating_duration_since(redis_at).as_nanos() as u64);
        if let Err(error) = std::mem::replace(&mut parcel.outcome, Ok(())) {
            caller.keep();
            self.room.diagnostics.note_result(&Err(error.clone()));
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
        Ok(Reply::with_hold_and_diagnostics(
            caller,
            hold,
            self.diagnostics.inner(),
        ))
    }

    /// Run a script by its name.  If Redis does not know it, nothing ran, and
    /// this is the one answer after which something is sent again: the source,
    /// once, on this connection and within the same deadline.
    ///
    /// Eligible scripts reserve the top-level `NOSCRIPT` error for Redis.
    /// Nested errors, other server errors, partial replies and unknown
    /// outcomes never fall back. The larger `EVAL` source is admitted under
    /// the same queue bounds; if it cannot be admitted the error is
    /// definitely unsent (`Sent::No`).
    pub async fn script<K: AsRef<[u8]>, A: AsRef<[u8]>>(
        &self,
        script: Script<'_>,
        keys: &[K],
        arguments: &[A],
        deadline: Instant,
    ) -> Result<Reply, Error> {
        if !script.paired() {
            return Err(Error::unsent(
                Kind::Refused("script hash does not match its source"),
                Stage::Check,
            ));
        }
        self.run_script_checked(script.source, script.hash, keys, arguments, deadline)
            .await
    }

    /// Run a [`PreparedScript`] without recomputing its SHA-1 on every call.
    pub async fn prepared_script<K: AsRef<[u8]>, A: AsRef<[u8]>>(
        &self,
        script: &PreparedScript,
        keys: &[K],
        arguments: &[A],
        deadline: Instant,
    ) -> Result<Reply, Error> {
        self.run_script_checked(script.source(), script.hash(), keys, arguments, deadline)
            .await
    }

    async fn run_script_checked<K: AsRef<[u8]>, A: AsRef<[u8]>>(
        &self,
        source: &str,
        hash: &str,
        keys: &[K],
        arguments: &[A],
        deadline: Instant,
    ) -> Result<Reply, Error> {
        let evalsha = Request::new("EVALSHA")
            .arg(hash)
            .number(keys.len() as i64)
            .args(keys)
            .args(arguments);
        match self.run(evalsha, deadline).await {
            Err(error) if error.is_noscript() => {
                let eval = Request::new("EVAL")
                    .arg(source)
                    .number(keys.len() as i64)
                    .args(keys)
                    .args(arguments);
                self.run(eval, deadline).await
            }
            answer => answer,
        }
    }

    /// Lock-free observer of queue occupancy, peaks and overload reasons.
    #[must_use]
    pub fn diagnostics(&self) -> Diagnostics {
        self.diagnostics.clone()
    }

    pub(crate) fn config(&self) -> SharedConfig {
        self.config
    }

    /// Whether the connection is draining, ended or nearly too long silent.
    #[must_use]
    pub fn is_lost(&self) -> bool {
        self.room.closed.load(Ordering::Acquire) != 0
            || self.mailbox.is_closed()
            || self
                .room
                .silent_for()
                .is_some_and(|silent| silent + self.config.handover >= self.config.silence)
    }

    /// Available before the driver publishes a protocol failure to any caller.
    #[must_use]
    pub fn protocol_failed(&self) -> bool {
        self.room.closed.load(Ordering::Acquire) == Room::PROTOCOL
    }

    /// Wait until the connection has ended, for whatever reason.
    pub async fn ended(&self) {
        let _ = self.room.result().await;
    }

    /// Stop admission on all clones and wait for the connection to finish.
    ///
    /// The first drain notice in mailbox order is the cutoff. Commands
    /// published before it can still run. A caller that reserved room but
    /// publishes after it gets a queue error without sending anything.
    ///
    /// All drains share the earliest deadline and the same final result.
    /// Dropping a polled drain withdraws only that caller's wait. Success
    /// requires all dispatched requests to have received their replies,
    /// including those whose callers left. At or after the deadline the
    /// driver stops dispatch and reports a timeout. Unclaimed requests
    /// are unsent. Claimed requests without a timely reply may have run.
    pub async fn drain(&self, deadline: Instant) -> Result<(), Error> {
        self.room.close(false);
        if self.room.shorten(deadline) {
            let _ = self.publish(Mail::Drain);
        }
        self.room
            .result()
            .await
            .map_err(|kind| Error::unsent(kind, Stage::Reply))
    }
}

/// A caller on its answer.  If it leaves before its request did, the task
/// hears of it and gives the room of the request to others at once.
struct Waits<'a> {
    shared: &'a Shared,
    caller: Option<Caller>,
    admitted: bool,
}

impl Drop for Waits<'_> {
    fn drop(&mut self) {
        let Some(caller) = self.caller.take() else {
            return;
        };
        let waited = caller.withdraw() || caller.was_withdrawn();
        // Close the return channel before asking the driver to sweep.
        drop(caller);
        if waited && self.shared.room.left.tell() {
            let _ = self.shared.publish(Mail::Sweep);
        }
        if self.admitted {
            self.shared.room.diagnostics.cancellation();
            self.shared.room.diagnostics.finished_active();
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
/// A command reserves available room in one atomic step. Only those that find
/// none wait in line, and only they use what has a lock inside.
pub(crate) struct Room {
    publishers: Weak<Publishers>,
    taken: Taken,
    retained: RetainedBudget,
    closed: AtomicU8,
    line: Semaphore,
    freed: Notify,
    left: Left,
    origin: Instant,
    /// Milliseconds after `origin` since when Redis owes an answer, plus one.
    silent: AtomicU64,
    /// Earliest drain deadline in nanoseconds after `origin`, plus one.
    /// MAX before the first drain, zero once the driver seals the result.
    drain: AtomicU64,
    drain_notice: Left,
    outcome: OnceLock<Result<(), Kind>>,
    finished: Notify,
    diagnostics: Arc<Inner>,
}

impl Room {
    fn new(config: SharedConfig, publishers: Weak<Publishers>, diagnostics: Arc<Inner>) -> Self {
        let retained = RetainedBudget::new(Arc::clone(&diagnostics));
        Self {
            publishers,
            taken: Taken::new(config.queue_commands, config.queue_bytes),
            retained,
            closed: AtomicU8::new(0),
            line: Semaphore::new(1),
            freed: Notify::new(),
            left: Left::new(),
            origin: Instant::now(),
            silent: AtomicU64::new(0),
            drain: AtomicU64::new(u64::MAX),
            drain_notice: Left::new(),
            outcome: OnceLock::new(),
            finished: Notify::new(),
            diagnostics,
        }
    }

    pub(crate) fn queued_occupancy(&self) -> (usize, usize) {
        self.taken.occupancy()
    }

    /// Only an earlier deadline needs to wake the driver. A pending notice
    /// covers all changes through the driver's matching hear().
    fn shorten(&self, deadline: Instant) -> bool {
        let after = deadline.saturating_duration_since(self.origin).as_nanos();
        let due = after.min(u128::from(u64::MAX - 2)) as u64 + 1;
        self.drain.fetch_min(due, Ordering::AcqRel) > due && self.drain_notice.tell()
    }

    fn drain_deadline(&self) -> Option<Instant> {
        self.decode_deadline(self.drain.load(Ordering::Acquire))
    }

    fn decode_deadline(&self, due: u64) -> Option<Instant> {
        match due {
            0 | u64::MAX => None,
            due => Some(self.origin + Duration::from_nanos(due - 1)),
        }
    }

    fn until(&self, deadline: Instant) -> Instant {
        self.drain_deadline()
            .map_or(deadline, |end| deadline.min(end))
    }

    fn check_drain(&self) -> Result<(), Kind> {
        if self
            .drain_deadline()
            .is_some_and(|end| end <= Instant::now())
        {
            return Err(Kind::TimedOut);
        }
        Ok(())
    }

    fn finish(&self, result: Result<(), Kind>) {
        // Include even a shorter deadline published during the last read
        // or while closing the mailbox. Later callers only observe the result.
        let due = self.drain.swap(0, Ordering::AcqRel);
        if due == 0 {
            return;
        }
        let result = if result.is_ok()
            && self
                .decode_deadline(due)
                .is_some_and(|end| end <= Instant::now())
        {
            Err(Kind::TimedOut)
        } else {
            result
        };
        let _ = self.outcome.set(result);
        self.finished.notify_waiters();
    }

    async fn result(&self) -> Result<(), Kind> {
        loop {
            let finished = self.finished.notified();
            if let Some(result) = self.outcome.get() {
                return result.clone();
            }
            finished.await;
        }
    }

    async fn enter(&self, commands: usize, bytes: usize, deadline: Instant) -> Result<bool, Error> {
        if !self.taken.fits(commands, bytes) {
            return Err(Error::unsent(Kind::TooLarge, Stage::Check));
        }
        if self.closed.load(Ordering::Acquire) != 0 {
            return Err(Error::unsent(self.queue_failure(), Stage::Queue));
        }
        let share = Taken::share(commands, bytes);
        if let Some((queued_commands, queued_bytes)) = self.taken.enter_occupancy(share) {
            self.diagnostics
                .queue_entered(queued_commands, queued_bytes);
            return Ok(true);
        }
        self.wait_in_line(share, deadline).await?;
        Ok(false)
    }

    /// Attempt queue credit without joining the wait line.
    fn try_enter(&self, commands: usize, bytes: usize) -> Result<bool, Error> {
        if !self.taken.fits(commands, bytes) {
            return Err(Error::unsent(Kind::TooLarge, Stage::Check));
        }
        if self.closed.load(Ordering::Acquire) != 0 {
            return Err(Error::unsent(self.queue_failure(), Stage::Queue));
        }
        let share = Taken::share(commands, bytes);
        if let Some((queued_commands, queued_bytes)) = self.taken.enter_occupancy(share) {
            self.diagnostics
                .queue_entered(queued_commands, queued_bytes);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    #[cold]
    async fn wait_in_line(&self, share: u64, deadline: Instant) -> Result<(), Error> {
        struct InLine<'a>(&'a Taken);
        impl Drop for InLine<'_> {
            fn drop(&mut self) {
                self.0.step_out();
            }
        }
        self.taken.line_up();
        let _in_line = InLine(&self.taken);
        let waits = async {
            // First come, first served: only the first in line looks.
            let _turn = self.line.acquire().await;
            loop {
                let freed = self.freed.notified();
                if self.closed.load(Ordering::Acquire) != 0 {
                    return Err(Error::unsent(self.queue_failure(), Stage::Queue));
                }
                if let Some((queued_commands, queued_bytes)) =
                    self.taken.enter_from_line_occupancy(share)
                {
                    self.diagnostics
                        .queue_entered(queued_commands, queued_bytes);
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
        if self.taken.leave(share) {
            self.freed.notify_one();
        }
    }

    fn reject(&self, parcel: Box<Parcel>, timed_out: bool) {
        self.leave(Taken::share(parcel.commands, parcel.bytes.len()));
        let kind = if timed_out {
            Kind::TimedOut
        } else {
            Kind::Closed
        };
        parcel.go_back(Err(Error::unsent(kind, Stage::Queue)));
    }

    fn reject_mail(&self, mail: Mail, timed_out: bool, ending: &mut bool) {
        match mail {
            Mail::Command(parcel) => self.reject(parcel, timed_out && !*ending),
            Mail::Drain => *ending = true,
            Mail::Sweep => {}
        }
    }

    // The lane distinguishes silence from a disconnect, even for callers
    // waiting for admission. Publish the cause before waking those callers.
    const CLOSED: u8 = 1;
    const SILENT: u8 = 2;
    const PROTOCOL: u8 = 3;

    fn queue_failure(&self) -> Kind {
        match self.closed.load(Ordering::Acquire) {
            Self::SILENT => Kind::TimedOut,
            _ => Kind::Closed,
        }
    }

    fn close(&self, silent: bool) {
        let cause = if silent { Self::SILENT } else { Self::CLOSED };
        let _ = self
            .closed
            .compare_exchange(0, cause, Ordering::Release, Ordering::Relaxed);
        self.retained.close();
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
    /// Optional per-request wire reply byte limit.
    reply_limit: Option<usize>,
    /// For the last request of a batch: when that began to leave.
    ends_batch: Option<Instant>,
}

/// How many batches may be on their way.
///
/// Batches that wait for each other at Redis are better one larger batch, and
/// a batch that waits here while others travel only loses time.  What tells
/// the two apart is how long an answer takes beside the quickest one lately:
/// about as long, and the batches only travel, so more of them may go; much
/// longer, and they queue at Redis, or it syncs its disk for each.  A road
/// that is slow now and then delays some, a queue delays all, so the
/// quickest of a few in a row speaks for them.
struct Distance {
    batches: usize,
    least: usize,
    most: usize,
    /// The quickest answer in this period and in the one before.
    quickest: [Duration; 2],
    period: Instant,
    /// The same for the last few, how many these are, and whether another
    /// batch had to wait for one of them.
    lately: Duration,
    few: u32,
    held: bool,
}

impl Distance {
    /// A road can change, so an old quickest answer is forgotten.
    const PERIOD: Duration = Duration::from_secs(10);
    /// Nearer than this there is nothing to gain.
    const NEAR: Duration = Duration::from_micros(250);
    const FEW: u32 = 4;

    fn new(config: SharedConfig) -> Self {
        Self {
            batches: config.batches,
            least: config.batches,
            most: config.far_batches,
            quickest: [Duration::MAX; 2],
            period: Instant::now(),
            lately: Duration::MAX,
            few: 0,
            held: false,
        }
    }

    /// A batch was answered.  `held` if another one had to wait for that.
    fn answered(&mut self, now: Instant, took: Duration, held: bool) {
        self.lately = self.lately.min(took);
        self.held |= held;
        self.few += 1;
        if self.few < Self::FEW {
            return;
        }
        let lately = std::mem::replace(&mut self.lately, Duration::MAX);
        let held = std::mem::take(&mut self.held);
        self.few = 0;
        if now.saturating_duration_since(self.period) > Self::PERIOD {
            self.period = now;
            self.quickest = [Duration::MAX, self.quickest[0]];
        }
        self.quickest[0] = self.quickest[0].min(lately);
        let quickest = self.quickest[0].min(self.quickest[1]);
        if lately > quickest + quickest / 2 {
            self.batches = (self.batches / 2).max(self.least);
        } else if held && quickest > Self::NEAR && lately < quickest + quickest / 4 {
            self.batches = (self.batches + self.batches.div_ceil(2)).min(self.most);
        }
    }
}

/// The task that owns the connection.
struct Driver<S> {
    stream: S,
    mailbox: UnboundedReceiver<Mail>,
    publishers: Arc<Publishers>,
    room: Arc<Room>,
    config: SharedConfig,
    /// Room for what comes out of the mailbox in one step.
    arrived: Vec<Mail>,
    waiting: VecDeque<Box<Parcel>>,
    owed: VecDeque<Owed>,
    batches: usize,
    distance: Distance,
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
    /// No more commands can join the waiting queue.
    ending: bool,
    /// How the connection ended.
    ended: Option<Result<(), Kind>>,
    #[cfg(test)]
    before_sweep: Option<Box<dyn FnOnce() + Send>>,
    #[cfg(test)]
    before_dispatch: Option<Box<dyn FnOnce() + Send>>,
    #[cfg(test)]
    pending_at: Option<usize>,
}

/// Most that is taken from the mailbox in one step.
const ARRIVED: usize = 64;
/// A batch's buffer with more room than this is not kept.
const KEPT_OUT: usize = 32 * 1024;
/// Most room made for the rest of a value before that has come.
pub(crate) const AHEAD: usize = 64 * 1024;
/// The rest of an answer that is read without a stop in between.
const STRAIGHT: usize = 4 * 1024;

/// Room for `more` bytes.  A small buffer gets just that, as what is asked
/// for is what the answer will need, and a large one grows by its double.
#[inline]
pub(crate) fn make_room(bytes: &mut Vec<u8>, more: usize) {
    if bytes.capacity() - bytes.len() < more {
        if bytes.len() + more <= 2 * AHEAD {
            bytes.reserve_exact(more);
        } else {
            bytes.reserve(more);
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Driver<S> {
    fn pair(stream: S, config: SharedConfig) -> (Shared, Self) {
        let (sender, mailbox) = unbounded_channel();
        let publishers = Arc::new(Publishers::default());
        let diagnostics = Diagnostics::new(config);
        let room = Arc::new(Room::new(
            config,
            Arc::downgrade(&publishers),
            diagnostics.inner(),
        ));
        diagnostics.inner().watch_room(Arc::downgrade(&room));
        let shared = Shared {
            mailbox: sender,
            room: Arc::clone(&room),
            config,
            diagnostics,
        };
        let driver = Self {
            stream,
            mailbox,
            publishers,
            room,
            config,
            arrived: Vec::new(),
            waiting: VecDeque::new(),
            owed: VecDeque::new(),
            batches: 0,
            distance: Distance::new(config),
            out: Vec::new(),
            written: 0,
            unflushed: false,
            input: Box::default(),
            scanner: Scanner::new(config.reply),
            silent: None,
            earliest: None,
            timer: Box::pin(sleep_until(Instant::now())),
            armed: None,
            ending: false,
            ended: None,
            #[cfg(test)]
            before_sweep: None,
            #[cfg(test)]
            before_dispatch: None,
            #[cfg(test)]
            pending_at: None,
        };
        (shared, driver)
    }

    /// Everything that can go on now.  `Ready` ends the connection.
    fn step(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Kind>> {
        loop {
            self.collect(context);
            // Ready I/O can keep this loop running without polling the timer.
            self.room.check_drain()?;
            if self.out.is_empty()
                && self.batches < self.distance.batches
                && !self.waiting.is_empty()
            {
                // What is here already would be taken for the next answer.
                if self.owed.is_empty()
                    && let Poll::Ready(why) = unasked(&mut self.stream, context)
                {
                    return Poll::Ready(Err(why));
                }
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
                && self.batches < self.distance.batches
                && !self.waiting.is_empty();
            if !(read || wrote && more) {
                break;
            }
        }
        // Keep promoted scratch while a pipeline can still use it. A drained
        // driver can allocate the small input on the next ordinary read.
        if self.input.len() > FIRST_INPUT
            && self.owed.is_empty()
            && self.waiting.is_empty()
            && self.out.is_empty()
        {
            crate::recycle::return_read_scratch(std::mem::take(&mut self.input));
        }
        self.keep_time(context)
    }

    /// Take what callers have put into the mailbox.
    fn collect(&mut self, context: &mut Context<'_>) {
        let mut left = false;
        let mut freed = 0;
        loop {
            match self
                .mailbox
                .poll_recv_many(context, &mut self.arrived, ARRIVED)
            {
                Poll::Ready(0) => {
                    self.ending = true;
                    break;
                }
                Poll::Ready(_) => {}
                Poll::Pending => break,
            }
            for mail in self.arrived.drain(..) {
                let parcel = match mail {
                    Mail::Sweep => {
                        left = true;
                        continue;
                    }
                    Mail::Drain => {
                        // Keep receiving so an earlier deadline can wake us.
                        self.ending = true;
                        self.room.drain_notice.hear();
                        continue;
                    }
                    Mail::Command(parcel) => parcel,
                };
                if self.ending {
                    freed += Taken::share(parcel.commands, parcel.bytes.len());
                    parcel.go_back(Err(Error::unsent(Kind::Closed, Stage::Queue)));
                    continue;
                }
                // Its cancellation may have shared an earlier notification
                // after that poll stopped receiving but before left.hear().
                if parcel.abandoned() {
                    freed += Taken::share(parcel.commands, parcel.bytes.len());
                    continue;
                }
                if self.earliest.is_none_or(|due| parcel.deadline < due) {
                    self.earliest = Some(parcel.deadline);
                }
                self.waiting.push_back(parcel);
            }
        }
        if left {
            #[cfg(test)]
            if let Some(hook) = self.before_sweep.take() {
                hook();
            }
            self.room.left.hear();
            self.waiting.retain(|parcel| {
                let stays = !parcel.abandoned();
                if !stays {
                    freed += Taken::share(parcel.commands, parcel.bytes.len());
                }
                stays
            });
        }
        if freed > 0 {
            self.room.leave(freed);
        }
    }

    /// Claim each request separately, keeping its commands together.
    fn gather(&mut self) {
        let mut started = None;
        let (mut commands, mut freed) = (0usize, 0u64);
        let mut batch_hint: Option<Option<NonZeroUsize>> = None;
        let mut expected_reply_bytes = 0usize;
        while let Some(next) = self.waiting.front() {
            let size = next.bytes.len();
            let abandoned = next.abandoned();
            if !abandoned && commands > 0 {
                let next_hint = next.read_batch_hint;
                let hint_mismatch =
                    batch_hint.is_some_and(|hint| hint.is_some() != next_hint.is_some());
                let owner_read =
                    batch_hint.is_some_and(|hint| hint.is_some()) && next_hint.is_some();
                let next_reply_bytes = next_hint.map_or(0, NonZeroUsize::get);
                let owner_commands_full = owner_read
                    && commands.saturating_add(next.commands)
                        > self
                            .config
                            .batch_commands
                            .min(self.config.reply.values.max(1));
                let owner_reply_full = owner_read
                    && expected_reply_bytes.saturating_add(next_reply_bytes)
                        > self.config.reply.bytes.max(1);
                let full = self.out.len() + size > self.config.batch_bytes
                    || commands + next.commands > self.config.batch_commands
                    || hint_mismatch
                    || owner_commands_full
                    || owner_reply_full;
                if full && next.deadline > Instant::now() {
                    break;
                }
            }
            let Some(mut parcel) = self.waiting.pop_front() else {
                break;
            };
            freed += Taken::share(parcel.commands, size);
            if abandoned {
                continue;
            }
            #[cfg(test)]
            if let Some(hook) = self.before_dispatch.take() {
                hook();
            }
            let now = Instant::now();
            let deadline = self.room.until(parcel.deadline);
            if deadline <= now {
                parcel.go_back(Err(Error::unsent(Kind::TimedOut, Stage::Queue)));
                continue;
            }
            // Withdrawal may have won since the earlier abandonment check.
            if !parcel.set_sent() {
                continue;
            }
            if commands == 0 {
                batch_hint = Some(parcel.read_batch_hint);
            }
            if let Some(hint) = parcel.read_batch_hint {
                expected_reply_bytes = expected_reply_bytes.saturating_add(hint.get());
            }
            started.get_or_insert(now);
            commands += parcel.commands;
            if commands == parcel.commands
                && (size > self.config.batch_bytes
                    || size > 256
                        && self.out.is_empty()
                        && self.out.capacity() == parcel.bytes.capacity())
            {
                // A lone request can travel in its own reusable buffer.
                std::mem::swap(&mut self.out, &mut parcel.bytes);
            } else {
                extend_short(&mut self.out, &parcel.bytes);
            }
            parcel.bytes.clear();
            let reply_limit = parcel.reply_limit;
            self.owed.push_back(Owed {
                left: parcel.commands,
                parcel: Some(parcel),
                reply_limit,
                ends_batch: None,
            });
        }
        if freed > 0 {
            self.room.leave(freed);
        }
        if let Some(now) = started {
            if let Some(last) = self.owed.back_mut() {
                last.ends_batch = Some(now);
            }
            self.batches += 1;
            self.room.diagnostics.set_batches(self.batches);
            if self.silent.is_none() {
                self.set_silent(Some(now));
            }
        }
    }

    /// Whether a batch has gone out whole.
    fn write(&mut self, context: &mut Context<'_>) -> Result<bool, Kind> {
        while self.written < self.out.len() {
            self.room.check_drain()?;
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
            self.room.check_drain()?;
            // In-memory Redis has no fsync stall, so flush as soon as the
            // gathered bytes are written rather than waiting for another turn.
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
            self.room.check_drain()?;
            let (count, room) = match self.read_once(context) {
                Poll::Ready(read) => read?,
                Poll::Pending => return Ok(any),
            };
            any = true;
            if count < room {
                // Most likely all of it.  The next look costs a system call
                // unless the stream knows better, and there is work to hand
                // on first.
                return Ok(true);
            }
        }
    }

    /// One look at the stream: how many bytes came, and how many could have.
    fn read_once(&mut self, context: &mut Context<'_>) -> Poll<Result<(usize, usize), Kind>> {
        let alone = self.owed.len() == 1;
        if let Some(owed) = self.owed.front_mut()
            && owed.reply_limit.is_none()
            && let Some(parcel) = owed.parcel.as_mut()
        {
            // A long rest of an answer goes straight to where it belongs, and
            // so does any if that has much room.  What comes after it is
            // handed on from there.
            let before = parcel.bytes.len();
            let left = self.scanner.likely_left().min(AHEAD);
            let required = before.saturating_add(left);
            if alone
                && required > LOOSE_BUFFER
                && parcel.bytes.capacity() < required
                && let Some(mut large) = crate::recycle::take_large(required)
            {
                if before > 0 {
                    large.extend_from_slice(&parcel.bytes);
                }
                std::mem::swap(&mut parcel.bytes, &mut large);
            }
            if before > 0 && left >= STRAIGHT {
                make_room(&mut parcel.bytes, left);
            }
            let room = parcel.bytes.capacity() - before;
            if alone && room >= FIRST_BUFFER || room >= BUSY_INPUT || before > 0 && left >= STRAIGHT
            {
                let read = pin!(self.stream.read_buf(&mut parcel.bytes));
                return Poll::Ready(match ready!(read.poll(context)) {
                    Ok(0) => Err(Kind::Closed),
                    Ok(count) => self
                        .answer_in_place(before)
                        .map(|()| (count, room))
                        .map_err(Kind::Protocol),
                    Err(error) => Err(broken(&error)),
                });
            }
        }
        if self.owed.is_empty() {
            // Nothing should come but the end, and that needs no buffer.
            return Poll::Ready(Err(ready!(unasked(&mut self.stream, context))));
        }
        if self.input.is_empty() {
            self.input = crate::recycle::take_read_scratch(FIRST_INPUT);
        }
        let mut buffer = ReadBuf::new(&mut self.input);
        if let Err(error) = ready!(Pin::new(&mut self.stream).poll_read(context, &mut buffer)) {
            return Poll::Ready(Err(broken(&error)));
        }
        let count = buffer.filled().len();
        if count == 0 {
            return Poll::Ready(Err(Kind::Closed));
        }
        let mut input = std::mem::take(&mut self.input);
        let room = input.len();
        let answered = self.answer(&input[..count]);
        if count == room && room < BUSY_INPUT {
            crate::recycle::return_read_scratch(input);
            input = crate::recycle::take_read_scratch(BUSY_INPUT);
        }
        self.input = input;
        Poll::Ready(answered.map(|()| (count, room)).map_err(Kind::Protocol))
    }

    // A ready read can win the poll against an already due timer. Consume
    // the bytes for alignment but never confirm an expired operation.
    fn deliver(&self, mut parcel: Box<Parcel>, now: Instant) {
        let drain = self.room.drain.load(Ordering::Acquire);
        let timed_out = if drain == u64::MAX {
            parcel.deadline <= now
        } else {
            self.room.until(parcel.deadline) <= Instant::now()
        };
        let outcome = if timed_out {
            Err(Error::unanswered(Kind::TimedOut))
        } else {
            Ok(())
        };
        if outcome.is_ok() {
            parcel.deadline = now;
        }
        parcel.go_back(outcome);
    }

    /// Give each caller its part of what has come.
    fn answer(&mut self, mut rest: &[u8]) -> Result<(), Violation> {
        let mut completed = None;
        while !rest.is_empty() {
            let owed = self.owed.front_mut().ok_or(Violation::Unasked)?;
            let (here, whole) = match self.scanner.scan(rest, owed.left)? {
                Scan::Whole(end) => (end, true),
                Scan::More => (rest.len(), false),
            };
            let (part, after) = rest.split_at(here);
            rest = after;
            if let Some(parcel) = &mut owed.parcel {
                if let Some(limit) = owed.reply_limit {
                    let next_len = parcel.bytes.len().saturating_add(part.len());
                    let min_total = if whole {
                        next_len
                    } else {
                        next_len.saturating_add(self.scanner.min_remaining())
                    };
                    if next_len > limit || min_total > limit {
                        parcel.bytes.clear();
                        if let Some(parcel) = owed.parcel.take() {
                            parcel.go_back(Err(Error::unanswered(Kind::TooLarge)));
                        }
                    } else {
                        let likely = if whole {
                            part.len().saturating_mul(owed.left - 1)
                        } else {
                            self.scanner.likely_left()
                        };
                        let before = parcel.bytes.len();
                        let want = (part.len() + likely.min(AHEAD)).min(limit - parcel.bytes.len());
                        let required = before.saturating_add(want);
                        if required > LOOSE_BUFFER
                            && parcel.bytes.capacity() < required
                            && let Some(mut large) = crate::recycle::take_large(required)
                        {
                            if before > 0 {
                                large.extend_from_slice(&parcel.bytes);
                            }
                            std::mem::swap(&mut parcel.bytes, &mut large);
                        }
                        make_room(&mut parcel.bytes, want);
                        extend_short(&mut parcel.bytes, part);
                    }
                } else {
                    // In one step what it will most likely need, or its next
                    // pieces would each make it grow.
                    let likely = if whole {
                        part.len().saturating_mul(owed.left - 1)
                    } else {
                        self.scanner.likely_left()
                    };
                    let before = parcel.bytes.len();
                    let want = part.len() + likely.min(AHEAD);
                    let required = before.saturating_add(want);
                    if required > LOOSE_BUFFER
                        && parcel.bytes.capacity() < required
                        && let Some(mut large) = crate::recycle::take_large(required)
                    {
                        if before > 0 {
                            large.extend_from_slice(&parcel.bytes);
                        }
                        std::mem::swap(&mut parcel.bytes, &mut large);
                    }
                    make_room(&mut parcel.bytes, want);
                    extend_short(&mut parcel.bytes, part);
                }
            }
            if !whole {
                break;
            }
            owed.left -= 1;
            let last = owed.left == 0;
            let now = *completed.get_or_insert_with(Instant::now);
            if last && let Some(parcel) = self.settle(now) {
                self.deliver(parcel, now);
            }
        }
        self.progress(completed);
        Ok(())
    }

    /// The same for what was read into the first request's own buffer, from
    /// `at` on.
    fn answer_in_place(&mut self, mut at: usize) -> Result<(), Violation> {
        let mut completed = None;
        while let Some(owed) = self.owed.front_mut()
            && let Some(parcel) = &owed.parcel
            && at < parcel.bytes.len()
        {
            let Scan::Whole(end) = self.scanner.scan(&parcel.bytes[at..], owed.left)? else {
                break;
            };
            at += end;
            owed.left -= 1;
            let last = owed.left == 0;
            let now = *completed.get_or_insert_with(Instant::now);
            if last && let Some(mut parcel) = self.settle(now) {
                self.progress(completed);
                let others = self.answer(&parcel.bytes[at..]);
                parcel.bytes.truncate(at);
                self.deliver(parcel, now);
                return others;
            }
        }
        self.progress(completed);
        Ok(())
    }

    /// The first request has all its answers.
    fn settle(&mut self, now: Instant) -> Option<Box<Parcel>> {
        self.scanner.renew();
        let owed = self.owed.pop_front()?;
        if let Some(left) = owed.ends_batch {
            let held = self.batches >= self.distance.batches && !self.waiting.is_empty();
            let took = now.saturating_duration_since(left);
            self.distance.answered(now, took, held);
            self.batches -= 1;
            self.room.diagnostics.set_batches(self.batches);
        }
        owed.parcel
    }

    /// An answer completed at `now`, so the silence begins anew.
    fn progress(&mut self, now: Option<Instant>) {
        if now.is_some() {
            self.set_silent(now.filter(|_| !self.owed.is_empty()));
        }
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
            let drain = self.room.drain_deadline();
            let due = [self.earliest, silence_ends, drain]
                .into_iter()
                .flatten()
                .min();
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
                self.room.diagnostics.stalled();
                return Poll::Ready(Err(Kind::TimedOut));
            }
            if drain.is_some_and(|end| end <= now) {
                return Poll::Ready(Err(Kind::TimedOut));
            }
            self.expire(now);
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
            if owed
                .parcel
                .as_ref()
                .is_some_and(|parcel| parcel.deadline <= now)
            {
                if let Some(parcel) = owed.parcel.take() {
                    let completed = parcel.commands.saturating_sub(owed.left);
                    parcel.go_back(Err(
                        Error::unanswered(Kind::TimedOut).with_completed(completed)
                    ));
                }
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
                freed += Taken::share(parcel.commands, parcel.bytes.len());
                parcel.go_back(Err(Error::unsent(Kind::TimedOut, Stage::Queue)));
            } else {
                later(parcel.deadline);
                self.waiting.push_back(parcel);
            }
        }
        if freed > 0 {
            self.room.leave(freed);
        }
        self.earliest = earliest;
    }

    /// A quiet connection keeps little.
    fn rest(&mut self) {
        crate::recycle::trim_large();
        self.input = Box::default();
        crate::recycle::trim_read_scratch();
        if self.out.is_empty() {
            self.out = Vec::new();
        }
        self.arrived = Vec::new();
        self.waiting.shrink_to(8);
        self.owed.shrink_to(8);
    }
}

impl<S> Driver<S> {
    /// The connection is over: tell everybody how far they came.  Pending
    /// while a caller is between its place in the mailbox and its parcel in
    /// it, or that parcel would lie there and the caller wait for ever.
    fn end(&mut self, ended: &Result<(), Kind>, context: &mut Context<'_>) -> Poll<()> {
        if matches!(ended, Err(Kind::Protocol(_))) {
            self.room.closed.store(Room::PROTOCOL, Ordering::Release);
        }
        let timed_out = matches!(ended, Err(Kind::TimedOut));
        self.room.close(timed_out);
        self.room.diagnostics.reconnect();
        self.room.diagnostics.set_batches(0);
        self.mailbox.close();
        let why = ended.clone().err().unwrap_or(Kind::Closed);
        for owed in self.owed.drain(..) {
            if let Some(parcel) = owed.parcel {
                let completed = parcel.commands.saturating_sub(owed.left);
                parcel.go_back(Err(Error::unanswered(why.clone()).with_completed(completed)));
            }
        }
        // Admission may already say Closed because a drain started. Work
        // ahead of its cutoff still needs the actual timeout classification.
        for parcel in self.waiting.drain(..) {
            self.room.reject(parcel, timed_out);
        }
        loop {
            // Model a publisher paused inside send with this many messages
            // still behind the gap, including the one being published.
            #[cfg(test)]
            if self.pending_at == Some(self.mailbox.len()) {
                self.pending_at = None;
                return Poll::Pending;
            }
            let Some(mail) = ready!(poll_last(&mut self.mailbox, context)) else {
                break;
            };
            self.room.reject_mail(mail, timed_out, &mut self.ending);
        }
        self.room.finish(ended.clone());
        Poll::Ready(())
    }
}

impl<S> Drop for Driver<S> {
    fn drop(&mut self) {
        crate::recycle::return_read_scratch(std::mem::take(&mut self.input));
        if self.room.outcome.get().is_some() {
            return;
        }
        // If poll_last yielded, the commands may already have received an
        // error. Keep that cause. Only completed cleanup can confirm success.
        let ended = Err(match self.ended.take() {
            Some(Err(kind)) => kind,
            Some(Ok(())) | None => Kind::Closed,
        });
        // Shutdown can skip end() entirely. Reject everything ready, even
        // if the task has spent its budget. Never wait for a paused sender.
        let done = pin!(unconstrained(poll_fn(|cx| self.end(&ended, cx))))
            .poll(&mut Context::from_waker(Waker::noop()));
        if done.is_pending() {
            // Preserve the position relative to the drain notice. Our own
            // strong reference keeps the handoff alive even if the sender
            // finishes between the pending poll and this store.
            let (_, empty) = unbounded_channel();
            let _ = self.publishers.0.set(Remaining {
                mailbox: std::mem::replace(&mut self.mailbox, empty),
                room: Arc::clone(&self.room),
                timed_out: matches!(ended, Err(Kind::TimedOut)),
                ending: self.ending,
            });
            self.room.finish(ended);
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Future for Driver<S> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        let ended = match self.ended.take() {
            Some(ended) => ended,
            None => ready!(self.step(context)),
        };
        let done = self.end(&ended, context);
        self.ended = Some(ended);
        done
    }
}

/// The next one in a mailbox that is closed, or `None` when no more can come.
///
/// Until the last publisher leaves, `try_recv` can find nothing between
/// its permission and its message.  That message would lie there for as long
/// as anybody has a sender.
fn poll_last<T>(mailbox: &mut UnboundedReceiver<T>, context: &mut Context<'_>) -> Poll<Option<T>> {
    mailbox.poll_recv(context)
}

#[cfg(test)]
mod schedules;

#[cfg(test)]
mod tests {
    use std::{sync::Barrier, task::Waker, thread};

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn promoted_input_is_released_after_the_pipeline_drains() {
        use tokio::io::{AsyncWriteExt, duplex};

        let (io, mut peer) = duplex(BUSY_INPUT);
        let (shared, mut driver) = Driver::pair(io, SharedConfig::default());
        let end = Instant::now() + Duration::from_millis(100);
        let mut first = pin!(shared.run(Request::new("GET").arg("test"), end));
        let mut next = pin!(shared.run(Request::new("PING"), end));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(first.as_mut().poll(&mut cx).is_pending());
        assert!(next.as_mut().poll(&mut cx).is_pending());
        assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
        assert_eq!(driver.owed.len(), 2);
        assert_eq!(driver.input.len(), FIRST_INPUT);

        let payload = vec![b'x'; 2 * FIRST_INPUT];
        let mut response = format!("${}\r\n", payload.len()).into_bytes();
        response.extend_from_slice(&payload);
        response.extend_from_slice(b"\r\n");
        peer.write_all(&response[..FIRST_INPUT]).await.unwrap();
        assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
        assert!(first.as_mut().poll(&mut cx).is_pending());
        assert_eq!(driver.input.len(), BUSY_INPUT);

        peer.write_all(&response[FIRST_INPUT..]).await.unwrap();
        assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
        let Poll::Ready(Ok(first)) = first.poll(&mut cx) else {
            panic!("fragmented reply still pending");
        };
        assert!(matches!(first.value(), Value::Bulk(bytes) if bytes == payload));
        assert_eq!(driver.owed.len(), 1);
        assert_eq!(driver.input.len(), BUSY_INPUT);

        peer.write_all(b"+PONG\r\n").await.unwrap();
        assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
        let Poll::Ready(Ok(next)) = next.poll(&mut cx) else {
            panic!("second reply still pending");
        };
        assert!(matches!(next.value(), Value::Status(b"PONG")));
        assert!(driver.owed.is_empty());
        assert!(driver.input.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn in_place_budget_is_for_one_request_even_with_a_neighbour() {
        use tokio::io::{AsyncWriteExt, duplex};

        const ANSWERS: &[u8] = b":1\r\n:22\r\n*1\r\n$-1\r\n";
        for (bytes, values, response, split) in [
            (4, 4, &ANSWERS[..4], 0),
            (9, 4, &ANSWERS[..9], 0),
            // Split immediately before the ninth-byte LF. Finishing that
            // value leaves either two bytes or no slots for later replies.
            (11, 4, &ANSWERS[..9], 8),
            (32, 2, b"*1\r\n$-1\r\n", 8),
            (ANSWERS.len(), 4, ANSWERS, 0),
            (ANSWERS.len(), 4, ANSWERS, 8),
        ] {
            // Start each manual poll sequence with fresh cooperative budget.
            tokio::task::yield_now().await;
            // The request fits the batch. Its cleared parcel keeps enough
            // room for read_once to take the answer in place.
            let (io, mut peer) = duplex(2 * BUSY_INPUT);
            let (shared, mut driver) = Driver::pair(
                io,
                SharedConfig {
                    batch_bytes: 2 * BUSY_INPUT,
                    reply: ReplyLimits {
                        bytes,
                        values,
                        ..ReplyLimits::default()
                    },
                    ..SharedConfig::default()
                },
            );
            let end = Instant::now() + Duration::from_millis(100);
            let first = Request::new("ECHO")
                .arg(vec![b'x'; BUSY_INPUT])
                .and("PING")
                .and("PING");
            let mut first = pin!(shared.run(first, end));
            let mut next = pin!(shared.run(Request::new("PING"), end));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(first.as_mut().poll(&mut cx).is_pending());
            assert!(next.as_mut().poll(&mut cx).is_pending());
            assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
            assert_eq!(driver.owed.len(), 2);
            assert!(driver.input.is_empty());
            let mut sent = vec![0; 2 * BUSY_INPUT];
            let count = peer.read(&mut sent).await.unwrap();
            assert!(sent[..count].ends_with(&b"*1\r\n$4\r\nPING\r\n".repeat(3)));

            if split != 0 {
                peer.write_all(&response[..split]).await.unwrap();
                assert!(Pin::new(&mut driver).poll(&mut cx).is_pending());
                assert!(driver.input.is_empty());
                assert_eq!(driver.owed.len(), 2);
                assert!(first.as_mut().poll(&mut cx).is_pending());
                assert!(next.as_mut().poll(&mut cx).is_pending());
            }
            let complete = response == ANSWERS;
            let mut input = response[split..].to_vec();
            if complete {
                input.extend_from_slice(b":333333\r\n");
            }
            peer.write_all(&input).await.unwrap();
            assert_eq!(Pin::new(&mut driver).poll(&mut cx).is_pending(), complete);
            let Poll::Ready(first) = first.poll(&mut cx) else {
                panic!("pipeline still pending")
            };
            let Poll::Ready(next) = next.poll(&mut cx) else {
                panic!("neighbour still pending")
            };
            if complete {
                let reply = first.unwrap();
                let mut values = reply.values();
                assert!(matches!(values.next(), Some(Value::Integer(1))));
                assert!(matches!(values.next(), Some(Value::Integer(22))));
                let Some(Value::Array(mut last)) = values.next() else {
                    panic!("last reply")
                };
                assert!(matches!(last.next(), Some(Value::Null)));
                assert!(last.next().is_none() && values.next().is_none());
                assert!(matches!(next.unwrap().value(), Value::Integer(333333)));
            } else {
                assert!(shared.protocol_failed());
                for error in [first.unwrap_err(), next.unwrap_err()] {
                    assert_eq!(error.kind(), &Kind::Protocol(Violation::Limit));
                    assert_eq!(error.sent(), Sent::Unknown);
                }
            }
        }
    }

    /// Threads send as fast as they can while the mailbox closes.  Whatever
    /// was accepted must come out.  With `try_recv` in [`poll_last`] a message
    /// is lost in one round of 25 when optimized and one of some hundred here.
    #[test]
    fn nothing_accepted_stays_in_a_closed_mailbox() {
        const SENDERS: usize = 6;
        for round in 0..300 {
            let (sender, mut mailbox) = unbounded_channel();
            let gate = Barrier::new(SENDERS + 1);
            let (sent, received) = thread::scope(|scope| {
                let senders: Vec<_> = (0..SENDERS)
                    .map(|_| {
                        scope.spawn(|| {
                            gate.wait();
                            (0..).take_while(|_| sender.send(()).is_ok()).count()
                        })
                    })
                    .collect();
                gate.wait();
                for _ in 0..round % 40 * 50 {
                    std::hint::spin_loop();
                }
                mailbox.close();
                let mut context = Context::from_waker(Waker::noop());
                let mut received = 0;
                loop {
                    match poll_last(&mut mailbox, &mut context) {
                        Poll::Ready(Some(())) => received += 1,
                        Poll::Ready(None) => break,
                        Poll::Pending => thread::yield_now(),
                    }
                }
                let sent = senders.into_iter().map(|sender| sender.join().unwrap());
                (sent.sum::<usize>(), received)
            });
            assert_eq!(sent, received, "round {round}");
        }
    }

    #[test]
    fn the_largest_limits_do_not_run_into_each_other() {
        let taken = Taken::new(Taken::COMMANDS, Taken::BYTES);
        let all = Taken::share(1, Taken::BYTES);
        assert!(taken.enter(all));
        assert!(!taken.enter(all) && !taken.enter(Taken::share(1, 1)));
        assert!(taken.enter(Taken::share(Taken::COMMANDS - 1, 0)));
        assert!(!taken.enter(Taken::share(1, 0)));
        assert!(!taken.leave(all));
        assert!(taken.enter(all));
    }
}
