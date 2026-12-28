//! One connection that one caller has alone.
//!
//! There is no task behind it: a request is written and its answer read in
//! the caller's own turn, in one buffer.  A line whose answer nobody waited
//! for, or that is still inside a transaction, says so and is not used again.

use std::{
    future::{Future, poll_fn},
    pin::{Pin, pin},
    task::{Context, Poll, Waker, ready},
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    task::unconstrained,
    time::{Instant, timeout_at},
};

use crate::{
    error::{Error, Kind, Sent, Stage, Violation, broken},
    reply::{ReplyLimits, Scan, Scanner, Value, Values},
    request::{Parcel, Place, Reply, Request},
    shared::{AHEAD, make_room},
};

/// Least room for one look at the stream.
const LOOK: usize = 512;
/// Short transaction pipelines keep one command tag per position on the stack.
const INLINE: usize = 16;

/// A transaction subsumes any preceding watch. Only its own terminal
/// reply can end both, even if commands in the meantime failed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Open {
    #[default]
    None,
    Watch,
    Multi,
}

#[derive(Clone, Copy)]
enum Control {
    Other,
    Watch,
    Multi,
    Unwatch,
    Discard,
    Exec,
}

impl Control {
    fn of(command: Value<'_>) -> Self {
        let Value::Array(mut words) = command else {
            return Self::Other;
        };
        let Some(Value::Bulk(name)) = words.next() else {
            return Self::Other;
        };
        if name.eq_ignore_ascii_case(b"WATCH") {
            Self::Watch
        } else if name.eq_ignore_ascii_case(b"MULTI") {
            Self::Multi
        } else if name.eq_ignore_ascii_case(b"UNWATCH") {
            Self::Unwatch
        } else if name.eq_ignore_ascii_case(b"DISCARD") {
            Self::Discard
        } else if name.eq_ignore_ascii_case(b"EXEC") {
            Self::Exec
        } else {
            Self::Other
        }
    }
}

impl Open {
    fn after(self, command: Control, reply: Value<'_>) -> Self {
        match (command, reply) {
            // Keep the conservative treatment of an attempted start. An
            // unexpected reply must not make an open connection reusable.
            (Control::Multi, _) => Self::Multi,
            (Control::Watch, _) if self != Self::Multi => Self::Watch,
            (Control::Unwatch, Value::Status(b"OK")) if self != Self::Multi => Self::None,
            (Control::Discard, Value::Status(b"OK")) => Self::None,
            (Control::Exec, Value::Array(_) | Value::NullArray) => Self::None,
            (Control::Exec, Value::Error(line)) if line.code() == Some("EXECABORT") => Self::None,
            // An error or QUEUED is no evidence that anything ended.
            _ => self,
        }
    }
}

pub(crate) struct Line<S> {
    stream: S,
    scanner: Scanner,
    /// From the first byte of a request until its last answer.
    busy: bool,
    open: Open,
}

impl<S> Line<S> {
    pub(crate) fn new(stream: S, limits: ReplyLimits) -> Self {
        Self {
            stream,
            scanner: Scanner::new(limits),
            busy: false,
            open: Open::default(),
        }
    }

    pub(crate) fn into_stream(self) -> S {
        self.stream
    }

    pub(crate) fn limit(&mut self, limits: ReplyLimits) {
        self.scanner = Scanner::new(limits);
    }

    /// Whether the next caller can have it as if it were new.
    pub(crate) fn is_clean(&self) -> bool {
        !self.busy && self.open == Open::None
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Line<S> {
    /// Whether nothing has come that nobody asked for, the end of the
    /// connection included.
    pub(crate) fn is_quiet(&mut self) -> bool {
        let mut context = Context::from_waker(Waker::noop());
        !self.busy && unasked(&mut self.stream, &mut context).is_pending()
    }

    /// Send `request` once and wait for its answer, until `deadline`.  If the
    /// future is dropped before that, the line is of no more use.
    pub(crate) async fn run(
        &mut self,
        request: Request,
        most: Place,
        deadline: Instant,
        stage: Stage,
    ) -> Result<Reply, Error> {
        let place = request.place();
        if place > most {
            let why = "the command does not belong on this connection";
            return Err(Error::unsent(Kind::Refused(why), Stage::Check));
        }
        if deadline <= Instant::now() {
            return Err(Error::unsent(Kind::TimedOut, stage));
        }
        if !self.is_quiet() {
            self.busy = true;
            return Err(Error::unsent(Kind::Closed, stage));
        }
        let gone = || Error::unsent(Kind::Closed, stage);
        let mut caller = request.close().ok_or_else(gone)?;
        let parcel = caller.parcel_mut().ok_or_else(gone)?;
        let commands = parcel.commands;
        // The request buffer becomes the reply buffer. Keep only typed
        // commands, never arguments. Ordinary shared commands on a leased
        // line need no transaction work. Short groups need no allocation.
        let mut short;
        let mut long;
        let controls = if place == Place::Leased {
            let slots = if commands <= INLINE {
                short = [Control::Other; INLINE];
                &mut short[..commands]
            } else {
                // One byte per command, never more than the reply budget.
                // The scanner cannot accept more replies than that.
                long = vec![Control::Other; commands.min(self.scanner.limit())];
                long.as_mut_slice()
            };
            for (slot, command) in slots.iter_mut().zip(Values::new(&parcel.bytes, commands)) {
                *slot = Control::of(command);
            }
            slots
        } else {
            &mut [][..]
        };
        self.busy = true;
        self.scanner.renew();
        let mut turn = Turn {
            written: 0,
            flushed: false,
            early: Vec::new(),
            at: 0,
            left: commands,
        };
        let answered = timeout_at(
            deadline,
            poll_fn(|context| turn.poll(&mut self.stream, &mut self.scanner, parcel, context)),
        )
        .await
        .unwrap_or(Err(Kind::TimedOut));
        if let Err(kind) = answered {
            let sent = if turn.written == 0 {
                Sent::No
            } else {
                Sent::Unknown
            };
            return Err(Error::new(kind, stage, sent));
        }
        self.busy = false;
        for (&control, reply) in controls.iter().zip(Values::new(&parcel.bytes, commands)) {
            self.open = self.open.after(control, reply);
        }
        if commands == 1
            && parcel.bytes.first() == Some(&b'-')
            && let Some(Value::Error(line)) = Values::new(&parcel.bytes, 1).next()
        {
            let error = Error::answered(line).at(stage);
            caller.keep();
            return Err(error);
        }
        Ok(Reply::new(caller))
    }
}

/// How far one request has come.
struct Turn {
    written: usize,
    flushed: bool,
    /// Answers to the first commands that came while the last ones were still
    /// being written.  Reading them is what lets the peer go on.
    early: Vec<u8>,
    at: usize,
    left: usize,
}

impl Turn {
    fn poll<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        scanner: &mut Scanner,
        parcel: &mut Parcel,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), Kind>> {
        let bytes = &mut parcel.bytes;
        loop {
            if !self.flushed
                && let Poll::Ready(wrote) = self.write(stream, bytes, context)
            {
                wrote?;
                self.flushed = true;
                bytes.clear();
                bytes.append(&mut self.early);
            }

            // The peer can answer before the write completes. Check the
            // budget immediately, keeping the same cursor when the bytes
            // move to the parcel after flush.
            let input = if self.flushed {
                &mut *bytes
            } else {
                &mut self.early
            };
            while self.at < input.len() {
                if self.left == 0 {
                    return Poll::Ready(Err(Kind::Protocol(Violation::Unasked)));
                }
                match scanner
                    .scan(&input[self.at..], self.left)
                    .map_err(Kind::Protocol)?
                {
                    Scan::More => self.at = input.len(),
                    Scan::Whole(end) => {
                        self.at += end;
                        self.left -= 1;
                    }
                }
            }
            if self.flushed && self.left == 0 {
                return Poll::Ready(Ok(()));
            }
            make_room(input, scanner.likely_left().clamp(LOOK, AHEAD));
            ready!(look(stream, input, context))?;
        }
    }

    fn write<S: AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        bytes: &[u8],
        context: &mut Context<'_>,
    ) -> Poll<Result<(), Kind>> {
        while self.written < bytes.len() {
            let wrote = Pin::new(&mut *stream).poll_write(context, &bytes[self.written..]);
            match ready!(wrote) {
                Ok(0) => return Poll::Ready(Err(Kind::Closed)),
                Ok(count) => self.written += count,
                Err(error) => return Poll::Ready(Err(broken(&error))),
            }
        }
        let flushed = ready!(Pin::new(stream).poll_flush(context));
        Poll::Ready(flushed.map_err(|error| broken(&error)))
    }
}

/// Why a connection that owes no answer is of no more use, if it is: nothing
/// should come on it but its end.
///
/// A stream that has something says so here even when Tokio wants the task to
/// give way.  "Nothing" for that reason would let the next command leave, and
/// take what is here for its answer.
pub(crate) fn unasked<S: AsyncRead + Unpin>(
    stream: &mut S,
    context: &mut Context<'_>,
) -> Poll<Kind> {
    let mut byte = [0];
    let mut buffer = ReadBuf::new(&mut byte);
    let look = poll_fn(|context| Pin::new(&mut *stream).poll_read(context, &mut buffer));
    let read = ready!(pin!(unconstrained(look)).poll(context));
    Poll::Ready(match read {
        Ok(()) if buffer.filled().is_empty() => Kind::Closed,
        Ok(()) => Kind::Protocol(Violation::Unasked),
        Err(error) => broken(&error),
    })
}

/// One look at the stream.
fn look<S: AsyncRead + Unpin>(
    stream: &mut S,
    bytes: &mut Vec<u8>,
    context: &mut Context<'_>,
) -> Poll<Result<(), Kind>> {
    let read = pin!(stream.read_buf(bytes));
    Poll::Ready(match ready!(read.poll(context)) {
        Ok(0) => Err(Kind::Closed),
        Ok(_) => Ok(()),
        Err(error) => Err(broken(&error)),
    })
}
