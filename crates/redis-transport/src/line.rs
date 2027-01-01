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
    time::{Instant, Sleep, sleep_until},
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

/// Run `future` with a deadline, initializing its timer only when it first
/// needs to wait.
pub(crate) async fn timeout_after_pending<F: Future>(
    deadline: Instant,
    future: F,
) -> Result<F::Output, ()> {
    let mut future = pin!(future);
    let mut timer = pin!(None::<Sleep>);
    poll_fn(|context| match future.as_mut().poll(context) {
        Poll::Ready(output) => Poll::Ready(Ok(output)),
        Poll::Pending => {
            if deadline <= Instant::now() {
                return Poll::Ready(Err(()));
            }
            if timer.as_mut().as_pin_mut().is_none() {
                timer.as_mut().set(Some(sleep_until(deadline)));
            }
            if timer
                .as_mut()
                .as_pin_mut()
                .expect("sleep initialized above")
                .poll(context)
                .is_ready()
            {
                Poll::Ready(Err(()))
            } else {
                Poll::Pending
            }
        }
    })
    .await
}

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
    base_limits: ReplyLimits,
    /// Bytes read beyond a completed streaming Pub/Sub frame.
    pending: Vec<u8>,
    /// From the first byte of a request until its last answer.
    busy: bool,
    open: Open,
}

impl<S> Line<S> {
    pub(crate) fn new(stream: S, limits: ReplyLimits) -> Self {
        Self {
            stream,
            scanner: Scanner::new(limits),
            base_limits: limits,
            pending: Vec::new(),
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

    pub(crate) fn restore_limit(&mut self) {
        self.scanner = Scanner::new(self.base_limits);
    }

    /// Whether the next caller can have it as if it were new.
    pub(crate) fn is_clean(&self) -> bool {
        !self.busy && self.pending.is_empty() && self.open == Open::None
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Line<S> {
    /// Whether nothing has come that nobody asked for, the end of the
    /// connection included.
    pub(crate) fn is_quiet(&mut self) -> bool {
        let mut context = Context::from_waker(Waker::noop());
        !self.busy
            && self.pending.is_empty()
            && unasked(&mut self.stream, &mut context).is_pending()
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
        let answered = timeout_after_pending(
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

    /// Write one dedicated connection-mode command without consuming its
    /// unsolicited stream. The caller owns subsequent frame reads.
    pub(crate) async fn write_stream_command(
        &mut self,
        request: Request,
        command: &str,
        deadline: Instant,
    ) -> Result<(), Error> {
        let Some(mut caller) = request.close() else {
            return Err(Error::unsent(Kind::Closed, Stage::Reply));
        };
        let valid = caller.parcel_mut().is_some_and(|parcel| {
            if parcel.commands != 1
                || !matches!(
                    command,
                    "MONITOR"
                        | "SUBSCRIBE"
                        | "UNSUBSCRIBE"
                        | "PSUBSCRIBE"
                        | "PUNSUBSCRIBE"
                        | "SSUBSCRIBE"
                        | "SUNSUBSCRIBE"
                )
            {
                return false;
            }
            let Some(Value::Array(mut words)) = Values::new(&parcel.bytes, 1).next() else {
                return false;
            };
            let name_matches =
                matches!(words.next(), Some(Value::Bulk(name)) if name == command.as_bytes());
            let arguments_match = match command {
                "MONITOR" => words.next().is_none(),
                "SUBSCRIBE" | "PSUBSCRIBE" | "SSUBSCRIBE" => words.next().is_some(),
                _ => true,
            };
            name_matches && arguments_match
        });
        if !valid {
            caller.keep();
            return Err(Error::unsent(
                Kind::Refused("the command is not a single dedicated stream operation"),
                Stage::Check,
            ));
        }
        if self.busy {
            caller.keep();
            return Err(Error::unsent(Kind::Closed, Stage::Reply));
        }
        if deadline <= Instant::now() {
            caller.keep();
            return Err(Error::unsent(Kind::TimedOut, Stage::Reply));
        }
        let bytes = caller
            .parcel_mut()
            .map_or(&[][..], |parcel| parcel.bytes.as_slice());
        let mut written = 0;
        self.busy = true;
        let stream = &mut self.stream;
        let write = timeout_after_pending(
            deadline,
            poll_fn(|context| {
                while written < bytes.len() {
                    match Pin::new(&mut *stream).poll_write(context, &bytes[written..]) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(0)) => return Poll::Ready(Err(Kind::Closed)),
                        Poll::Ready(Ok(count)) => written += count,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(broken(&error))),
                    }
                }
                Poll::Ready(
                    ready!(Pin::new(&mut *stream).poll_flush(context))
                        .map_err(|error| broken(&error)),
                )
            }),
        )
        .await;
        let result = match write {
            Ok(Ok(())) => {
                self.busy = false;
                Ok(())
            }
            Ok(Err(kind)) => Err(Error::new(
                kind,
                Stage::Reply,
                if written == 0 {
                    Sent::No
                } else {
                    Sent::Unknown
                },
            )),
            Err(_) => Err(Error::new(
                Kind::TimedOut,
                Stage::Reply,
                if written == 0 {
                    Sent::No
                } else {
                    Sent::Unknown
                },
            )),
        };
        caller.keep();
        result
    }

    /// Write one bounded command without reading its response. SCRIPT DEBUG
    /// uses this for one EVAL/EVALSHA and for one caller-supplied LDB command;
    /// the caller then pulls each RESP2 frame with `read_stream_reply`.
    pub(crate) async fn write_debug_command(
        &mut self,
        request: Request,
        max_bytes: usize,
        eval_only: bool,
        deadline: Instant,
    ) -> Result<(), Error> {
        let mut caller = request
            .close()
            .ok_or_else(|| Error::unsent(Kind::Closed, Stage::Check))?;
        let valid = caller.parcel_mut().is_some_and(|parcel| {
            if parcel.commands != 1 || parcel.bytes.len() > max_bytes {
                return false;
            }
            if !eval_only {
                return true;
            }
            let Some(Value::Array(mut words)) = Values::new(&parcel.bytes, 1).next() else {
                return false;
            };
            matches!(words.next(), Some(Value::Bulk(name)) if
                name.eq_ignore_ascii_case(b"EVAL")
                    || name.eq_ignore_ascii_case(b"EVAL_RO")
                    || name.eq_ignore_ascii_case(b"EVALSHA")
                    || name.eq_ignore_ascii_case(b"EVALSHA_RO"))
        });
        if !valid {
            caller.keep();
            return Err(Error::unsent(
                Kind::Refused(if eval_only {
                    "debug evaluation requires one bounded Lua evaluation command"
                } else {
                    "a Lua debugger command must be one bounded request"
                }),
                Stage::Check,
            ));
        }
        if deadline <= Instant::now() {
            caller.keep();
            return Err(Error::unsent(Kind::TimedOut, Stage::Reply));
        }
        if !self.is_clean() || !self.is_quiet() {
            caller.keep();
            return Err(Error::unsent(Kind::Closed, Stage::Reply));
        }

        let bytes = caller
            .parcel_mut()
            .map_or(&[][..], |parcel| parcel.bytes.as_slice());
        let mut written = 0;
        self.busy = true;
        let stream = &mut self.stream;
        let write = timeout_after_pending(
            deadline,
            poll_fn(|context| {
                while written < bytes.len() {
                    match Pin::new(&mut *stream).poll_write(context, &bytes[written..]) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(0)) => return Poll::Ready(Err(Kind::Closed)),
                        Poll::Ready(Ok(count)) => written += count,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(broken(&error))),
                    }
                }
                Poll::Ready(
                    ready!(Pin::new(&mut *stream).poll_flush(context))
                        .map_err(|error| broken(&error)),
                )
            }),
        )
        .await;
        let result = match write {
            Ok(Ok(())) => {
                self.busy = false;
                Ok(())
            }
            Ok(Err(kind)) => {
                if written == 0 {
                    self.busy = false;
                }
                Err(Error::new(
                    kind,
                    Stage::Reply,
                    if written == 0 {
                        Sent::No
                    } else {
                        Sent::Unknown
                    },
                ))
            }
            Err(_) => {
                if written == 0 {
                    self.busy = false;
                }
                Err(Error::new(
                    Kind::TimedOut,
                    Stage::Reply,
                    if written == 0 {
                        Sent::No
                    } else {
                        Sent::Unknown
                    },
                ))
            }
        };
        caller.keep();
        result
    }

    /// Write a command whose reply is intentionally suppressed by the Redis
    /// connection mode. The caller owns the verified exclusive line and its
    /// mode state; it retires the line after a suppressed user command.
    pub(crate) async fn write_without_reply(
        &mut self,
        prefix: &[u8],
        request: Option<Request>,
        max_bytes: usize,
        deadline: Instant,
    ) -> Result<(), Error> {
        let mut request = request;
        if request
            .as_ref()
            .is_some_and(|request| request.command_count() != 1 || request.place() > Place::Leased)
        {
            return Err(Error::unsent(
                Kind::Refused("reply suppression requires one ordinary command"),
                Stage::Check,
            ));
        }
        let request_bytes = request.as_mut().map_or(0, Request::encoded_len);
        let total = prefix.len().saturating_add(request_bytes);
        if total > max_bytes {
            return Err(Error::unsent(Kind::TooLarge, Stage::Check));
        }
        if deadline <= Instant::now() {
            return Err(Error::unsent(Kind::TimedOut, Stage::Reply));
        }
        if !self.is_clean() || !self.is_quiet() {
            self.busy = true;
            return Err(Error::unsent(Kind::Closed, Stage::Reply));
        }

        let mut caller = match request {
            Some(request) => Some(
                request
                    .close()
                    .ok_or_else(|| Error::unsent(Kind::Closed, Stage::Reply))?,
            ),
            None => None,
        };
        let request_bytes = caller
            .as_mut()
            .and_then(|caller| caller.parcel_mut())
            .map_or(&[][..], |parcel| parcel.bytes.as_slice());
        let parts = [prefix, request_bytes];
        let mut part = 0;
        let mut within = 0;
        let mut written = 0;
        self.busy = true;
        let stream = &mut self.stream;
        let write = timeout_after_pending(
            deadline,
            poll_fn(|context| {
                loop {
                    while part < parts.len() && within == parts[part].len() {
                        part += 1;
                        within = 0;
                    }
                    if part == parts.len() {
                        return Poll::Ready(
                            ready!(Pin::new(&mut *stream).poll_flush(context))
                                .map_err(|error| broken(&error)),
                        );
                    }
                    match Pin::new(&mut *stream).poll_write(context, &parts[part][within..]) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(0)) => return Poll::Ready(Err(Kind::Closed)),
                        Poll::Ready(Ok(count)) => {
                            written += count;
                            within += count;
                        }
                        Poll::Ready(Err(error)) => {
                            return Poll::Ready(Err(broken(&error)));
                        }
                    }
                }
            }),
        )
        .await;
        let result = match write {
            Ok(Ok(())) => {
                self.busy = false;
                Ok(())
            }
            Ok(Err(kind)) => Err(Error::new(
                kind,
                Stage::Reply,
                if written == 0 {
                    Sent::No
                } else {
                    Sent::Unknown
                },
            )),
            Err(_) => Err(Error::new(
                Kind::TimedOut,
                Stage::Reply,
                if written == 0 {
                    Sent::No
                } else {
                    Sent::Unknown
                },
            )),
        };
        if let Some(caller) = caller {
            caller.keep();
        }
        result
    }

    /// Read exactly one bounded RESP2 value, retaining a short read-ahead for
    /// the next dedicated stream call. Canceling the read leaves the line unusable.
    pub(crate) async fn read_stream_reply(&mut self, deadline: Instant) -> Result<Vec<u8>, Error> {
        if self.busy {
            return Err(Error::unsent(Kind::Closed, Stage::Reply));
        }
        if deadline <= Instant::now() {
            return Err(Error::unanswered(Kind::TimedOut));
        }
        self.busy = true;
        self.scanner.renew();
        let mut queued = std::mem::take(&mut self.pending);
        let mut at = 0;
        let mut frame = Vec::new();
        if !queued.is_empty() {
            match self.scanner.scan(&queued, 1) {
                Ok(Scan::Whole(end)) => {
                    if end < queued.len() {
                        self.pending = queued.split_off(end);
                    }
                    self.busy = false;
                    return Ok(queued);
                }
                Ok(Scan::More) => frame = std::mem::take(&mut queued),
                Err(violation) => {
                    return Err(Error::new(
                        Kind::Protocol(violation),
                        Stage::Reply,
                        Sent::Unknown,
                    ));
                }
            }
        }
        let stream = &mut self.stream;
        let scanner = &mut self.scanner;
        let pending = &mut self.pending;
        let read = timeout_after_pending(
            deadline,
            poll_fn(|context| {
                loop {
                    if at < queued.len() {
                        let input = &queued[at..];
                        match scanner.scan(input, 1) {
                            Ok(Scan::Whole(end)) => {
                                if frame.is_empty() {
                                    if end < queued.len() {
                                        *pending = queued.split_off(end);
                                    }
                                    return Poll::Ready(Ok(std::mem::take(&mut queued)));
                                }
                                frame.extend_from_slice(&input[..end]);
                                pending.extend_from_slice(&input[end..]);
                                return Poll::Ready(Ok(std::mem::take(&mut frame)));
                            }
                            Ok(Scan::More) => {
                                if frame.is_empty() {
                                    frame = std::mem::take(&mut queued);
                                    at = 0;
                                } else {
                                    frame.extend_from_slice(input);
                                    at = queued.len();
                                }
                            }
                            Err(violation) => {
                                return Poll::Ready(Err(Kind::Protocol(violation)));
                            }
                        }
                    }

                    let mut bytes = [0; LOOK];
                    let mut buffer = ReadBuf::new(&mut bytes);
                    match Pin::new(&mut *stream).poll_read(context, &mut buffer) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(broken(&error))),
                        Poll::Ready(Ok(())) if buffer.filled().is_empty() => {
                            return Poll::Ready(Err(Kind::Closed));
                        }
                        Poll::Ready(Ok(())) => {
                            queued.clear();
                            queued.extend_from_slice(buffer.filled());
                            at = 0;
                        }
                    }
                }
            }),
        )
        .await;
        match read {
            Ok(Ok(frame)) => {
                self.busy = false;
                Ok(frame)
            }
            Ok(Err(kind)) => Err(Error::new(kind, Stage::Reply, Sent::Unknown)),
            Err(_) => Err(Error::unanswered(Kind::TimedOut)),
        }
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

#[cfg(test)]
mod tests {
    use std::{io, time::Duration};

    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn stream_reply_returns_an_exact_buffered_frame_without_copying_it() {
        let (stream, _peer) = tokio::io::duplex(64);
        let mut line = Line::new(stream, ReplyLimits::default());
        line.pending = b":1\r\n".to_vec();
        let pointer = line.pending.as_ptr();

        let reply = line
            .read_stream_reply(Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();

        assert_eq!(reply, b":1\r\n");
        assert_eq!(reply.as_ptr(), pointer);
        assert!(line.pending.is_empty());
        assert!(!line.busy);
    }

    #[tokio::test]
    async fn stream_reply_splits_a_pipelined_tail_from_the_buffered_frame() {
        let (stream, _peer) = tokio::io::duplex(64);
        let mut line = Line::new(stream, ReplyLimits::default());
        line.pending = b":1\r\n:2\r\n".to_vec();
        let pointer = line.pending.as_ptr();

        let reply = line
            .read_stream_reply(Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();

        assert_eq!(reply, b":1\r\n");
        assert_eq!(reply.as_ptr(), pointer);
        assert_eq!(line.pending, b":2\r\n");
        assert!(!line.busy);
    }

    #[tokio::test]
    async fn stream_reply_completes_a_partial_buffered_frame_from_the_socket() {
        let (stream, mut peer) = tokio::io::duplex(64);
        peer.write_all(b"\n").await.unwrap();
        let mut line = Line::new(stream, ReplyLimits::default());
        line.pending = b":123\r".to_vec();

        let reply = line
            .read_stream_reply(Instant::now() + Duration::from_secs(1))
            .await
            .unwrap();

        assert_eq!(reply, b":123\r\n");
        assert!(line.pending.is_empty());
        assert!(!line.busy);
    }

    #[tokio::test]
    async fn expired_stream_reply_deadline_does_not_set_busy() {
        let (stream, _peer) = tokio::io::duplex(64);
        let mut line = Line::new(stream, ReplyLimits::default());

        let error = line
            .read_stream_reply(Instant::now() - Duration::from_secs(1))
            .await
            .unwrap_err();

        assert_eq!(error.kind(), &Kind::TimedOut);
        assert!(!line.busy);
    }

    #[tokio::test]
    async fn stream_reply_protocol_violation_in_pending_bytes_leaves_line_busy() {
        let (stream, _peer) = tokio::io::duplex(64);
        let mut line = Line::new(stream, ReplyLimits::default());
        line.pending = b"!x\r\n".to_vec();

        let error = line
            .read_stream_reply(Instant::now() + Duration::from_secs(1))
            .await
            .unwrap_err();

        assert!(matches!(error.kind(), Kind::Protocol(_)));
        assert!(line.busy);
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Step {
        Idle,
        Written,
        Flushing,
        Read,
        Retried,
    }

    struct Early {
        step: Step,
        reply: &'static [u8],
        retry: Poll<Result<(), io::ErrorKind>>,
    }

    impl AsyncRead for Early {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.step == Step::Idle {
                return Poll::Pending;
            }
            assert_eq!(self.step, Step::Flushing);
            buf.put_slice(self.reply);
            self.step = Step::Read;
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Early {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            assert_eq!(self.step, Step::Idle);
            assert_eq!(bytes, b"*1\r\n$4\r\nPING\r\n".repeat(2));
            self.step = Step::Written;
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.step == Step::Written {
                self.step = Step::Flushing;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            assert_eq!(self.step, Step::Read);
            self.step = Step::Retried;
            self.retry.map_err(io::Error::from)
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_ready_flush_error_takes_precedence_over_early_reply_bytes() {
        let first = b":123456\r\n".as_slice();
        let broken = io::ErrorKind::BrokenPipe;
        let limit = Kind::Protocol(Violation::Limit);
        for (reply, retry, expected) in [
            (first, Poll::Ready(Err(broken)), Kind::Io(broken)),
            (b":2\r\n:30\r\n", Poll::Ready(Err(broken)), Kind::Io(broken)),
            (first, Poll::Ready(Ok(())), limit.clone()),
            (first, Poll::Pending, limit),
        ] {
            let stream = Early {
                step: Step::Idle,
                reply,
                retry,
            };
            let mut line = Line::new(
                stream,
                ReplyLimits {
                    bytes: 9,
                    ..ReplyLimits::default()
                },
            );
            let start = Instant::now();
            let request = Request::new("PING").and("PING");
            let end = start + Duration::from_millis(100);
            let error = line
                .run(request, Place::Leased, end, Stage::Reply)
                .await
                .unwrap_err();
            assert_eq!(error.stage(), Stage::Reply);
            assert_eq!(error.sent(), Sent::Unknown);
            assert_eq!(error.kind(), &expected);
            assert_eq!(start.elapsed(), Duration::ZERO);
            assert!(!line.is_clean());
            assert_eq!(line.into_stream().step, Step::Retried);
        }
    }
}
