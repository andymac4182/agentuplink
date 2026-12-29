//! Exclusive, bounded control of RESP2 `CLIENT REPLY` modes.

mod state;

use std::fmt;

use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::Instant,
};

use crate::{
    connect::Verified,
    error::{Error, Kind, Sent, Stage, Violation},
    line::Line,
    reply::{ReplyLimits, Value},
    request::{Place, Reply, Request},
};

use state::{Event, Operation, State, transition};

const REPLY_OFF: &[u8] = b"*3\r\n$6\r\nCLIENT\r\n$5\r\nREPLY\r\n$3\r\nOFF\r\n";
const REPLY_SKIP: &[u8] = b"*3\r\n$6\r\nCLIENT\r\n$5\r\nREPLY\r\n$4\r\nSKIP\r\n";

/// The persistent reply setting on one exclusive verified Redis socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyMode {
    /// Redis returns a reply to each command. This is the connection default.
    On,
    /// Redis suppresses replies until `On` is sent.
    Off,
}

/// Bounds commands and the one acknowledgement used by reply-mode control.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplyControlConfig {
    /// Maximum wire bytes in one controlled command, including `CLIENT REPLY`.
    pub max_command_bytes: usize,
    /// RESP2 limits for the `CLIENT REPLY ON` acknowledgement.
    pub reply: ReplyLimits,
}

impl Default for ReplyControlConfig {
    fn default() -> Self {
        Self {
            max_command_bytes: 64 * 1024,
            reply: ReplyLimits {
                bytes: 64,
                line: 64,
                depth: 1,
                values: 1,
            },
        }
    }
}

/// A mode command with a reply confirms `On`; a command without a reply does
/// not confirm that Redis completed its effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyControlOutcome {
    /// Redis returned the exact RESP2 `+OK` acknowledgement for `On`.
    ConfirmedOn,
    /// Redis intentionally sent no reply, so completion is not confirmed.
    Unconfirmed(ReplyUnconfirmed),
}

/// The replyless action whose completion could not be confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyUnconfirmed {
    /// `CLIENT REPLY OFF` was written and flushed; it has no reply.
    ModeOff,
    /// One request was written while the connection was in `Off` mode.
    SuppressedCommand,
    /// `CLIENT REPLY SKIP` and its one following request were written.
    SkippedCommand,
}

/// One verified socket kept exclusively by its caller for reply-mode control.
///
/// This type cannot be shared or leased. It allows only `On` and `Off` mode
/// changes, bounded ordinary commands while `On`, a single bounded command
/// after `Off`, or one bounded `Skip` plus its command. A replyless command
/// retires the socket after it is written; the result is always typed as
/// unconfirmed.
pub struct ReplyControl<S, I> {
    line: Option<Line<S>>,
    identity: I,
    config: ReplyControlConfig,
    state: State,
}

impl<S, I> Verified<S, I> {
    /// Keep this verified socket exclusive for `CLIENT REPLY` control.
    #[must_use]
    pub fn reply_control(self, config: ReplyControlConfig) -> ReplyControl<S, I> {
        let mut line = self.line;
        line.limit(config.reply);
        ReplyControl {
            line: Some(line),
            identity: self.identity,
            config,
            state: State::On,
        }
    }
}

impl<S, I> ReplyControl<S, I> {
    /// The identity established by the factory's endpoint check.
    #[must_use]
    pub fn identity(&self) -> &I {
        &self.identity
    }

    /// Run one bounded command while replies are `On`.
    ///
    /// A complete reply keeps the exclusive socket available. Any I/O error,
    /// malformed reply, server error or cancellation retires it.
    pub async fn run(&mut self, mut request: Request, deadline: Instant) -> Result<Reply, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.validate_request(&mut request, 0)?;
        if deadline <= Instant::now() {
            return Err(Error::unsent(Kind::TimedOut, Stage::Reply));
        }
        let mut operation = self.begin(Operation::Run)?;
        let reply = operation
            .line()
            .run(request, Place::Leased, deadline, Stage::Reply)
            .await?;
        operation.restore(Event::ReplyRead)?;
        Ok(reply)
    }

    /// Set `On` or `Off` on the exclusive socket.
    ///
    /// `CLIENT REPLY ON` must answer with exactly `+OK`. `CLIENT REPLY OFF`
    /// has no reply and returns [`ReplyControlOutcome::Unconfirmed`]. After
    /// `Off`, call [`Self::set_mode`] with `On` or consume this value with
    /// [`Self::suppress`] to write one command and retire the socket.
    pub async fn set_mode(
        &mut self,
        mode: ReplyMode,
        deadline: Instant,
    ) -> Result<ReplyControlOutcome, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if deadline <= Instant::now() {
            return Err(Error::unsent(Kind::TimedOut, Stage::Reply));
        }
        match mode {
            ReplyMode::On => self.turn_on(deadline).await,
            ReplyMode::Off => self.turn_off(deadline).await,
        }
    }

    /// Suppress the reply to one command after `Off`, then retire the socket.
    ///
    /// A fully written command can still fail or have an uncertain effect.
    /// This method therefore returns `Unconfirmed` and never retries it.
    pub async fn suppress(
        &mut self,
        mut request: Request,
        deadline: Instant,
    ) -> Result<ReplyControlOutcome, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.validate_request(&mut request, 0)?;
        if deadline <= Instant::now() {
            return Err(Error::unsent(Kind::TimedOut, Stage::Reply));
        }
        let max_command_bytes = self.config.max_command_bytes;
        let mut operation = self.begin(Operation::Suppress)?;
        operation
            .line()
            .write_without_reply(&[], Some(request), max_command_bytes, deadline)
            .await?;
        operation.restore(Event::NoReplyWritten)?;
        Ok(ReplyControlOutcome::Unconfirmed(
            ReplyUnconfirmed::SuppressedCommand,
        ))
    }

    /// Send `CLIENT REPLY SKIP` and exactly one following command under the
    /// same absolute deadline, then retire the socket.
    ///
    /// Redis suppresses the reply to `SKIP` itself and to the command
    /// immediately after it. The command result is not confirmed.
    pub async fn skip(
        &mut self,
        mut request: Request,
        deadline: Instant,
    ) -> Result<ReplyControlOutcome, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.validate_request(&mut request, REPLY_SKIP.len())?;
        if deadline <= Instant::now() {
            return Err(Error::unsent(Kind::TimedOut, Stage::Reply));
        }
        let max_command_bytes = self.config.max_command_bytes;
        let mut operation = self.begin(Operation::Skip)?;
        operation
            .line()
            .write_without_reply(REPLY_SKIP, Some(request), max_command_bytes, deadline)
            .await?;
        operation.restore(Event::NoReplyWritten)?;
        Ok(ReplyControlOutcome::Unconfirmed(
            ReplyUnconfirmed::SkippedCommand,
        ))
    }

    async fn turn_off(&mut self, deadline: Instant) -> Result<ReplyControlOutcome, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if REPLY_OFF.len() > self.config.max_command_bytes {
            return Err(Error::unsent(Kind::TooLarge, Stage::Check));
        }
        let max_command_bytes = self.config.max_command_bytes;
        let mut operation = self.begin(Operation::SetOff)?;
        operation
            .line()
            .write_without_reply(REPLY_OFF, None, max_command_bytes, deadline)
            .await?;
        operation.restore(Event::NoReplyWritten)?;
        Ok(ReplyControlOutcome::Unconfirmed(ReplyUnconfirmed::ModeOff))
    }

    async fn turn_on(&mut self, deadline: Instant) -> Result<ReplyControlOutcome, Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut request = Request::new("CLIENT").arg("REPLY").arg("ON");
        if request.encoded_len() > self.config.max_command_bytes {
            return Err(Error::unsent(Kind::TooLarge, Stage::Check));
        }
        let mut operation = self.begin(Operation::SetOn)?;
        let reply = operation
            .line()
            .run(request, Place::Refused, deadline, Stage::Reply)
            .await?;
        if !matches!(reply.value(), Value::Status(b"OK")) {
            return Err(protocol_error());
        }
        operation.restore(Event::Acknowledged)?;
        Ok(ReplyControlOutcome::ConfirmedOn)
    }

    fn validate_request(&self, request: &mut Request, prefix: usize) -> Result<(), Error> {
        if request.command_count() != 1 || request.place() > Place::Leased {
            return Err(Error::unsent(
                Kind::Refused("reply suppression requires one ordinary command"),
                Stage::Check,
            ));
        }
        let bytes = prefix.saturating_add(request.encoded_len());
        if bytes > self.config.max_command_bytes {
            return Err(Error::unsent(Kind::TooLarge, Stage::Check));
        }
        Ok(())
    }

    fn begin(&mut self, operation: Operation) -> Result<InFlight<'_, S, I>, Error> {
        let Some(next) = transition(self.state, Event::Begin(operation)) else {
            return Err(Error::unsent(
                if self.state == State::Closed {
                    Kind::Closed
                } else {
                    Kind::Refused("the reply-mode transition is not available")
                },
                Stage::Check,
            ));
        };
        self.state = next;
        match self.line.take() {
            Some(line) => Ok(InFlight {
                control: self,
                line: Some(line),
                restored: false,
            }),
            None => {
                self.state = State::Closed;
                Err(Error::unsent(Kind::Closed, Stage::Reply))
            }
        }
    }
}

impl<S, I> fmt::Debug for ReplyControl<S, I> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReplyControl")
            .field("config", &self.config)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

struct InFlight<'a, S, I> {
    control: &'a mut ReplyControl<S, I>,
    line: Option<Line<S>>,
    restored: bool,
}

impl<S, I> InFlight<'_, S, I> {
    fn line(&mut self) -> &mut Line<S> {
        self.line
            .as_mut()
            .expect("an in-flight reply-control operation owns its socket")
    }

    fn restore(mut self, event: Event) -> Result<(), Error> {
        let Some(next) = transition(self.control.state, event) else {
            return Err(protocol_error());
        };
        let Some(line) = self.line.take() else {
            return Err(Error::unsent(Kind::Closed, Stage::Reply));
        };
        self.control.state = next;
        if next != State::Closed {
            self.control.line = Some(line);
        }
        self.restored = true;
        Ok(())
    }
}

impl<S, I> Drop for InFlight<'_, S, I> {
    fn drop(&mut self) {
        if !self.restored {
            self.control.state =
                transition(self.control.state, Event::Failed).unwrap_or(State::Closed);
            self.control.line = None;
        }
    }
}

fn protocol_error() -> Error {
    Error::new(
        Kind::Protocol(Violation::Framing),
        Stage::Reply,
        Sent::Answered,
    )
}
